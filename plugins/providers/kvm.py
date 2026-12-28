#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Vamshi Krishna Santhapuri
"""Local KVM/QEMU subprocess provider — speaks JSON-RPC over stdin/stdout.

Builds hardened images on the machine running BakeX, no cloud account
required. Boots a base cloud image under ``qemu-system-x86_64`` (hardware
accelerated via KVM when available, falling back to slower TCG software
emulation), injects SSH access via a cloud-init NoCloud seed, then reuses
the same Ansible-Lockdown hardening + OpenSCAP scanning flow every other
BakeX provider uses. The output artifact is a qcow2 (optionally converted
to raw) file rather than a cloud-native image reference.

Run as a standalone script: the core BakeX engine never imports this file.
Logs go to stderr; only JSON-RPC responses go to stdout.

Requires (system packages, not pip): qemu-system-x86, qemu-img, and either
cloud-image-utils (cloud-localds) or genisoimage.

Credential fields (stored via BakeX integrations UI — all optional, this
provider needs no account/API key):
    memory_mb   — Guest RAM in MB (default: 2048)
    cpus        — Guest vCPU count (default: 2)

Blueprint usage:
    target:
      provider: kvm
      base_image: "ubuntu22.04"   # downloadable OS slug, or a path to a qcow2 you already have
"""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import sys
import tempfile
import uuid
from pathlib import Path

PROVIDER_NAME = "kvm"

logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="[kvm] %(message)s")
logger = logging.getLogger(__name__)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _provider_utils as utils  # noqa: E402
import _qemu_utils as qemu  # noqa: E402

_LOCAL_IMAGES_DIR = Path("data/local-images")
_BUILDS_DIR = Path("data/builds")

_SSH_WAIT_TIMEOUT = 300
_SHUTDOWN_TIMEOUT = 120
# Let SSH acknowledge all preceding commands before systemd terminates its session.
_POWEROFF = "sudo systemd-run --on-active=3s /usr/bin/systemctl --no-block poweroff"


# ---------------------------------------------------------------------------
# JSON-RPC helpers
# ---------------------------------------------------------------------------


def _ok(id, result):
    return {"jsonrpc": "2.0", "id": id, "result": result}


def _err(id, code, message):
    return {"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}


# ---------------------------------------------------------------------------
# RPC handlers
# ---------------------------------------------------------------------------


def _require_binaries() -> None:
    """Fail fast, with install-level specifics, if the host can't run a build."""
    import shutil as _shutil

    missing = [b for b in ("qemu-system-x86_64", "qemu-img") if _shutil.which(b) is None]
    if missing:
        raise RuntimeError(
            f"Missing required binaries on PATH: {missing} — install qemu-system-x86 and qemu-utils "
            "(apt) or qemu-kvm and qemu-img (dnf)"
        )
    if _shutil.which("cloud-localds") is None and _shutil.which("genisoimage") is None:
        raise RuntimeError(
            "Neither 'cloud-localds' nor 'genisoimage' is on PATH — cannot build a cloud-init seed ISO. "
            "Install cloud-image-utils (apt) or genisoimage (dnf)"
        )


def test_connection(params: dict) -> dict:
    """Verify the host has everything needed to boot a local QEMU VM."""
    _require_binaries()

    kvm_ok = qemu.kvm_available()
    return {
        "status": "ok",
        "kvm_acceleration": kvm_ok,
        "note": "Builds will use slower TCG software emulation"
        if not kvm_ok
        else "KVM hardware acceleration available",
    }


def _guest_identity(user: str, key: Path, port: int, os_name: str) -> str:
    """Check the actual guest before modifying it and again after the cold boot."""
    command = (
        '. /etc/os-release && printf "%s %s %s %s\\n" "$ID" "$VERSION_ID" '
        '"$(uname -m)" "$(cat /proc/sys/kernel/random/boot_id)"'
    )
    _, output, _ = utils.run_remote_cmd("127.0.0.1", user, key, command, port=port)
    distro, version, arch, boot_id = output.strip().split()
    expected = {
        "ubuntu22.04": ("ubuntu", "22.04"),
        "ubuntu24.04": ("ubuntu", "24.04"),
        "debian12": ("debian", "12"),
        "alma9": ("almalinux", "9"),
    }
    if distro in ("almalinux", "debian"):
        version = version.split(".")[0]
    if arch != "x86_64" or expected.get(os_name) != (distro, version):
        raise RuntimeError(f"Expected {os_name} x86_64, found {distro} {version} {arch}")
    return boot_id


def _assessment(xml: str, params: dict) -> dict:
    """Reject unrelated, ambiguous or empty XCCDF evidence even in report-only builds."""
    from xml.etree import ElementTree as ET

    from bakex.core.parser import SCAPParser

    ns = "{http://checklists.nist.gov/xccdf/1.2}"
    root = ET.fromstring(xml)
    results = list(root.iter(ns + "TestResult"))
    if len(results) != 1 or root.tag not in (ns + "Benchmark", ns + "TestResult"):
        raise RuntimeError("Expected one XCCDF assessment")
    profiles = results[0].findall(ns + "profile")
    if len(profiles) != 1 or profiles[0].get("idref") != params["profile"]:
        raise RuntimeError("Unexpected OpenSCAP profile")
    refs = results[0].findall(ns + "benchmark")
    ids = [ref.get("id") for ref in refs if ref.get("id")]
    if root.tag == ns + "Benchmark":
        ids.append(root.get("id"))
    if len(refs) > 1 or set(ids) != {params["benchmark"]}:
        raise RuntimeError("Unexpected OpenSCAP benchmark")
    # Exceptions must originate in the blueprint, never in the scanner XML.
    outcomes = {
        "pass",
        "fail",
        "error",
        "unknown",
        "notapplicable",
        "notchecked",
        "notselected",
        "informational",
        "fixed",
    }
    for rule in results[0].findall(ns + "rule-result"):
        values = rule.findall(ns + "result")
        if len(values) != 1 or (values[0].text or "").strip() not in outcomes:
            raise RuntimeError("Invalid or ambiguous rule result in XCCDF evidence")
    report = SCAPParser.parse_report(xml, {"controls": params.get("controls", {})})
    rules = {}
    for finding in report["findings"]:
        rule = finding["scap_id"]
        if not rule or rule in rules:
            raise RuntimeError("Missing or duplicate rule ID in XCCDF evidence")
        rules[rule] = finding
    if not any(r["status"] in ("pass", "fail", "approved_exception") for r in rules.values()):
        raise RuntimeError("No evaluated rules in OpenSCAP assessment")
    return rules


def _compare(before: dict, after: dict, params: dict) -> dict:
    from collections import Counter

    levels = ["low", "medium", "high", "critical"]
    threshold = params.get("severity_threshold", "medium")
    allowed = levels[: levels.index(threshold)]
    if before.keys() != after.keys():
        raise RuntimeError("Rule inventory changed between scans")
    changed, blocked = [], []
    for rule, finding in after.items():
        old, new = before[rule]["status"], finding["status"]
        if old != new:
            changed.append({"rule": rule, "before": old, "after": new})
        if (
            (new == "fail" and finding["severity"] not in allowed)
            or new not in {"pass", "fail", "approved_exception", "notselected", "notapplicable"}
            or (new == "notselected" and old != new)
        ):
            blocked.append(rule)
    return {
        "os": params["os"],
        "architecture": "x86_64",
        "benchmark": params["benchmark"],
        "profile": params["profile"],
        "severity_threshold": threshold,
        "enforced": params.get("fail_on_findings", True),
        "before": dict(Counter(f["status"] for f in before.values())),
        "after": dict(Counter(f["status"] for f in after.values())),
        "changes": changed,
        "blocking_rules": blocked,
    }


def _prepare_template(user: str, key: Path, port: int) -> None:
    """Reset identity on the disposable guest and schedule a clean shutdown."""
    utils.cleanup_instance_history_remote("127.0.0.1", user, key, port=port)

    logger.info("Shutting down guest cleanly…")
    # Remove the build key in this final SSH session. Cloud-init
    # will provision fresh machine identity and access on first boot.
    cleanup = (
        "sudo cloud-init clean --logs --machine-id && "
        # Stopping the service saves a final seed. Remove it afterwards
        # so poweroff cannot persist the same seed into every clone.
        "sudo systemctl stop systemd-random-seed.service && "
        "sudo rm -f /var/lib/systemd/random-seed /etc/ssh/ssh_host_* && "
        "sudo test ! -e /var/lib/systemd/random-seed && "
        "sed -i '/bakex-ephemeral-build$/d' ~/.ssh/authorized_keys && " + _POWEROFF
    )
    utils.run_remote_cmd("127.0.0.1", user, key, cleanup, timeout=30, port=port)


def execute_build(params: dict) -> dict:
    """Boot a base image locally, harden it, scan it, and snapshot to qcow2/raw.

    Param fields:
        base_image      — downloadable OS slug (e.g. "ubuntu22.04") or a path to an existing qcow2
        os              — OS identifier for lockdown role / ssh user selection
        instance_type   — ignored (use credentials.memory_mb / credentials.cpus instead)
        root_volume_size_gb — overlay virtual disk size; cloud-init's growpart/resizefs
                              expand the guest's root partition to fill it (default: 20)
        profile_name / profile_version — for artifact metadata
        hardening / prehard_playbook_yaml — as generated by the core pipeline
        profile / datastream — SCAP profile and datastream path
        output_format   — "qcow2" (default) or "raw"
        credentials.memory_mb / credentials.cpus — guest resources
    """
    _require_binaries()
    credentials = params.get("credentials", {}) or {}
    if params.get("arch", "x86_64") not in ("x86_64", "amd64"):
        raise ValueError("The KVM provider currently boots x86_64 guests")
    os_name = params.get("os", "ubuntu22.04")
    base_image_ref = params.get("base_image", "") or os_name
    profile_name = params.get("profile_name", "unnamed")
    profile_version = params.get("profile_version", "0.0.0")
    profile_id = params.get("profile", "")
    datastream = params.get("datastream", "")
    prehard_playbook_yaml: str = params.get("prehard_playbook_yaml", "")
    hardening_config = params.get("hardening", {})
    output_format = (params.get("output_format") or "qcow2").lower()
    if output_format not in ("qcow2", "raw"):
        raise ValueError(f"output_format must be 'qcow2' or 'raw', got {output_format!r}")

    if (
        not params.get("benchmark")
        or not profile_id
        or not re.fullmatch(r"/[A-Za-z0-9._/-]+", datastream)
        or ".." in Path(datastream).parts
    ):
        raise ValueError("Provide a benchmark, profile and absolute guest datastream path")
    if params.get("severity_threshold", "medium") not in ("low", "medium", "high", "critical"):
        raise ValueError("Invalid KVM severity threshold")

    memory_mb = int(credentials.get("memory_mb") or 2048)
    cpus = int(credentials.get("cpus") or 2)
    disk_gb = int(params.get("root_volume_size_gb") or 20)
    ssh_user = utils.default_ssh_user(os_name)

    job_id = str(uuid.uuid4())
    build_dir = Path(params.get("output_dir") or _BUILDS_DIR) / job_id
    build_dir.mkdir(mode=0o700, parents=True)

    base_path = qemu.resolve_base_image(base_image_ref, os_name, _LOCAL_IMAGES_DIR)

    proc = None
    final_image_path = build_dir / f"image.{output_format}"
    with (
        tempfile.TemporaryDirectory(prefix="bakex-kvm-") as tmpdir,
        tempfile.TemporaryDirectory(prefix=".working-", dir=build_dir) as diskdir,
    ):
        tmp = Path(tmpdir)
        overlay_path = Path(diskdir) / "overlay.qcow2"
        qemu.create_overlay(base_path, overlay_path, size_gb=disk_gb)
        key_path, pub_key = utils.generate_ssh_keypair(tmp)
        seed_iso = qemu.build_seed_iso(tmp, pub_key, ssh_user, hostname=f"bakex-{job_id[:8]}")
        ssh_port = qemu.find_free_port()
        serial_log = build_dir / "serial.log"

        try:
            proc = qemu.launch_qemu(overlay_path, seed_iso, ssh_port, serial_log, memory_mb=memory_mb, cpus=cpus)

            host_ip = "127.0.0.1"
            logger.info("Waiting for guest SSH on %s:%d…", host_ip, ssh_port)
            utils.wait_for_ssh(host_ip, port=ssh_port, timeout=_SSH_WAIT_TIMEOUT)
            # wait_for_ssh only checks the TCP listener — sshd itself commonly
            # resets the first few connections while it finishes starting up
            # (regenerating host keys, etc.), with an inconsistent error each
            # time. Retry unconditionally until a real command succeeds.
            qemu.wait_for_ssh_ready(host_ip, ssh_user, key_path, port=ssh_port, timeout=_SSH_WAIT_TIMEOUT)
            utils.wait_for_cloud_init(host_ip, ssh_user, key_path, timeout=180, port=ssh_port)

            first_boot = _guest_identity(ssh_user, key_path, ssh_port, os_name)
            logger.info("Collecting baseline OpenSCAP evidence…")
            utils.install_oscap_on_remote(
                host_ip, ssh_user, key_path, os_name=os_name, datastream=datastream, port=ssh_port
            )

            def content_digest() -> str:
                _, stdout, _ = utils.run_remote_cmd(
                    host_ip, ssh_user, key_path, f"sudo sha256sum -- {shlex.quote(datastream)}", port=ssh_port
                )
                digest = stdout.partition(" ")[0]
                if not re.fullmatch("[a-f0-9]{64}", digest):
                    raise RuntimeError("Missing guest SCAP content digest")
                return digest

            source_digest = content_digest()

            def assess(filename: str) -> dict:
                xml = utils.run_oscap_remote(host_ip, ssh_user, key_path, profile_id, datastream, port=ssh_port)
                (build_dir / filename).write_text(xml)
                return _assessment(xml, params)

            before = assess("before.xml")
            if prehard_playbook_yaml or hardening_config.get("strategy") != "none":
                utils.install_ansible_on_remote(host_ip, ssh_user, key_path, port=ssh_port)
            if prehard_playbook_yaml:
                utils.run_prehard_ansible_remote(host_ip, ssh_user, key_path, prehard_playbook_yaml, port=ssh_port)
            logger.info("Running compliance hardening…")
            # A localhost inventory has no implicit ansible_user. The Ubuntu 22
            # role needs the actual connection user for its password-aging checks.
            utils.run_hardening_remote(
                host_ip,
                ssh_user,
                key_path,
                os_name,
                hardening_config,
                extra_vars={"ansible_user": ssh_user} if os_name == "ubuntu22.04" else None,
                port=ssh_port,
            )

            logger.info("Cold booting the working disk for verification…")
            utils.run_remote_cmd(host_ip, ssh_user, key_path, _POWEROFF, port=ssh_port)
            if not qemu.wait_for_process_exit(proc, timeout=_SHUTDOWN_TIMEOUT):
                raise RuntimeError("Unclean shutdown before verification")
            proc = None
            proc = qemu.launch_qemu(
                overlay_path, seed_iso, ssh_port, build_dir / "reboot.log", memory_mb=memory_mb, cpus=cpus
            )
            qemu.wait_for_ssh_ready(host_ip, ssh_user, key_path, port=ssh_port, timeout=_SSH_WAIT_TIMEOUT)
            utils.wait_for_cloud_init(host_ip, ssh_user, key_path, timeout=180, port=ssh_port)
            if _guest_identity(ssh_user, key_path, ssh_port, os_name) == first_boot:
                raise RuntimeError("Guest boot ID did not change")
            if content_digest() != source_digest:
                raise RuntimeError("SCAP content changed during hardening")
            after = assess("scan.xml")
            comparison = _compare(before, after, params)
            comparison["datastream_sha256"] = source_digest
            (build_dir / "comparison.json").write_text(json.dumps(comparison, indent=2))
            if comparison["enforced"] and comparison["blocking_rules"]:
                raise RuntimeError(f"Compliance gate failed. See {build_dir / 'comparison.json'}")

            _prepare_template(ssh_user, key_path, ssh_port)
            if not qemu.wait_for_process_exit(proc, timeout=_SHUTDOWN_TIMEOUT):
                raise RuntimeError("Guest did not shut down cleanly; disk export cancelled")
            proc = None  # already exited/terminated

        finally:
            if proc is not None:
                qemu.terminate_qemu(proc)

        pending = Path(diskdir) / final_image_path.name
        qemu.export_disk(overlay_path, pending, output_format)
        checksum = qemu.sha256_file(pending)
        pending.replace(final_image_path)

    (build_dir / f"{final_image_path.name}.sha256").write_text(f"{checksum}  {final_image_path.name}\n")
    metadata = {
        "profile_name": profile_name,
        "profile_version": profile_version,
        "os": os_name,
        "compliance_profile": profile_id,
        "compliance": {
            "comparison": str(build_dir / "comparison.json"),
            "before": comparison["before"],
            "after": comparison["after"],
            "blocking_rules": len(comparison["blocking_rules"]),
            "enforced": comparison["enforced"],
        },
        "output_format": output_format,
        "sha256": checksum,
        "size_bytes": final_image_path.stat().st_size,
        "base_image": str(base_path),
    }
    (build_dir / "metadata.json").write_text(json.dumps(metadata, indent=2))

    return {
        "status": "success",
        "artifact_id": str(final_image_path),
        "artifact_type": output_format,
        "region": "local",
        "metadata": metadata,
    }


def list_images(params: dict) -> dict:
    """Return locally built artifacts under data/builds/."""
    images = []
    if _BUILDS_DIR.is_dir():
        for build_dir in sorted(_BUILDS_DIR.iterdir()):
            meta_path = build_dir / "metadata.json"
            if not meta_path.is_file():
                continue
            try:
                meta = json.loads(meta_path.read_text())
            except Exception:
                continue
            images.append(
                {
                    "id": build_dir.name,
                    "name": meta.get("profile_name", build_dir.name),
                    "output_format": meta.get("output_format", "qcow2"),
                    "size_bytes": meta.get("size_bytes", 0),
                    "os": meta.get("os", ""),
                }
            )
    return {"images": images}


_DISPATCH = {
    "test_connection": test_connection,
    "execute_build": execute_build,
    "list_images": list_images,
}


def main() -> None:
    raw = sys.stdin.read()
    try:
        req = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(json.dumps(_err(None, -32700, f"Parse error: {exc}")), flush=True)
        sys.exit(1)

    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params", {})

    if method not in _DISPATCH:
        print(json.dumps(_err(req_id, -32601, f"Method not found: {method!r}")), flush=True)
        sys.exit(1)

    try:
        result = _DISPATCH[method](params)
        print(json.dumps(_ok(req_id, result)), flush=True)
    except Exception as exc:
        logger.error("execute error: %s", exc)
        print(json.dumps(_err(req_id, -32603, str(exc))), flush=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
