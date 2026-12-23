# SPDX-License-Identifier: Apache-2.0
"""Evaluate a distribution's CIS server profile against a read-only guest filesystem."""

from __future__ import annotations

import math
import os
import select
import shutil
import signal
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from bakex.core.offline_image import _sha256, inspected_disk
from bakex.openscap.benchmark import X
from bakex.openscap.parser import parse_arf
from bakex.openscap.scanner import ScanError

CONTENT = Path("/usr/share/xml/scap/ssg/content")
# Profile IDs vary across products. In particular, AlmaLinux's "cis" is Level 2.
_PRODUCTS = {
    "ubuntu2204": ("UBUNTU_22-04", "cis_level1_server"),
    "almalinux9": ("ALMALINUX-9", "cis_server_l1"),
}
COVERAGE = "Offline filesystem only. Verify runtime settings in a running guest before approving this image."


def _product(guest: dict) -> str:
    if guest["os"] == "ubuntu 22.04" and guest["package_format"] == "deb":
        return "ubuntu2204"
    if guest["os"].startswith("almalinux 9.") and guest["package_format"] == "rpm":
        return "almalinux9"
    raise ValueError("Offline CIS Level 1 requires an Ubuntu 22.04 (DEB) or AlmaLinux 9 (RPM) image")


def _benchmark(content: Path, benchmark: str, profile: str) -> set[str]:
    tree = ET.parse(content)
    benchmarks = list(tree.iter(X + "Benchmark"))
    if len(benchmarks) != 1 or benchmarks[0].get("id") != benchmark:
        raise ValueError(f"Expected a matching SCAP datastream for {benchmark}")
    bench = benchmarks[0]
    if sum(p.get("id") == profile for p in bench.findall(X + "Profile")) != 1:
        raise ValueError(f"Missing or ambiguous CIS profile {profile} in the datastream")
    rules = [rule.get("id", "") for rule in bench.iter(X + "Rule")]
    if not rules or not all(rules) or len(rules) != len(set(rules)):
        raise ValueError("Expected unique XCCDF rule IDs in the datastream")
    return set(rules)


@contextmanager
def _mount(image: Path, disk_format: str) -> Iterator[Path]:
    # Keep the FUSE mount outside report staging. Never recursively remove a mount.
    parent = Path(tempfile.mkdtemp(prefix="bakex-cis-")).resolve()
    root = parent / "guest"
    root.mkdir()
    try:
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb") as ready, os.fdopen(write_fd, "wb") as notify:
            cmd = [
                "guestmount",
                "--ro",
                "--no-fork",
                f"--fd={write_fd}",
                f"--format={disk_format}",
                "-a",
                str(image),
                "-i",
                "-o",
                "noexec",
                "-o",
                "nodev",
                "-o",
                "nosuid",
                str(root),
            ]
            with subprocess.Popen(
                cmd,
                pass_fds=(write_fd,),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as mount:
                notify.close()
                try:
                    if not select.select([ready], [], [], 180)[0] or not ready.read(1) or not root.is_mount():
                        raise ScanError("Read-only guestmount failed. Check FUSE access and guest partitions.")
                    yield root
                finally:
                    try:
                        if root.is_mount():
                            subprocess.run(["guestunmount", str(root)], check=True, timeout=60, capture_output=True)
                    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                        raise ScanError(f"Could not unmount {root}. Check the mount before retrying.") from exc
                    finally:
                        try:
                            mount.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            mount.kill()
    finally:
        if not root.is_mount():
            root.rmdir()
            parent.rmdir()


def _evaluate(root: Path, content: Path, profile: str, xml: Path) -> None:
    xml.touch(mode=0o600, exist_ok=False)
    cmd = ["oscap-chroot", str(root), "xccdf", "eval", "--profile", profile, "--results-arf", str(xml), str(content)]
    # The wrapper starts a separate oscap process. Stop both before releasing the mount.
    with subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as scanner:
        try:
            code = scanner.wait(timeout=1800)
        except subprocess.TimeoutExpired as exc:
            raise ScanError("Offline OpenSCAP assessment timed out") from exc
        finally:
            if scanner.poll() is None:
                os.killpg(scanner.pid, signal.SIGKILL)
    if code not in (0, 2) or not xml.stat().st_size:
        raise ScanError(f"oscap-chroot failed (exit {code}). Check scanner privileges and SCAP content.")


def scan_image(
    image: Path, disk_format: str, profile: str, datastream: Path | None, output: Path, *, verify_source: bool
) -> dict:
    for tool in ("guestmount", "guestunmount", "oscap-chroot"):
        if not shutil.which(tool):
            raise ScanError(f"Missing {tool}. Install libguestfs FUSE tools and OpenSCAP utilities for offline CIS.")
    image = image.resolve(strict=True)
    with inspected_disk(image, disk_format, verify_source=verify_source) as guest:
        product = _product(guest)
        benchmark, suffix = _PRODUCTS[product]
        benchmark = "xccdf_org.ssgproject.content_benchmark_" + benchmark
        expected = "xccdf_org.ssgproject.content_profile_" + suffix
        if profile not in ("cis-l1", expected):
            raise ValueError(f"Use --profile cis-l1 or {expected} for this disk")
        source = datastream or CONTENT / f"ssg-{product}-ds.xml"
        if not source.is_file():
            raise ValueError(f"Missing {source.name}. Use --datastream FILE with matching local SCAP content")
        xml = output / "results-arf.xml"
        with tempfile.TemporaryDirectory(prefix="bakex-scap-") as work:
            content = Path(work) / "content.xml"
            shutil.copyfile(source, content)
            digest = _sha256(content)
            rule_ids = _benchmark(content, benchmark, expected)
            with _mount(image, disk_format) as root:
                _evaluate(root, content, expected, xml)
        report = parse_arf(xml, require_single=True, expected_root=root)
        if (
            report["benchmark_id"] != benchmark
            or report["profile_id"] != expected
            or not report.get("benchmark_profile")
        ):
            raise ValueError("Offline evidence does not match the requested CIS benchmark and profile")
        ids = [rule["id"] for rule in report["rules"]]
        if set(ids) != rule_ids or len(ids) != len(rule_ids):
            raise ValueError("Offline evidence must include each benchmark rule once")
        if report["score"] is not None and not math.isfinite(report["score"]):
            raise ValueError("Invalid offline assessment score")
        if not report["counts"].keys() & {"pass", "fail"}:
            raise ValueError("No applicable checks were evaluated. Verify the guest and its SCAP content.")
        report.update(
            scope="offline-cis",
            coverage=COVERAGE,
            datastream_sha256=digest,
            datastream=source.name,
            next_step="Review failed and unresolved checks, then reassess a running guest with the same profile.",
            **{key: guest[key] for key in ("os", "architecture", "package_format", "format", "source_sha256")},
        )
        return report
