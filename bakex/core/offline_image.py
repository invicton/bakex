"""Read-only inspection of standalone Linux template images."""

import hashlib
import json
import re
import subprocess
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


def _run(argv: list[str]) -> str:
    try:
        return subprocess.run(argv, check=True, capture_output=True, text=True, timeout=180).stdout
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"{argv[0]} timed out inspecting the image") from exc
    except subprocess.CalledProcessError as exc:
        raise ValueError(f"{argv[0]} failed: {exc.stderr.strip()[:500]}") from exc


def _sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def _source_state(path: Path) -> tuple[int, ...]:
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _guest_details(guestfish: list[str]) -> tuple[str, list[str], bool, bool, bool]:
    # Keep guest-controlled filenames out of the fixed-width discovery response.
    paths = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
    probe = ["inspect-get-roots"]
    for identity in paths:
        probe.extend([":", "is-file", identity, "followsymlinks:true"])
    probe.extend([":", "exists", "/var/lib/systemd/random-seed", ":", "exists", "/etc/ssh"])
    # Older libguestfs versions return "redhat-based" for AlmaLinux. Read the
    # optional release ID as data, without executing guest code or a shell.
    probe.extend([":", "-grep", "^ID=", "/etc/os-release"])
    lines = _run([*guestfish, "--", *probe]).splitlines()
    release_id = lines.pop() if lines and lines[-1].startswith("ID=") else ""
    alma = release_id in ("ID=almalinux", 'ID="almalinux"', "ID='almalinux'")
    if len(lines) != 5 or not re.fullmatch(r"/dev/[a-zA-Z0-9_./+-]+", lines[0]):
        raise ValueError("Expected exactly one detectable guest root on the disk")
    if any(value not in ("true", "false") for value in lines[1:]):
        raise ValueError("Unexpected guestfish response inspecting template files")
    root = lines[0]
    identities = [path for path, present in zip(paths, lines[1:3], strict=True) if present == "true"]
    seed, ssh = (v == "true" for v in lines[3:])
    return root, identities, seed, ssh, alma


def _inspect_guest(guestfish: list[str]) -> dict:
    root, identities, seed, ssh, alma = _guest_details(guestfish)
    checks = ["inspect-get-roots"]
    fields = ("type", "distro", "major-version", "minor-version", "arch", "package-format")
    for field in fields:
        checks.extend([":", f"inspect-get-{field}", root])
    for identity in identities:
        checks.extend([":", "checksum", "sha256", identity])
    if ssh:
        checks.extend([":", "ls", "/etc/ssh"])
    lines = _run([*guestfish, *checks]).splitlines()
    # The first response is the root. Metadata and checksums precede the optional filename list.
    metadata_end = 1 + len(fields)
    if len(lines) < metadata_end or lines[0] != root or lines[1] != "linux":
        raise ValueError("Expected a single Linux guest with a stable root device")
    distro, major, minor, arch, package_format = lines[2:metadata_end]
    if not (
        re.fullmatch(r"[a-zA-Z0-9_.+-]+", distro)
        and re.fullmatch(r"[a-zA-Z0-9_.+-]+", arch)
        and re.fullmatch(r"[a-zA-Z0-9_.+-]+", package_format)
        and major.isdecimal()
        and minor.isdecimal()
    ):
        raise ValueError("Invalid guest operating system metadata")
    if alma and distro == "redhat-based" and package_format == "rpm":
        distro = "almalinux"
    version = f"{major}.{minor.zfill(2) if distro == 'ubuntu' else minor}" if major != "0" else "unknown"
    # Compare appliance-generated digests against known placeholders. Never report the IDs or their hashes.
    digest_end = metadata_end + len(identities)
    digests = lines[metadata_end:digest_end]
    if len(digests) != len(identities) or any(not re.fullmatch("[a-f0-9]{64}", d) for d in digests):
        raise ValueError("Could not verify guest machine ID state")
    placeholders = {hashlib.sha256(value).hexdigest() for value in (b"", b"uninitialized", b"uninitialized\n")}
    populated = [name for name, digest in zip(identities, digests, strict=True) if digest not in placeholders]
    names = lines[digest_end:]
    keys = sorted(name for name in names if re.fullmatch(r"ssh_host_(?:[a-zA-Z0-9_-]+_)?key", name))
    return {
        "os": f"{distro} {version}",
        "architecture": arch,
        "package_format": package_format,
        "key_filenames": keys,
        "populated_identity_paths": populated,
        "random_seed_present": seed,
    }


@contextmanager
def inspected_disk(path: Path, disk_format: str, *, verify_source: bool) -> Iterator[dict]:
    """Keep the source integrity check around all probes, including any offline profile."""
    if disk_format not in {"raw", "qcow2"}:
        raise ValueError("Unsupported disk format")
    if not path.is_file():
        raise ValueError("Provide a standalone regular disk image file")
    path = path.resolve()
    before = _source_state(path)
    filename = str(path)
    with path.open("rb") as source:
        header = source.read(16)
    if len(header) < 16 or (header[:4] == b"QFI\xfb") != (disk_format == "qcow2"):
        raise ValueError("Invalid image header or format mismatch")
    if disk_format == "qcow2":
        if any(header[8:16]):
            raise ValueError("Flatten the QCOW2 backing chain before scanning")
        info = json.loads(_run(["qemu-img", "info", "-f", "qcow2", "--output=json", filename]))
        if info.get("format-specific", {}).get("data", {}).get("data-file"):
            raise ValueError("External QCOW2 data files are unsupported")
    guestfish = ["guestfish", "--ro", f"--format={disk_format}", "-a", filename, "-i"]
    digest = _sha256(path) if verify_source else None
    guest = _inspect_guest(guestfish)
    yield {"format": disk_format, **guest, "source_sha256": digest}
    if (verify_source and _sha256(path) != digest) or before != _source_state(path):
        raise ValueError("Source image changed during inspection. Retry with a stable offline copy.")


def inspect_template(path: Path, disk_format: str, *, verify_source: bool = False) -> dict:
    with inspected_disk(path, disk_format, verify_source=verify_source) as guest:
        return _template_report(guest)


def _template_report(guest: dict) -> dict:
    rules = [
        {
            "id": "template-ssh-host-keys",
            "severity": "high",
            "title": "SSH private host key filenames in /etc/ssh",
            "result": "fail" if guest["key_filenames"] else "pass",
            "remediation": "Remove baked-in host keys from the template and verify unique host keys on first boot.",
        },
        {
            "id": "template-machine-id",
            "severity": "high",
            "title": "Pre-populated system or D-Bus machine identity",
            "result": "fail" if guest["populated_identity_paths"] else "pass",
            "remediation": "Reset the image machine identity before capture and verify unique IDs on two clones.",
        },
        {
            "id": "template-random-seed",
            "severity": "medium",
            "title": "Saved systemd random seed in /var/lib/systemd/random-seed",
            "result": "fail" if guest["random_seed_present"] else "pass",
            "remediation": "Exclude the saved random seed from the template after shutdown and before distribution.",
        },
    ]
    return {
        "scope": "offline-linux-template",
        **guest,
        "counts": dict(Counter(rule["result"] for rule in rules)),
        "rules": rules,
        "next_step": "Review the image recipe and verify that two deployed guests generate distinct identities.",
    }
