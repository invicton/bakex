"""Read-only inspection of standalone Linux template images."""

import hashlib
import json
import re
import subprocess
from collections import Counter
from pathlib import Path


def _run(argv: list[str]) -> str:
    try:
        return subprocess.run(argv, check=True, capture_output=True, text=True, timeout=180).stdout
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"{argv[0]} timed out inspecting the image") from exc
    except subprocess.CalledProcessError as exc:
        raise ValueError(f"{argv[0]} failed: {exc.stderr.strip()[:500]}") from exc


def inspect_template(path: Path, disk_format: str) -> dict:
    if not path.is_file():
        raise ValueError("Provide a standalone regular disk image file")
    filename = str(path.resolve())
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
    # Put fixed-width boolean responses before the variable-length SSH directory listing.
    paths = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
    probe = []
    for identity in paths:
        probe.extend(["is-file", identity, "followsymlinks:true", ":"])
    probe.extend(["exists", "/var/lib/systemd/random-seed", ":", "ls", "/etc/ssh"])
    lines = _run([*guestfish, *probe]).splitlines()
    if len(lines) < 3 or any(value not in ("true", "false") for value in lines[:3]):
        raise ValueError("Unexpected guestfish response inspecting template files")
    keys = sorted(name for name in lines[3:] if re.fullmatch(r"ssh_host_(?:[a-zA-Z0-9_-]+_)?key", name))
    identities = [path for path, present in zip(paths, lines[:2], strict=True) if present == "true"]
    populated = []
    if identities:
        # Compute checksums inside the appliance. Keep IDs and hashes out of reports.
        checks = ["checksum", "sha256", identities[0]]
        for identity in identities[1:]:
            checks.extend([":", "checksum", "sha256", identity])
        digests = _run([*guestfish, *checks]).splitlines()
        if len(digests) != len(identities) or any(not re.fullmatch("[a-f0-9]{64}", d) for d in digests):
            raise ValueError("Could not verify guest machine ID state")
        placeholders = {hashlib.sha256(value).hexdigest() for value in (b"", b"uninitialized", b"uninitialized\n")}
        populated = [name for name, digest in zip(identities, digests, strict=True) if digest not in placeholders]

    rules = [
        {
            "id": "template-ssh-host-keys",
            "severity": "high",
            "title": "SSH private host key filenames in /etc/ssh",
            "result": "fail" if keys else "pass",
            "remediation": "Remove baked-in host keys from the template and verify unique host keys on first boot.",
        },
        {
            "id": "template-machine-id",
            "severity": "high",
            "title": "Pre-populated system or D-Bus machine identity",
            "result": "fail" if populated else "pass",
            "remediation": "Reset the image machine identity before capture and verify unique IDs on two clones.",
        },
        {
            "id": "template-random-seed",
            "severity": "medium",
            "title": "Saved systemd random seed in /var/lib/systemd/random-seed",
            "result": "fail" if lines[2] == "true" else "pass",
            "remediation": "Exclude the saved random seed from the template after shutdown and before distribution.",
        },
    ]
    return {
        "scope": "offline-linux-template",
        "format": disk_format,
        "key_filenames": keys,
        "populated_identity_paths": populated,
        "counts": dict(Counter(rule["result"] for rule in rules)),
        "rules": rules,
        "next_step": "Review the image recipe and verify that two deployed guests generate distinct identities.",
    }
