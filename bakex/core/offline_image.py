"""Read-only inspection of standalone Linux template images."""

import json
import re
import subprocess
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
    listing = _run(["guestfish", "--ro", f"--format={disk_format}", "-a", filename, "-i", "ls", "/etc/ssh"])
    keys = sorted(name for name in listing.splitlines() if re.fullmatch(r"ssh_host_(?:[a-zA-Z0-9_-]+_)?key", name))
    status = "fail" if keys else "pass"
    return {
        "scope": "offline-template-ssh-host-keys",
        "format": disk_format,
        "key_filenames": keys,
        "counts": {status: 1},
        "rules": [
            {
                "id": "template-ssh-host-keys",
                "severity": "high",
                "title": "Check for SSH host private key filenames in /etc/ssh",
                "result": status,
            }
        ],
        "next_step": "Review host key generation in the image recipe and verify unique keys on first boot."
        if keys
        else "Verify that deployed guests generate unique host keys on first boot.",
    }
