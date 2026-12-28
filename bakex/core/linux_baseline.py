# SPDX-License-Identifier: Apache-2.0
"""Small Linux baseline. Also runs as a standalone, isolated stdlib-only probe."""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from collections import Counter
from datetime import UTC, date, datetime
from pathlib import Path

# Vendor references in docs/scan-first.md. Month-only deadlines have no assumed day.
_UBUNTU = {
    "20.04": "2025-05",
    "22.04": "2027-05",
    "22.10": "2023-07-20",
    "24.04": "2029-05",
    "26.04": "2031-05",
}
_ALMA = {"8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"}

# Only lookup-table names, dates and fixed rule descriptions may leave the probe.
_SYSCTLS = (
    ("kernel/randomize_va_space", "2", "012", "Full address space randomization"),
    ("fs/protected_symlinks", "1", "01", "Restrict symbolic links in sticky writable directories"),
    ("fs/protected_hardlinks", "1", "01", "Restrict hard links to files owned by other users"),
)


def _read(path: Path, limit: int) -> str:
    try:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
        return data.decode("utf-8") if len(data) <= limit else ""
    except (OSError, UnicodeError):
        return ""


def _release(root: Path) -> tuple[str, str]:
    text = _read(root / "etc/os-release", 16384) or _read(root / "usr/lib/os-release", 16384)
    fields = {}
    for line in text.splitlines():
        name, _, value = line.partition("=")
        if name in ("ID", "VERSION_ID"):
            if name in fields:
                return "", ""
            if len(value) >= 2 and value[0] in ("'", '"') and value[-1] == value[0]:
                value = value[1:-1]
            fields[name] = value
    return fields.get("ID", ""), fields.get("VERSION_ID", "")


def lifecycle(distro: str, version: str, today: date) -> tuple[str, dict]:
    name, deadline, scope = "Linux", None, "standard security maintenance"
    if distro == "ubuntu":
        deadline = _UBUNTU.get(version)
        name = f"Ubuntu {version}" if deadline else "Ubuntu"
    elif distro == "almalinux":
        major = version.partition(".")[0]
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", version):
            deadline = _ALMA.get(major)
        name = f"AlmaLinux {major}" if deadline else "AlmaLinux"
        scope = "major release security support only"

    status = "unknown"
    if deadline:
        current = today.isoformat()[: len(deadline)]
        if current < deadline:
            status = "in-window"
        elif current > deadline or len(deadline) == 10:
            status = "eol" if name == "Ubuntu 22.10" else "standard-support-ended"
    return name, {"status": status, "end": deadline, "scope": scope, "as_of": today.isoformat()}


def _permissions(path: Path, forbidden: int, root_visible: bool) -> str:
    try:
        info = path.lstat()
    except OSError:
        return "notchecked"
    if not stat.S_ISREG(info.st_mode):
        return "notchecked"
    if info.st_mode & forbidden:
        return "fail"
    if not root_visible:
        return "notchecked"
    return "fail" if info.st_uid != 0 else "pass"


def assess(root: Path, today: date) -> dict:
    name, support = lifecycle(*_release(root), today)
    rules = []

    def add(identifier, title, result, remediation, severity="medium"):
        rules.append(dict(id=identifier, title=title, result=result, remediation=remediation, severity=severity))

    result = {"unknown": "notchecked", "in-window": "pass"}.get(support["status"], "fail")
    add(
        "os-security-window",
        "Release is within its standard security window",
        result,
        "Verify vendor coverage and plan a tested migration to a supported release.",
        "high",
    )
    for key, expected, allowed, title in _SYSCTLS:
        value = _read(root / "proc/sys" / key, 16).strip()
        result = "notchecked"
        if len(value) == 1 and value in allowed:
            result = "pass" if value == expected else "fail"
        setting = key.replace("/", ".")
        add(setting, title, result, f"Review compatibility with {setting} = {expected} in staging.")
    # A user namespace can present host UID 0 as the overflow UID. Require
    # an identity mapping for root before drawing conclusions about ownership.
    mapping = _read(root / "proc/self/uid_map", 4096).split()
    root_visible = mapping[:2] == ["0", "0"]
    for file, mask, title in (
        ("passwd", 0o022, "System account file is UID 0 owned without group or other write access"),
        ("shadow", 0o027, "Shadow file is UID 0 owned without group write or any other access"),
    ):
        add(
            f"{file}-mode",
            title,
            _permissions(root / "etc" / file, mask, root_visible),
            "Review ownership and permission bits against the distribution defaults.",
            "high",
        )
    return {
        "scope": "linux-baseline",
        "profile_id": "bakex-linux-baseline-v1",
        "os": name,
        "lifecycle": support,
        "rules": rules,
        "counts": dict(Counter(rule["result"] for rule in rules)),
        "coverage": "Six baseline checks only. No CIS, package, application or database assessment.",
        "next_step": "Review failures and unavailable checks. Verify patch status and any extended support separately.",
    }


def run_probe() -> dict:
    import subprocess

    if not sys.platform.startswith("linux"):
        raise ValueError("Linux required")
    # Limit only the worker, never the calling application or shell.
    process = subprocess.run(
        [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve())],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={},
        timeout=5,
        check=True,
    )
    return json.loads(process.stdout)


if __name__ == "__main__":
    import resource

    for kind, cap in (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_CPU, 2),
        (resource.RLIMIT_AS, 128 * 1024 * 1024),
        (resource.RLIMIT_FSIZE, 0),
    ):
        soft, _ = resource.getrlimit(kind)
        bound = cap if soft == resource.RLIM_INFINITY else min(soft, cap)
        resource.setrlimit(kind, (bound, bound))
    os.nice(10)
    print(json.dumps(assess(Path("/"), datetime.now(UTC).date())))
