# SPDX-License-Identifier: Apache-2.0
"""Read the final runtime identity from a single-platform Docker archive."""

from __future__ import annotations

import hashlib
import json
import re
import tarfile
from pathlib import Path


def _metadata(archive: tarfile.TarFile, name: str) -> bytes:
    try:
        member = archive.getmember(name)
    except KeyError:
        raise ValueError(f"Image archive is missing {name!r}") from None
    if not member.isfile() or member.size > 4 * 1024 * 1024:
        raise ValueError(f"Invalid image metadata member: {name!r}")
    with archive.extractfile(member) as contents:
        return contents.read()


def read_runtime_identity(path: Path) -> tuple[str, str]:
    with tarfile.open(path, "r:") as archive:
        manifest = json.loads(_metadata(archive, "manifest.json"))
        if not isinstance(manifest, list) or len(manifest) != 1 or not isinstance(manifest[0], dict):
            raise ValueError("Expected a single-platform Docker image archive")
        name = manifest[0].get("Config")
        if not isinstance(name, str) or not name:
            raise ValueError("Missing image config reference in manifest.json")
        raw = _metadata(archive, name)
    config = json.loads(raw)
    if not isinstance(config, dict) or config.get("os") != "linux":
        raise ValueError("Expected a Linux image config")
    runtime = config.get("config") or {}
    if not isinstance(runtime, dict):
        raise ValueError("Malformed runtime config in image archive")
    user = runtime.get("User") or ""
    if not isinstance(user, str):
        raise ValueError("Malformed User in image config")
    return "sha256:" + hashlib.sha256(raw).hexdigest(), user


def has_nonroot_identity(user: str) -> bool:
    return bool(re.fullmatch(r"[1-9][0-9]{0,9}:[1-9][0-9]{0,9}", user)) and all(
        int(part) < 2**32 - 1 for part in user.split(":")
    )
