# SPDX-License-Identifier: Apache-2.0
"""Build a trusted Linux Containerfile and verify the exported image configuration."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

from bakex.openscap.image_config import has_nonroot_identity, read_runtime_identity


def is_containerfile(path: Path) -> bool:
    name = path.name.lower()
    return (
        name in {"containerfile", "dockerfile"}
        or name.endswith((".containerfile", ".dockerfile"))
        or name.startswith(("containerfile.", "dockerfile."))
    )


def build_container(recipe: Path, output_dir: Path, job_id: str, tag: str | None, platform: str | None) -> dict:
    recipe = recipe.resolve(strict=True)
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    tag = tag or f"bakex-local:{job_id}"
    command = ["docker", "buildx", "build", "--file", str(recipe), "--tag", tag, "--output", "type=docker,dest=-"]
    if platform:
        if not re.fullmatch(r"linux/[a-z0-9_]+(?:/[a-z0-9_]+)?", platform):
            raise ValueError("Choose one Linux platform, for example linux/amd64")
        command.extend(["--platform", platform])
    command.append(str(recipe.parent))
    with tempfile.TemporaryDirectory(dir=output_dir, prefix=".bakex-") as staging:
        pending = Path(staging) / "image.tar"
        with pending.open("wb") as stream:
            subprocess.run(command, stdout=stream, check=True)
        image_id, user = read_runtime_identity(pending)
        if not has_nonroot_identity(user):
            raise ValueError("Set USER to a non-root numeric UID:GID in the final image stage")
        artifact = output_dir / f"{job_id}.tar"
        os.replace(pending, artifact)
    return {
        "artifact_id": str(artifact),
        "artifact_type": "docker-archive",
        "image_id": image_id,
        "tag": tag,
        "user": user,
    }
