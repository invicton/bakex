# SPDX-License-Identifier: Apache-2.0
import io
import json
import tarfile
from pathlib import Path

import pytest

from bakex.cli import main


@pytest.mark.parametrize(
    ("os_name", "user", "accepted"),
    [
        ("linux", "65532:65532", True),
        ("linux", "0:1", False),
        ("linux", "1:0", False),
        ("linux", "", False),
        ("windows", "1:1", False),
        ("linux", "4294967295:1", False),
    ],
)
def test_cli_checks_exported_config_before_publishing(tmp_path, monkeypatch, capsys, os_name, user, accepted):
    recipe = tmp_path / "Containerfile"
    recipe.write_text("FROM scratch\nUSER 65532:65532\n")
    destination = tmp_path / "out"

    def fake_build(command, stdout, check):
        assert command[-1] == str(recipe.parent)
        assert command[:3] == ["docker", "buildx", "build"]
        with tarfile.open(fileobj=stdout, mode="w") as archive:
            for name, data in [
                ("manifest.json", [{"Config": "config.json"}]),
                ("config.json", {"os": os_name, "config": {"User": user}}),
            ]:
                content = json.dumps(data).encode()
                entry = tarfile.TarInfo(name)
                entry.size = len(content)
                archive.addfile(entry, io.BytesIO(content))

    monkeypatch.setattr("bakex.core.container_build.subprocess.run", fake_build)
    status = main(["build", str(recipe), "--output-dir", str(destination), "--json"])
    record = json.loads(capsys.readouterr().out)
    assert status == (0 if accepted else 1)
    if accepted:
        assert Path(record["artifact_id"]).is_file()
        assert record["user"] == user
        assert record["artifact_type"] == "docker-archive"
    else:
        assert record["artifact_id"] is None
        assert record["error"]
        assert not list(destination.iterdir())
