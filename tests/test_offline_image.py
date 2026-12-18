import json

import pytest

from bakex.cli import main
from bakex.core import offline_image


@pytest.mark.parametrize("filename,code", [("ssh_host_rsa_key.pub", 0), ("ssh_host_ed25519_key", 1)])
def test_template_cli(tmp_path, monkeypatch, capsys, filename, code):
    image = tmp_path / "template.raw"
    image.write_bytes(bytes(512))

    def listing(argv):
        assert argv == ["guestfish", "--ro", "--format=raw", "-a", str(image), "-i", "ls", "/etc/ssh"]
        return filename + "\n"

    monkeypatch.setattr(offline_image, "_run", listing)
    assert (
        main(["scan", "--image", str(image), "--format", "raw", "--strict", "--json", "--output-dir", str(tmp_path)])
        == code
    )
    assert json.loads(capsys.readouterr().out)["outcome"] == ("findings" if code else "pass")


def test_backing_chain_rejected_before_inspection(tmp_path):
    image = tmp_path / "disk.qcow2"
    image.write_bytes(b"QFI\xfb" + bytes(11) + b"\x01")
    with pytest.raises(ValueError, match="backing chain"):
        offline_image.inspect_template(image, "qcow2")
