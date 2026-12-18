import hashlib
import json
from pathlib import Path

import pytest

from bakex.cli import main
from bakex.core import offline_image


@pytest.mark.parametrize("filename,code", [("ssh_host_rsa_key.pub", 0), ("ssh_host_ed25519_key", 1)])
def test_template_cli(tmp_path, monkeypatch, capsys, filename, code):
    image = tmp_path / "template.raw"
    image.write_bytes(bytes(512))

    def listing(argv):
        assert argv[:6] == ["guestfish", "--ro", "--format=raw", "-a", str(image), "-i"]
        assert argv[-2:] == ["ls", "/etc/ssh"]
        return "false\nfalse\nfalse\n" + filename + "\n"

    monkeypatch.setattr(offline_image, "_run", listing)
    assert (
        main(["scan", "--image", str(image), "--format", "raw", "--strict", "--json", "--output-dir", str(tmp_path)])
        == code
    )
    report = json.loads(capsys.readouterr().out)
    assert report["outcome"] == ("findings" if code else "pass")
    pdf = Path(report["pdf"])
    assert pdf.name.startswith("template-")
    assert pdf.read_bytes().startswith(b"%PDF-")
    assert (pdf.parent / "report.json").is_file()
    assert (pdf.parent / "report.txt").is_file()
    assert report["counts"].get("pass") == 3 - code


def test_backing_chain_rejected_before_inspection(tmp_path):
    image = tmp_path / "disk.qcow2"
    image.write_bytes(b"QFI\xfb" + bytes(11) + b"\x01")
    with pytest.raises(ValueError, match="backing chain"):
        offline_image.inspect_template(image, "qcow2")


@pytest.mark.parametrize("value", [b"", b"uninitialized", b"uninitialized\n", b"0123456789abcdef" * 2])
def test_identity_and_seed(tmp_path, monkeypatch, capsys, value):
    disk = tmp_path / "image.raw"
    disk.write_bytes(bytes(512))
    digest = hashlib.sha256(value).hexdigest()
    calls = []

    def probe(argv):
        calls.append(argv)
        assert "--ro" in argv
        if "checksum" in argv:
            assert argv[-1] == "/var/lib/dbus/machine-id"
            return digest + "\n"
        return "false\ntrue\ntrue\n"

    monkeypatch.setattr(offline_image, "_run", probe)
    pdf = tmp_path / "custom.pdf"
    args = ["scan", "--image", str(disk), "--format", "raw", "--output", str(pdf), "--json", "--strict"]
    assert main(args) == 1
    response = capsys.readouterr().out
    report = json.loads(response)
    assert digest not in response
    assert report["populated_identity_paths"] == (["/var/lib/dbus/machine-id"] if len(value) == 32 else [])
    assert report["counts"]["fail"] == (2 if len(value) == 32 else 1)
    assert report["pdf"] == str(pdf)
    original = pdf.read_bytes()
    assert main(args) == 2
    assert len(calls) == 2 and pdf.read_bytes() == original


def test_incomplete_guestfish_output_fails_closed(tmp_path, monkeypatch, capsys):
    disk = tmp_path / "image.raw"
    disk.write_bytes(bytes(512))
    monkeypatch.setattr(offline_image, "_run", lambda argv: "true\n")
    assert main(["scan", "--image", str(disk), "--format", "raw", "--json", "--output-dir", str(tmp_path)]) == 2
    assert json.loads(capsys.readouterr().out)["outcome"] == "error"
    assert list(tmp_path.iterdir()) == [disk]
