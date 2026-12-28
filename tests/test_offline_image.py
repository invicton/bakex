import hashlib
import json
from pathlib import Path

import pytest

from bakex.cli import main
from bakex.core import offline_image

DISCOVERY = "/dev/sda1\nfalse\nfalse\nfalse\ntrue\n"
METADATA = "/dev/sda1\nlinux\nubuntu\n22\n4\nx86_64\ndeb\n"


@pytest.mark.parametrize("filename,code", [("ssh_host_rsa_key.pub", 0), ("ssh_host_ed25519_key", 1)])
def test_template_cli(tmp_path, monkeypatch, capsys, filename, code):
    image = tmp_path / "template.raw"
    image.write_bytes(bytes(512))

    def listing(argv):
        assert argv[:6] == ["guestfish", "--ro", "--format=raw", "-a", str(image), "-i"]
        if "is-file" in argv:
            return DISCOVERY
        assert argv[-2:] == ["ls", "/etc/ssh"]
        assert "inspect-get-arch" in argv
        assert "inspect-get-package-format" in argv
        return METADATA + filename + "\n"

    monkeypatch.setattr(offline_image, "_run", listing)
    assert (
        main(["scan", "--image", str(image), "--format", "raw", "--strict", "--json", "--output-dir", str(tmp_path)])
        == code
    )
    report = json.loads(capsys.readouterr().out)
    assert report["scan_duration_seconds"] >= 0 and "target_ip" not in report
    assert report["os"] == "ubuntu 22.04"
    assert report["package_format"] == "deb"
    assert report["architecture"] == "x86_64"
    assert report["source_sha256"] is None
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
            return METADATA + digest + "\n"
        return "/dev/sda1\nfalse\ntrue\ntrue\nfalse\n"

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


def test_verify_source_without_ssh_directory(tmp_path, monkeypatch, capsys):
    disk = tmp_path / "minimal.raw"
    disk.write_bytes(bytes(512))

    def probe(argv):
        assert "ls" not in argv
        if "is-file" in argv:
            return "/dev/sda1\nfalse\nfalse\nfalse\nfalse\n"
        return "/dev/sda1\nlinux\ndebian\n12\n0\naarch64\ndeb\n"

    monkeypatch.setattr(offline_image, "_run", probe)
    assert (
        main(
            [
                "scan",
                "--image",
                str(disk),
                "--format",
                "raw",
                "--verify-source",
                "--json",
                "--output-dir",
                str(tmp_path),
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    digest = hashlib.sha256(disk.read_bytes()).hexdigest()
    assert report["source_sha256"] == digest
    assert report["key_filenames"] == []
    assert report["counts"] == {"pass": 3}
    summary = (Path(report["report_dir"]) / "report.txt").read_text()
    assert "debian 12.0 (aarch64, raw)" in summary
    assert digest in summary


@pytest.mark.parametrize("verify", [True, False])
def test_source_change_publishes_no_reports(tmp_path, monkeypatch, capsys, verify):
    disk = tmp_path / "mutable.raw"
    disk.write_bytes(bytes(512))
    args = ["scan", "--image", str(disk), "--format", "raw", "--json", "--output-dir", str(tmp_path)]
    if verify:
        args.append("--verify-source")
        digests = iter(["a" * 64, "b" * 64])
        monkeypatch.setattr(offline_image, "_sha256", lambda path: next(digests))

    def probe(argv):
        if "is-file" in argv:
            return DISCOVERY
        if not verify:
            disk.write_bytes(bytes(1024))
        return METADATA

    monkeypatch.setattr(offline_image, "_run", probe)
    assert main(args) == 2
    assert "changed during inspection" in json.loads(capsys.readouterr().out)["error"]
    assert list(tmp_path.iterdir()) == [disk]


@pytest.mark.parametrize(
    "responses",
    [
        ["/dev/sdb1\n" + DISCOVERY],
        [DISCOVERY.replace("true", "invalid")],
        [DISCOVERY, METADATA.replace("linux", "windows")],
        [DISCOVERY, METADATA.replace("/dev/sda1", "/dev/sda2")],
        [DISCOVERY, METADATA.replace("22", "bad")],
        [DISCOVERY, METADATA.replace("deb", "bad format")],
        [DISCOVERY, METADATA.removesuffix("deb\n")],
        [DISCOVERY.replace("false", "true", 1), METADATA + "ssh_host_rsa_key\n"],
    ],
)
def test_reject_ambiguous_or_malformed_guest(tmp_path, monkeypatch, responses):
    disk = tmp_path / "test.raw"
    disk.write_bytes(bytes(512))
    output = iter(responses)
    monkeypatch.setattr(offline_image, "_run", lambda argv: next(output))
    with pytest.raises(ValueError):
        offline_image.inspect_template(disk, "raw")


def test_verify_source_requires_disk(capsys):
    assert main(["scan", "--results", "sample.xml", "--verify-source", "--json"]) == 2
    assert "--verify-source requires --image" in json.loads(capsys.readouterr().out)["error"]


@pytest.mark.parametrize("package_format", ["rpm", "unknown"])
def test_almalinux_package_format_from_guest(tmp_path, monkeypatch, capsys, package_format):
    disk = tmp_path / "ubuntu.raw"
    disk.write_bytes(bytes(512))
    responses = iter([DISCOVERY, f"/dev/sda1\nlinux\nalmalinux\n9\n9\nx86_64\n{package_format}\nssh_host_rsa_key\n"])
    monkeypatch.setattr(offline_image, "_run", lambda argv: next(responses))
    assert main(["scan", "--image", str(disk), "--format", "raw", "--json", "--output-dir", str(tmp_path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["os"] == "almalinux 9.9"
    assert report["package_format"] == package_format
    assert report["format"] == "raw"
    assert report["key_filenames"] == ["ssh_host_rsa_key"]
    assert f"Package format: {package_format}" in (Path(report["report_dir"]) / "report.txt").read_text()


@pytest.mark.parametrize(
    "release,expected",
    [
        ('ID="almalinux"', "almalinux"),
        ("ID=almalinux", "almalinux"),
        ("ID=other", "redhat-based"),
        ("", "redhat-based"),
    ],
)
def test_generic_rpm_guest_needs_alma_release_id(tmp_path, monkeypatch, release, expected):
    image = tmp_path / "alma.raw"
    image.write_bytes(bytes(512))

    def probe(argv):
        if "is-file" in argv:
            assert argv[-3:] == ["-grep", "^ID=", "/etc/os-release"]
            return DISCOVERY + release
        return "/dev/sda1\nlinux\nredhat-based\n9\n9\nx86_64\nrpm\n"

    monkeypatch.setattr(offline_image, "_run", probe)
    report = offline_image.inspect_template(image, "raw")
    assert report["os"] == f"{expected} 9.9"
    assert report["package_format"] == "rpm"
