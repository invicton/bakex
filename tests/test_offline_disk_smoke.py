# SPDX-License-Identifier: Apache-2.0
"""Opt-in read-only scans of disposable ext4 images using the installed CLI."""

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(os.getenv("BAKEX_RUN_DISK_TESTS") != "1", reason="requires local libguestfs appliance")
@pytest.mark.parametrize("personalized", [False, True])
@pytest.mark.parametrize(
    "distro,version,package_format",
    [("debian", "12", "deb"), ("ubuntu", "22.04", "deb"), ("almalinux", "9.9", "rpm")],
)
def test_installed_disk_scan(tmp_path, personalized, distro, version, package_format):
    root = tmp_path / "root"
    for directory in ("bin", "boot", "usr/bin", "etc", "var/lib/systemd"):
        (root / directory).mkdir(parents=True)
    shutil.copyfile("/bin/sh", root / "bin/sh")
    (root / "etc/fstab").touch()
    name = {"almalinux": "AlmaLinux", "ubuntu": "Ubuntu", "debian": "Debian GNU/Linux"}[distro]
    (root / "etc/os-release").write_text(
        f'NAME="{name}"\nPRETTY_NAME="{name} {version}"\nID="{distro}"\nVERSION_ID="{version}"\n'
    )
    if distro == "almalinux":
        (root / "etc/almalinux-release").write_text(f"AlmaLinux release {version}\n")
        (root / "etc/redhat-release").symlink_to("almalinux-release")
    elif distro == "ubuntu":
        (root / "etc/lsb-release").write_text(
            f'DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={version}\nDISTRIB_DESCRIPTION="Ubuntu {version}"\n'
        )
    else:
        (root / "etc/debian_version").write_text("12\n")
    identity = "11223344556677889900aabbccddeeff"
    (root / "etc/machine-id").write_text(identity if personalized else "")
    if personalized:
        (root / "etc/ssh").mkdir()
        (root / "etc/ssh/ssh_host_ed25519_key").touch()
        (root / "var/lib/systemd/random-seed").write_bytes(b"fixture")

    raw = tmp_path / "template.raw"
    with raw.open("wb") as disk:
        disk.truncate(96 * 1024 * 1024)
    subprocess.run(["mkfs.ext4", "-q", "-d", root, raw], check=True)
    qcow = tmp_path / "template.qcow2"
    subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", raw, qcow], check=True)

    for image in (raw, qcow):
        with image.open("rb") as disk:
            digest = hashlib.file_digest(disk, "sha256").hexdigest()
        result = subprocess.run(
            ["bakex", "scan", "--image", image, "--format", image.suffix[1:], "--json", "--strict", "--verify-source"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=420,
        )
        assert result.returncode == int(personalized), (result.stdout, result.stderr)
        report = json.loads(result.stdout)
        assert report["source_sha256"] == digest
        with image.open("rb") as disk:
            assert hashlib.file_digest(disk, "sha256").hexdigest() == digest
        assert report["os"].startswith(f"{distro} {version}")
        assert report["package_format"] == package_format
        assert report["format"] == image.suffix[1:]
        status = "fail" if personalized else "pass"
        assert report["counts"] == {status: 3}
        folder = Path(report["report_dir"])
        assert json.loads((folder / "report.json").read_text()) == report
        summary = (folder / "report.txt").read_text()
        pdf = subprocess.check_output(["pdftotext", report["pdf"], "-"], text=True)
        assert f"Package format: {package_format}" in summary
        assert f"Package format {package_format}" in pdf
        for text in (summary, pdf):
            assert digest in "".join(text.split())
            assert f"{status}=3" in text
        assert identity not in result.stdout + pdf + summary
