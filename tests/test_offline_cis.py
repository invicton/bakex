# SPDX-License-Identifier: Apache-2.0
"""Offline CIS evidence must match the requested guest, content and assessment."""

import hashlib
import json
import os
import shutil
import subprocess
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from bakex.cli import main
from bakex.core import offline_cis as cis
from bakex.core import offline_image

UBUNTU = ("ubuntu 22.04", "deb", "ubuntu2204", "UBUNTU_22-04", "cis_level1_server")
ALMA = ("almalinux 9.9", "rpm", "almalinux9", "ALMALINUX-9", "cis_server_l1")


def setup_scan(tmp_path, monkeypatch, product=UBUNTU, result="pass", change=lambda s: s):
    guest, package, stream, benchmark, suffix = product
    profile = "xccdf_org.ssgproject.content_profile_" + suffix
    benchmark = "xccdf_org.ssgproject.content_benchmark_" + benchmark
    url = f"https://www.cisecurity.org/benchmark/{stream}"
    image = tmp_path / "disk.raw"
    image.write_bytes(bytes(512))
    source = tmp_path / f"ssg-{stream}-ds.xml"
    source.write_text(f"""<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="{benchmark}">
      <Profile id="{profile}"><title>CIS Server</title><version>2.0.0</version>
        <reference>{url}</reference></Profile>
      <Rule id="rule1"><title>Test rule</title><reference href="{url}">1.1</reference></Rule>
      <Rule id="rule2"><title>Other rule</title></Rule>
    </Benchmark>""")
    root = tmp_path / "mounted"
    metadata = {"os": guest, "architecture": "x86_64", "package_format": package}
    monkeypatch.setattr(offline_image, "_inspect_guest", lambda cmd: metadata)
    monkeypatch.setattr(cis.shutil, "which", lambda cmd: cmd)
    monkeypatch.setattr(cis, "CONTENT", tmp_path)
    monkeypatch.setattr(cis, "_mount", lambda path, fmt: nullcontext(root))

    def evaluate(mounted, copy, selected, xml):
        assert selected == profile and mounted == root
        assert copy != source and copy.read_bytes() == source.read_bytes()
        evidence = f"""<TestResult><benchmark id="{benchmark}"/><profile idref="{selected}"/>
          <target-facts><fact name="urn:xccdf:fact:identifier">chroot://{root}</fact>
          <fact name="urn:xccdf:fact:scanner:version">1.4.6</fact></target-facts>
          <rule-result idref="rule1"><result>{result}</result></rule-result>
          <rule-result idref="rule2"><result>notselected</result></rule-result></TestResult>"""
        xml.write_text(copy.read_text().replace("</Benchmark>", change(evidence) + "</Benchmark>"))

    monkeypatch.setattr(cis, "_evaluate", evaluate)
    args = ["scan", "--image", str(image), "--format", "raw", "--json", "--output-dir", str(tmp_path / "reports")]
    return args, image, source, profile


@pytest.mark.parametrize("product", [UBUNTU, ALMA])
@pytest.mark.parametrize("result", ["pass", "fail"])
def test_offline_cis_and_replay(tmp_path, monkeypatch, capsys, product, result):
    extractor = shutil.which("pdftotext")
    args, image, source, profile = setup_scan(tmp_path, monkeypatch, product, result)
    opts = ["--profile", "cis-l1"] if result == "pass" else ["--profile", profile, "--datastream", str(source)]
    assert main([*args, *opts, "--strict", "--verify-source"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["scope"] == "offline-cis" and report["incomplete"]
    assert report["outcome"] == ("findings" if result == "fail" else "incomplete")
    assert report["category_counts"] == {"1   Initial setup": {result: 1}}
    assert report["control_results"] == {"1.1": result}
    assert report["profile_id"] == profile and report["scanner_version"] == "1.4.6"
    assert report["datastream_sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    assert report["source_sha256"] == hashlib.sha256(image.read_bytes()).hexdigest()
    xml = Path(report["report_dir"]) / "results-arf.xml"
    assert main(["scan", "--results", str(xml), "--pdf", "--strict", "--json", "--output-dir", str(tmp_path)]) == 1
    replay = json.loads(capsys.readouterr().out)
    assert replay["rules"] == report["rules"] and "source_sha256" not in replay
    for data in report, replay:
        assert data["offline"] and data["incomplete"] and data["report_metadata"]["preview"]
        assert cis.COVERAGE in (Path(data["report_dir"]) / "report.txt").read_text()
        if extractor:
            text = subprocess.check_output([extractor, data["pdf"], "-"], text=True)
            assert cis.COVERAGE in " ".join(text.split())
            assert "PREVIEW" in text and "chroot://" not in text
            assert (report["source_sha256"] in text) == (data is report)


@pytest.mark.parametrize(
    "old,new,message",
    [
        ("chroot://", "host://", "expected offline"),
        ('idref="rule2"', 'idref="rule1"', "each benchmark rule"),
        ('idref="rule2"', 'idref="other"', "each benchmark rule"),
        ("cis_level1_server", "cis", "does not match"),
        ("UBUNTU_22-04", "ALMALINUX-9", "does not match"),
        ("<result>pass", "<result>unknown", "No applicable"),
    ],
)
def test_reject_invalid_evidence(tmp_path, monkeypatch, capsys, old, new, message):
    args, *_ = setup_scan(tmp_path, monkeypatch, change=lambda s: s.replace(old, new))
    assert main([*args, "--profile", "cis-l1"]) == 2
    assert message in json.loads(capsys.readouterr().out)["error"]
    assert not list((tmp_path / "reports").iterdir())


@pytest.mark.parametrize(
    "case", ["unsupported", "wrong", "missing", "empty", "content", "tool", "changed", "no-profile"]
)
def test_fail_closed(tmp_path, monkeypatch, capsys, case):
    def change(evidence):
        if case == "changed":
            image.write_bytes(bytes(513))
        return evidence

    args, image, source, _ = setup_scan(tmp_path, monkeypatch, change=change)
    if case == "unsupported":
        monkeypatch.setattr(offline_image, "_inspect_guest", lambda cmd: {"os": "ubuntu 24.04"})
    if case == "wrong":
        source.write_text(source.read_text().replace("UBUNTU_22-04", "ALMALINUX-9"))
    if case == "missing":
        source.unlink()
    if case == "content":
        source.write_text(source.read_text().replace("cis_level1_server", "cis"))
    if case == "tool":
        monkeypatch.setattr(cis.shutil, "which", lambda cmd: None)
    if case == "no-profile":
        args.extend(["--datastream", str(source)])
    else:
        args.extend(["--profile", "" if case == "empty" else "cis-l1"])
    assert main([*args, "--verify-source"]) == 2
    assert json.loads(capsys.readouterr().out)["outcome"] == "error"
    assert not list((tmp_path / "reports").glob("*"))


@pytest.mark.parametrize("ready", [True, False])
def test_mount_cleanup(tmp_path, monkeypatch, ready):
    mounted = False
    process = MagicMock()

    def launch(cmd, pass_fds, **kwargs):
        nonlocal mounted
        assert cmd[:3] == ["guestmount", "--ro", "--no-fork"]
        assert {"--format=raw", "noexec", "nodev", "nosuid"} <= set(cmd)
        if ready:
            mounted = True
            os.write(pass_fds[0], b"1")
        return process

    def unmount(cmd, **kwargs):
        nonlocal mounted
        assert cmd == ["guestunmount", str(tmp_path / "guest")]
        mounted = False

    monkeypatch.setattr(Path, "is_mount", lambda path: mounted)
    monkeypatch.setattr(cis.tempfile, "mkdtemp", lambda **kwargs: str(tmp_path))
    monkeypatch.setattr(subprocess, "Popen", launch)
    monkeypatch.setattr(subprocess, "run", unmount)
    with pytest.raises(cis.ScanError, match="probe failed" if ready else "guestmount failed"):
        with cis._mount(Path("disk.raw"), "raw"):
            raise cis.ScanError("probe failed")
    assert not mounted and not tmp_path.exists()


@pytest.mark.parametrize("status", [0, 1, 2, "timeout"])
def test_scanner_process(tmp_path, monkeypatch, status):
    xml = tmp_path / "results.xml"
    proc = MagicMock()
    if status == "timeout":
        proc.wait.side_effect = subprocess.TimeoutExpired("oscap", 1800)
        proc.poll.return_value = None
    else:
        proc.wait.return_value = proc.poll.return_value = status

    def launch(cmd, **kwargs):
        assert cmd == ["oscap-chroot", "/guest", "xccdf", "eval", "--profile", "id", "--results-arf", str(xml), "ds"]
        assert kwargs["start_new_session"] and xml.stat().st_mode & 0o777 == 0o600
        xml.write_text("result")
        return nullcontext(proc)

    kill = MagicMock()
    monkeypatch.setattr(os, "killpg", kill)
    monkeypatch.setattr(subprocess, "Popen", launch)
    with pytest.raises(cis.ScanError) if status in (1, "timeout") else nullcontext():
        cis._evaluate(Path("/guest"), Path("ds"), "id", xml)
    assert kill.called == (status == "timeout")
