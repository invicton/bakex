# SPDX-License-Identifier: Apache-2.0
import io
import json
import tarfile
from pathlib import Path

import pytest

from bakex.cli import main

SAMPLE = Path(__file__).resolve().parents[1] / "examples/scans/sample-xccdf.xml"
INCOMPLETE = Path(__file__).resolve().parents[1] / "examples/scans/incomplete-xccdf.xml"


def invoke(tmp_path, capsys, *args):
    result = main(["scan", *map(str, args), "--json", "--output-dir", str(tmp_path / "reports")])
    return result, json.loads(capsys.readouterr().out)


def test_saved_assessment_retains_all_rules_and_evidence(tmp_path, capsys):
    code, report = invoke(tmp_path, capsys, "--results", SAMPLE, "--strict")
    assert code == 1
    assert report["counts"] == {"fail": 1, "pass": 1}
    assert not report["incomplete"]
    directory = Path(report["report_dir"])
    assert json.loads((directory / "report.json").read_text()) == report
    assert "Disable empty passwords in SSH" in (directory / "report.txt").read_text()
    code, second = invoke(tmp_path, capsys, "--results", SAMPLE)
    assert code == 0 and second["report_dir"] != report["report_dir"]


def test_incomplete_example_retains_pass_and_notchecked(tmp_path, capsys):
    code, report = invoke(tmp_path, capsys, "--results", INCOMPLETE, "--strict")
    assert code == 1
    assert report["outcome"] == "incomplete"
    assert report["incomplete"] is True
    assert report["counts"] == {"pass": 1, "notchecked": 1}
    results = {rule["id"]: rule["result"] for rule in report["rules"]}
    assert results == {
        "xccdf_org.example_rule_log_permissions": "pass",
        "xccdf_org.example_rule_ssh_empty_passwords": "notchecked",
    }

    code, relaxed = invoke(tmp_path, capsys, "--results", INCOMPLETE)
    assert code == 0
    assert relaxed["outcome"] == "incomplete"
    assert relaxed["incomplete"] is True


@pytest.mark.parametrize("result", ["error", "notchecked", "notapplicable", "notselected", "unknown"])
def test_no_pass_from_unevaluated_rules(tmp_path, capsys, result):
    xml = tmp_path / "test.xml"
    xml.write_text(
        f'<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2"><rule-result idref="r">'
        f"<result>{result}</result></rule-result></TestResult>"
    )
    code, report = invoke(tmp_path, capsys, "--results", xml, "--strict")
    assert (code, report["outcome"]) == (1, "incomplete")


def test_multiple_assessments_are_ambiguous(tmp_path, capsys):
    xml = tmp_path / "history.xml"
    xml.write_text('<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"><TestResult/><TestResult/></Benchmark>')
    code, report = invoke(tmp_path, capsys, "--results", xml)
    assert code == 2 and "multiple assessments" in report["error"]
    assert not list((tmp_path / "reports").iterdir())


@pytest.mark.parametrize(
    ("user", "status"),
    [
        ("123:456", "pass"),
        ("root", "findings"),
        ("", "findings"),
        ("0:100", "findings"),
        ("5:0", "findings"),
        ("4294967295:9", "findings"),
    ],
)
def test_archive_checks_final_config_without_running_image(tmp_path, capsys, user, status):
    path = tmp_path / "archive.tar"
    with tarfile.open(path, "w") as tar:
        for name, data in [
            ("manifest.json", [{"Config": "config.json"}]),
            ("config.json", {"os": "linux", "config": {"User": user}}),
        ]:
            raw = json.dumps(data).encode()
            member = tarfile.TarInfo(name)
            member.size = len(raw)
            tar.addfile(member, io.BytesIO(raw))
    code, report = invoke(tmp_path, capsys, "--archive", path, "--strict")
    assert report["outcome"] == status
    assert report["scope"] == "container-runtime-identity"
    assert code == (0 if status == "pass" else 1)


def test_malformed_archive_has_no_report(tmp_path, capsys):
    path = tmp_path / "bad.tar"
    path.write_text("bad")
    code, report = invoke(tmp_path, capsys, "--archive", path)
    assert code == 2 and report["outcome"] == "error"
    assert list((tmp_path / "reports").iterdir()) == []


def test_live_scan_keeps_native_evidence_and_passes_findings(tmp_path, capsys, monkeypatch):
    import subprocess

    def evaluate(command, **kwargs):
        assert command[:5] == ["oscap", "xccdf", "eval", "--profile", "example"]
        assert "--remediate" not in command
        Path(command[command.index("--results-arf") + 1]).write_bytes(SAMPLE.read_bytes())
        Path(command[command.index("--report") + 1]).write_text("<html></html>")
        return subprocess.CompletedProcess(command, 2, "", "")

    monkeypatch.setattr("bakex.openscap.scanner.subprocess.run", evaluate)
    code, report = invoke(tmp_path, capsys, "--local", SAMPLE, "--profile", "example")
    assert code == 0 and report["outcome"] == "findings"
    assert (Path(report["report_dir"]) / "results-arf.xml").is_file()


@pytest.mark.parametrize("args", [("--local", SAMPLE), ("--results", SAMPLE, "--profile", "irrelevant")])
def test_invalid_profile_usage(tmp_path, capsys, args):
    code, report = invoke(tmp_path, capsys, *args)
    assert code == 2 and "together" in report["error"]


@pytest.mark.parametrize("custom", [True, False])
def test_local_guest_pdf(tmp_path, monkeypatch, capsys, custom):
    import shutil
    import subprocess

    from bakex.core import local_assessment

    monkeypatch.setattr(
        local_assessment.platform, "freedesktop_os_release", lambda: {"ID": "ubuntu", "VERSION_ID": "22.04"}
    )
    monkeypatch.setattr(local_assessment, "UBUNTU_CONTENT", SAMPLE)
    monkeypatch.setattr(local_assessment.shutil, "which", lambda _: "/usr/bin/oscap")

    def evaluate(content, profile, staging, *, sudo):
        assert content == SAMPLE and profile == local_assessment.UBUNTU_PROFILE and not sudo
        return Path(shutil.copyfile(SAMPLE, staging / "results-arf.xml"))

    monkeypatch.setattr("bakex.core.scan.scan_local_datastream", evaluate)
    output = tmp_path / "audit.pdf"
    options = ["--output", str(output)] if custom else ["--output-dir", str(tmp_path)]
    args = ["scan", "local", "--json", "--strict", "--label", "prod/web", "--privilege", "never", *options]
    assert main(args) == 1
    report = json.loads(capsys.readouterr().out)
    from datetime import datetime, timedelta

    from bakex import __version__

    metadata = report["report_metadata"]
    assert metadata["bakex_version"] == __version__
    assert datetime.fromisoformat(metadata["generated_at"]).utcoffset() == timedelta(0)
    pdf = Path(report["pdf"])
    assert pdf.read_bytes().startswith(b"%PDF-")
    assert (Path(report["report_dir"]) / pdf.with_suffix(".xml").name).is_file()
    if custom:
        assert pdf == output
        original = pdf.read_bytes()
        assert main(args) == 2 and pdf.read_bytes() == original
    else:
        assert pdf.name.startswith("prod-web-")
    if Path("/usr/bin/pdftotext").exists():
        text = subprocess.check_output(["/usr/bin/pdftotext", str(pdf), "-"], text=True)
        assert metadata["generated_at"] in text and f"BakeX {__version__}" in text
        assert "fail=1" in text and "Disable empty passwords" in text


def test_local_guest_prompt_free_privilege(monkeypatch):
    from argparse import Namespace

    from bakex.core import local_assessment

    monkeypatch.setattr(local_assessment.os, "geteuid", lambda: 1000)
    args = Namespace(privilege=None, json=False, non_interactive=True)
    assert not local_assessment.elevate_probe(args)
    args.privilege = "require"
    calls = []
    from subprocess import CompletedProcess

    def denied(argv, **kwargs):
        calls.append(argv)
        return CompletedProcess(argv, 1)

    monkeypatch.setattr(local_assessment.subprocess, "run", denied)
    with pytest.raises(ValueError, match="sudo authorization unavailable"):
        local_assessment.elevate_probe(args)
    assert calls == [["sudo", "-n", "-v"]]


@pytest.mark.parametrize("answer", ["e", "c", "q"])
def test_local_privilege_prompt(monkeypatch, answer):
    from argparse import Namespace
    from subprocess import CompletedProcess

    from bakex.core import local_assessment as local

    stdin = io.StringIO(answer + "\n")
    monkeypatch.setattr(stdin, "isatty", lambda: True)
    monkeypatch.setattr(local.sys, "stdin", stdin)
    monkeypatch.setattr(local.sys.stderr, "isatty", lambda: True)
    monkeypatch.setattr(local.os, "geteuid", lambda: 1000)
    calls = []

    def authenticate(argv, **kwargs):
        calls.append(argv)
        return CompletedProcess(argv, 0)

    monkeypatch.setattr(local.subprocess, "run", authenticate)
    args = Namespace(privilege=None, json=False, non_interactive=False)
    if answer == "q":
        with pytest.raises(ValueError, match="cancelled"):
            local.elevate_probe(args)
    else:
        assert local.elevate_probe(args) == (answer == "e")
    assert calls == ([["sudo", "-v"]] if answer == "e" else [])


def test_alma_guest_uses_native_content_only_for_major_9(monkeypatch):
    from argparse import Namespace

    from bakex.core import local_assessment as local

    release = {"ID": "almalinux", "VERSION_ID": "9.9"}
    monkeypatch.setattr(local.platform, "freedesktop_os_release", lambda: release)
    monkeypatch.setattr(local, "ALMA_CONTENT", SAMPLE)
    monkeypatch.setattr(local.shutil, "which", lambda _: "/usr/bin/oscap")
    args = Namespace(datastream=None, profile=None, label="test")
    assert local.resolve_guest(args)[:2] == (SAMPLE, "xccdf_org.ssgproject.content_profile_cis_server_l1")
    release["VERSION_ID"] = "10.3"
    with pytest.raises(ValueError, match="Automatic profile"):
        local.resolve_guest(args)
