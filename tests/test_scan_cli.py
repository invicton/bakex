# SPDX-License-Identifier: Apache-2.0
import io
import json
import tarfile
from pathlib import Path

import pytest

from bakex.cli import main

SAMPLE = Path(__file__).resolve().parents[1] / "examples/scans/sample-xccdf.xml"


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
