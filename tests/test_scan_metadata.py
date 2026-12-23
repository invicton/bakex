# SPDX-License-Identifier: Apache-2.0
"""Verify the timing and optional target address in both PDF renderers."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from bakex.cli import main
from bakex.core.scan_metadata import assessment_seconds, format_duration
from bakex.openscap.parser import parse_arf


@pytest.mark.parametrize(
    "start,end,seconds,display",
    [
        ("2026-12-23T00:00:00", "2026-12-23T00:00:26", 26, "26s"),
        ("2026-12-23T00:00:00+05:30", "2026-12-22T19:31:03.250Z", 3663.25, "1h 1m 3.25s"),
        ("2026-12-23T00:00:00Z", "2026-12-23T00:01:03Z", 63, "1m 3s"),
        ("2026-12-23T00:00:00", "2026-12-23T00:00:00", 0, "0s"),
        ("2026-12-23T00:00:00", "2026-12-23T00:00:00.000500", 0.0005, "<1 ms"),
        ("2026-12-23T00:00:00", "2026-12-23T00:00:10Z", None, "Unavailable"),
        ("2026-12-23T00:00:10", "2026-12-23T00:00:00", None, "Unavailable"),
        ("", "", None, "Unavailable"),
        ("2026-12-23", "2026-12-24", None, "Unavailable"),
        ("badTvalue", "2026-12-23T00:00:00", None, "Unavailable"),
    ],
)
def test_duration(start, end, seconds, display):
    assert assessment_seconds(start, end) == seconds
    assert format_duration(seconds) == display


def evidence(tmp_path, *, cis=False, addresses=(), facts=""):
    xml = tmp_path / "result.xml"
    title = "CIS Server" if cis else "Other profile"
    targets = "".join(f"<target-address>{v}</target-address>" for v in addresses)
    xml.write_text(f"""<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="demo">
      <Profile id="demo"><title>{title}</title><reference>https://www.cisecurity.org/benchmark/linux</reference></Profile>
      <Rule id="r"><title>Example rule</title><reference href="https://www.cisecurity.org/benchmark/linux">1.1</reference></Rule>
      <TestResult start-time="2026-12-23T00:01:00Z" end-time="2026-12-23T00:02:10Z">
        <benchmark id="demo"/><profile idref="demo"/><target>192.0.2.99</target>{targets}
        <target-facts>{facts}</target-facts>
        <rule-result idref="r"><result>pass</result></rule-result>
      </TestResult></Benchmark>""")
    return xml


@pytest.mark.parametrize("cis", [True, False])
@pytest.mark.parametrize("opt_in", [True, False])
def test_ip_is_opt_in_and_duration_uses_original_scan(capsys, tmp_path, cis, opt_in):
    xml = evidence(tmp_path, cis=cis, addresses=["::1", "2001:db8::1", "192.0.2.10", "192.0.2.11"])
    args = ["scan", "--results", str(xml), "--pdf", "--json", "--output-dir", str(tmp_path)]
    if opt_in:
        args.append("--include-target-ip")
    assert main(args) == 0
    output = capsys.readouterr().out
    data = json.loads(output)
    assert data["scan_duration_seconds"] == 70
    assert ("target_ip" in data) == opt_in
    assert ("benchmark_profile" in data) == cis
    human = (Path(data["report_dir"]) / "report.txt").read_text()
    assert "Scan duration: 1m 10s" in human
    artifacts = [human, output]
    if shutil.which("pdftotext"):
        text = subprocess.check_output(["pdftotext", "-layout", data["pdf"], "-"], text=True).split("\f")[0]
        assert "Scan duration" in text and "1m 10s" in text
        assert ("Target VM IP" in text) == opt_in
        artifacts.append(text)
    for body in artifacts:
        assert ("192.0.2.10" in body) == opt_in
        assert all(v not in body for v in ("192.0.2.99", "192.0.2.11", "2001:db8::1"))


@pytest.mark.parametrize(
    "addresses,expected",
    [
        (["::", "::1", "127.0.0.1", "::ffff:127.0.0.1", "0.0.0.0", "fe80::1", "169.254.1.1", "224.0.0.1", "bad"], None),
        (["2001:db8::1234%secret", "2001:0db8:0:0:0:0:0:1"], "2001:db8::1"),
        (["::ffff:192.0.2.4"], "192.0.2.4"),
    ],
)
def test_target_address_filters(tmp_path, addresses, expected):
    xml = evidence(tmp_path, addresses=addresses)
    assert "target_ip" not in parse_arf(xml)
    assert parse_arf(xml, include_target_ip=True)["target_ip"] == expected


def test_local_target_fact(tmp_path, monkeypatch, capsys):
    xml = evidence(tmp_path, facts='<fact name="urn:xccdf:fact:asset:identifier:ipv4">192.0.2.36</fact>')
    monkeypatch.setattr("bakex.core.local_assessment.resolve_guest", lambda args: (xml, "demo", "lab", "lab", "Linux"))
    monkeypatch.setattr("bakex.core.local_assessment.elevate_probe", lambda args: False)

    def evaluate(content, profile, staging, *, sudo):
        return Path(shutil.copyfile(xml, staging / "results-arf.xml"))

    monkeypatch.setattr("bakex.core.scan.scan_local_datastream", evaluate)
    assert main(["scan", "local", "--include-target-ip", "--json", "--output-dir", str(tmp_path)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["target_ip"] == "192.0.2.36" and data["scan_duration_seconds"] == 70


@pytest.mark.parametrize(
    "options",
    [
        ["local", "--production-safe"],
        ["local", "--private"],
        ["--image", "disk", "--format", "raw"],
        ["--archive", "app.tar"],
        ["--results", "results.xml"],
    ],
)
def test_ip_rejected_outside_guest_pdfs(tmp_path, capsys, options):
    assert main(["scan", *options, "--include-target-ip", "--json", "--output-dir", str(tmp_path)]) == 2
    assert json.loads(capsys.readouterr().out)["outcome"] == "error"
    assert not list(tmp_path.iterdir())


def test_offline_xml_never_reports_scanner_address(tmp_path, capsys):
    xml = evidence(
        tmp_path, addresses=["192.0.2.7"], facts='<fact name="urn:xccdf:fact:identifier">chroot:///guest</fact>'
    )
    assert (
        main(["scan", "--results", str(xml), "--pdf", "--include-target-ip", "--json", "--output-dir", str(tmp_path)])
        == 2
    )
    error = json.loads(capsys.readouterr().out)["error"]
    assert "offline" in error and "192.0.2.7" not in error
    assert list(tmp_path.iterdir()) == [xml]


def test_missing_evidence_shows_unavailable(tmp_path, capsys):
    xml = evidence(tmp_path, addresses=["127.0.0.1", "::1"])
    xml.write_text(xml.read_text().replace('start-time="2026-12-23T00:01:00Z"', ""))
    assert (
        main(["scan", "--results", str(xml), "--pdf", "--include-target-ip", "--json", "--output-dir", str(tmp_path)])
        == 0
    )
    data = json.loads(capsys.readouterr().out)
    assert data["target_ip"] is None and data["scan_duration_seconds"] is None
    human = (Path(data["report_dir"]) / "report.txt").read_text()
    assert "Scan duration: Unavailable" in human and "Target VM IP: Unavailable" in human
