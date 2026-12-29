# SPDX-License-Identifier: Apache-2.0
"""Profile-specific control mappings, aggregation and navigation in guest PDFs."""

import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

import pytest

from bakex.cli import main
from bakex.core.cis_report import _plan
from bakex.openscap.benchmark import enrich
from bakex.openscap.parser import parse_arf

BENCHMARK = "xccdf_org.ssgproject.content_benchmark_UBUNTU_22-04"
PROFILE = "xccdf_org.ssgproject.content_profile_cis_level1_server"
URL = "https://www.cisecurity.org/benchmark/ubuntu_linux"


def assessment(tmp_path, rows, *, title="CIS Ubuntu Linux 22.04 Level 1 - Server", profile=PROFILE, reference=URL):
    definitions, results = [], []
    for i, (status, numbers) in enumerate(rows):
        refs = "".join(f'<reference href="{URL}/">{n}</reference>' for n in numbers)
        definitions.append(f"""<Rule id="rule_{i}"><title>{escape(f"Test & control {i}")}</title>
        <reference href="https://www.cisecurity.org/controls/">22.1</reference>
        <reference href="https://www.cisecurity.org/benchmark/debian_linux/">33.2</reference>
        {refs}</Rule>""")
        results.append(f'<rule-result idref="rule_{i}" severity="medium"><result>{status}</result></rule-result>')
    path = tmp_path / "scan.xml"
    path.write_text(f"""<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="{BENCHMARK}">
       <version>0.1.81</version>
       <Profile id="{PROFILE}"><version>2.0.0</version><title>{title}</title>
       <reference>{reference}</reference></Profile>
       {"".join(definitions)}
       <TestResult end-time="2026-12-11T20:05:45"><benchmark id="{BENCHMARK}"/>
       <profile idref="{profile}"/>{"".join(results)}</TestResult></Benchmark>""")
    return path


def test_references_use_matching_profile_not_controls_framework(tmp_path):
    xml = assessment(
        tmp_path,
        [
            ("pass", ["5.1.10", "5.1.2", "5.1.2"]),
            ("fail", ["5.1.2"]),
            ("notapplicable", ["5.1.10"]),
            ("notchecked", ["6.1"]),
            ("pass", ["6.1"]),
            ("notselected", ["2.1"]),
            ("notapplicable", ["7.2"]),
            ("pass", ["x.7", "1", "2.3?"]),
        ],
    )
    report = parse_arf(xml)
    assert report["rules"][0]["control_ids"] == ["5.1.2", "5.1.10"]
    assert report["rules"][-1]["control_ids"] == []
    assert report["control_results"] == {"5.1.2": "fail", "5.1.10": "pass", "6.1": "other", "7.2": "notapplicable"}
    assert report["control_counts"] == {"fail": 1, "pass": 1, "other": 1, "notapplicable": 1}
    assert report["category_counts"]["5   Access control"] == {"pass": 1, "fail": 1, "notapplicable": 1}
    assert sum(sum(v.values()) for v in report["category_counts"].values()) == 7
    assert report["benchmark_profile"]["version"] == "2.0.0"
    assert report["benchmark_profile"]["content_version"] == "0.1.81"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"profile": "other"},
        {"title": "Different policy"},
        {"reference": "https://www.cisecurity.org/controls/"},
        {"reference": "https://other.example/benchmark/ubuntu_linux/"},
    ],
)
def test_unrelated_profile_has_no_mapping(tmp_path, kwargs):
    report = parse_arf(assessment(tmp_path, [("pass", ["1.1"])], **kwargs))
    assert "benchmark_profile" not in report
    assert "control_ids" not in report["rules"][0]


def test_ambiguous_content_and_mismatched_title(tmp_path):
    xml = assessment(tmp_path, [("pass", ["1.1"])])
    root = ET.parse(xml).getroot()
    d = {
        "benchmark_id": BENCHMARK,
        "profile_id": PROFILE,
        "rules": [{"id": "rule_0", "title": "Mismatch", "result": "pass"}],
    }
    with pytest.raises(ValueError, match="mismatch"):
        enrich(d, root)
    d.pop("benchmark_profile", None)
    outer = ET.Element("data-stream")
    outer.extend([root, root])
    enrich(d, outer)
    assert "benchmark_profile" not in d


def test_separate_datastream_with_live_results(tmp_path):
    from bakex.core.scan import _os_report

    ds = assessment(tmp_path, [("pass", ["1.1"])])
    root = ET.parse(ds).getroot()
    result = tmp_path / "raw.xml"
    ET.ElementTree(root.find("{*}TestResult")).write(result)
    assert "benchmark_profile" not in _os_report(result)
    enriched = _os_report(result, ds)
    assert enriched["control_results"] == {"1.1": "pass"}
    assert enriched["benchmark_profile"]["source"] == "matched datastream"


@pytest.mark.parametrize("failure", [True, False])
def test_index_navigation_and_totals(tmp_path, capsys, failure):
    rows = [("pass", [f"5.2.{i}"]) for i in range(1, 56)]
    if failure:
        rows.extend([("fail", ["5.2.3"]), ("fail", ["7.1"])])
    rows.append(("notselected", ["6.3"]))
    xml = assessment(tmp_path, rows)
    args = [
        "scan",
        "--results",
        str(xml),
        "--pdf",
        "--json",
        "--strict",
        "--output-dir",
        str(tmp_path),
        "--label",
        "lab-01",
    ]
    assert main(args) == int(failure)
    report = json.loads(capsys.readouterr().out)
    pdf = Path(report["pdf"])
    assert pdf.exists() and report["label"] == "lab-01"
    pages, contents = _plan(report)
    assert contents[0][1] == 5 and contents[-1][2] == 4 + len(pages) == report["report_metadata"]["pages"]
    assert report["control_counts"]["pass"] == 55 - int(failure)
    assert sum(len(rows) for _, rows in pages) == len(report["rules"])
    if shutil.which("pdftotext"):
        text = subprocess.check_output(["pdftotext", "-layout", str(pdf), "-"], text=True).split("\f")
        assert len(text) - 1 == report["report_metadata"]["pages"]
        assert "Table of contents" in text[0] and "2026-12-11T20:05:45" in text[0]
        assert "lab-01" in text[0] and "v2.0.0" in text[0]
        assert ("No failed rules to plot" in text[1]) != failure
        assert "CIS control index" in text[2] and "5.2.3" in text[2]
        assert "5.2.55" in text[3] and "6.3" not in text[3]
        assert "5.2.3" in text[4] and "Test & control" in text[4]
        assert "EXCLUDED" in text[-2] and "pass=55" in text[-2]
        for name, start, end, _ in contents:
            assert all(" ".join(name.split()) in " ".join(t.split()) for t in text[start - 1 : end])
    if shutil.which("qpdf"):
        subprocess.run(["qpdf", "--check", str(pdf)], check=True, capture_output=True)


def test_long_contents_and_unmapped_rules(tmp_path, capsys):
    rows = [("fail", [f"{i}.2"]) for i in range(1, 15)] + [("pass", [])]
    path = assessment(tmp_path, rows)
    assert main(["scan", "--results", str(path), "--pdf", "--output-dir", str(tmp_path), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    pages, contents = _plan(report)
    assert contents[0][1] == 5
    assert contents[-1][0] == "Unmapped rules"
    assert len(pages) == 15 and report["report_metadata"]["pages"] == 19


def test_saved_pdf_cannot_override_evidence(tmp_path, capsys):
    path = assessment(tmp_path, [("pass", ["1.1"])])
    assert main(["scan", "--results", str(path), "--pdf", "--profile", "cis", "--json"]) == 2
    assert "embedded" in json.loads(capsys.readouterr().out)["error"]


def test_quick_start_command_matches_first_run_guides():
    root = Path(__file__).resolve().parents[1]
    command = "bakex scan --results examples/scans/sample-cis-mapping.xml --pdf --label demo"
    for path in ("README.md", "docs/scan-first.md", ".github/ISSUE_TEMPLATE/first_run.yml", "AGENTS.md", "llms.txt"):
        assert command in (root / path).read_text(), f"Check the first-run command in {path}"


def test_quick_start_cis_example(tmp_path, capsys):
    from bakex import __version__

    sample = Path(__file__).resolve().parents[1] / "examples/scans/sample-cis-mapping.xml"
    assert (
        main(["scan", "--results", str(sample), "--pdf", "--label", "demo", "--json", "--output-dir", str(tmp_path)])
        == 0
    )
    data = json.loads(capsys.readouterr().out)
    assert data["counts"] == {"pass": 2, "fail": 1}
    assert data["control_results"] == {"1.4.1": "fail", "7.1.11": "pass"}
    assert data["control_counts"] == {"pass": 1, "fail": 1}
    assert data["report_metadata"]["bakex_version"] == __version__
    assert data["report_metadata"]["pages"] == 5
    assert Path(data["pdf"]).is_file()
