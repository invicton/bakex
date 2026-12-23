# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Vamshi Krishna Santhapuri
"""Parse ARF/XCCDF XML result files into structured Python dicts."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from ipaddress import IPv6Address, ip_address
from pathlib import Path

from bakex.openscap.benchmark import enrich

# XML namespace prefixes used by OpenSCAP ARF output
_NS = {
    "arf": "http://scap.nist.gov/schema/asset-reporting-format/1.1",
    "xccdf": "http://checklists.nist.gov/xccdf/1.2",
    "oval": "http://oval.mitre.org/XMLSchema/oval-results-5",
    "dc": "http://purl.org/dc/elements/1.1/",
}

RESULT_PASS = "pass"
RESULT_FAIL = "fail"
RESULT_NOT_CHECKED = "notchecked"
RESULT_NOT_APPLICABLE = "notapplicable"
RESULT_ERROR = "error"


def _target_ip(result: ET.Element, facts: list[ET.Element]) -> str | None:
    """Read one address from this assessment only. Never resolve a name on the renderer."""
    candidates = result.findall("xccdf:target-address", _NS)
    names = {"urn:xccdf:fact:asset:identifier:ipv4", "urn:xccdf:fact:asset:identifier:ipv6"}
    candidates.extend(fact for fact in facts if fact.get("name") in names)
    ipv6 = None
    for item in candidates:
        raw = (item.text or "").strip()
        if "%" in raw:  # Avoid copying interface names or zone IDs.
            continue
        try:
            addr = ip_address(raw)
        except ValueError:
            continue
        if isinstance(addr, IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
            continue
        if addr.version == 4:
            if not addr.is_reserved:
                return str(addr)
        elif ipv6 is None:
            ipv6 = str(addr)
    return ipv6


def parse_arf(
    arf_path: Path, *, require_single: bool = False, expected_root: Path | None = None, include_target_ip: bool = False
) -> dict:
    """Parse an ARF XML file and return a summary dict.

    Returns:
        {
            "benchmark_id": str,
            "profile_id": str,
            "start_time": str,
            "end_time": str,
            "score": float | None,
            "rules": [{"id": str, "result": str, "severity": str, "title": str}],
            "counts": {"pass": int, "fail": int, "error": int, "notchecked": int, ...},
        }
    """
    tree = ET.parse(arf_path)
    root = tree.getroot()

    # Locate the TestResult element inside the ARF
    results = _test_results(root)
    if require_single and len(results) > 1:
        raise ValueError("This file contains multiple assessments. Supply a single XCCDF TestResult or ARF report.")
    test_result = next(iter(results), None)
    if test_result is None:
        raise ValueError(f"No xccdf:TestResult found in {arf_path}")

    benchmark_el = test_result.find("xccdf:benchmark", _NS)
    profile_el = test_result.find("xccdf:profile", _NS)
    score_el = test_result.find("xccdf:score", _NS)

    titles = {}
    for rule in root.iter("{http://checklists.nist.gov/xccdf/1.2}Rule"):
        title = rule.find("xccdf:title", _NS)
        if title is not None:
            titles[rule.get("id")] = " ".join("".join(title.itertext()).split())
    rules = _parse_rule_results(test_result, titles)
    counts: dict[str, int] = {}
    for rule in rules:
        counts[rule["result"]] = counts.get(rule["result"], 0) + 1

    report = {
        "benchmark_id": benchmark_el.get("id", "") if benchmark_el is not None else "",
        "profile_id": profile_el.get("idref", "") if profile_el is not None else "",
        "start_time": test_result.get("start-time", ""),
        "end_time": test_result.get("end-time", ""),
        "score": float(score_el.text) if score_el is not None and score_el.text else None,
        "rules": rules,
        "counts": counts,
    }
    facts = test_result.findall("xccdf:target-facts/xccdf:fact", _NS)
    identifiers = [f.text or "" for f in facts if f.get("name") == "urn:xccdf:fact:identifier"]
    if expected_root is not None and identifiers != [f"chroot://{expected_root}"]:
        raise ValueError("OpenSCAP did not identify the expected offline filesystem")
    if any(identifier.startswith("chroot://") for identifier in identifiers):
        report["offline"] = True
        report["scanner_version"] = next(
            (f.text for f in facts if f.get("name") == "urn:xccdf:fact:scanner:version" and f.text), "unknown"
        )
    if include_target_ip:
        if report.get("offline"):
            raise ValueError("An offline filesystem has no running VM IP. Omit --include-target-ip.")
        report["target_ip"] = _target_ip(test_result, facts)
    enrich(report, root, result=test_result)
    return report


def _test_results(root: ET.Element) -> list[ET.Element]:
    if root.tag == "{http://checklists.nist.gov/xccdf/1.2}TestResult":
        return [root]
    if root.tag == "{http://scap.nist.gov/schema/asset-reporting-format/1.1}asset-report-collection":
        return root.findall("arf:reports/arf:report/arf:content//xccdf:TestResult", _NS)
    return root.findall("xccdf:TestResult", _NS)


def _parse_rule_results(test_result: ET.Element, titles: dict) -> list[dict]:
    rules = []
    for rr in test_result.findall("xccdf:rule-result", _NS):
        result_el = rr.find("xccdf:result", _NS)
        rules.append(
            {
                "id": rr.get("idref", ""),
                "severity": rr.get("severity", "unknown"),
                "result": result_el.text.strip() if result_el is not None and result_el.text else "unknown",
                "title": titles.get(rr.get("idref"), ""),
            }
        )
    return rules


def compute_delta(baseline: dict, current: dict) -> dict:
    """Compare two parsed scan results and return a delta report.

    Returns:
        {
            "new_failures": [rule_id, ...],
            "fixed": [rule_id, ...],
            "unchanged_failures": [rule_id, ...],
            "score_delta": float | None,
        }
    """
    baseline_fails = {r["id"] for r in baseline["rules"] if r["result"] == RESULT_FAIL}
    current_fails = {r["id"] for r in current["rules"] if r["result"] == RESULT_FAIL}

    score_delta: float | None = None
    if baseline.get("score") is not None and current.get("score") is not None:
        score_delta = current["score"] - baseline["score"]

    return {
        "new_failures": sorted(current_fails - baseline_fails),
        "fixed": sorted(baseline_fails - current_fails),
        "unchanged_failures": sorted(baseline_fails & current_fails),
        "score_delta": score_delta,
    }
