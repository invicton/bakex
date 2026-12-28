# SPDX-License-Identifier: Apache-2.0
"""Resolve recommendation numbers from the selected XCCDF profile's benchmark."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from urllib.parse import urlsplit

X = "{http://checklists.nist.gov/xccdf/1.2}"
# Short display labels for verified benchmark editions only.
_CIS_LINUX_V2 = {
    "1": "Initial setup",
    "2": "Services",
    "3": "Network configuration",
    "4": "Host firewall",
    "5": "Access control",
    "6": "Logging and auditing",
    "7": "System maintenance",
}


def _benchmark_path(url: str) -> str | None:
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or parsed.netloc.lower() not in {"www.cisecurity.org", "cisecurity.org"}:
        return None
    path = parsed.path.rstrip("/")
    # /controls/ denotes another taxonomy, even when the numbers look similar.
    return path if re.fullmatch(r"/benchmark/[a-zA-Z0-9_-]+", path) else None


def _title(element: ET.Element) -> str:
    title = element.find(X + "title")
    return " ".join("".join(title.itertext()).split()) if title is not None else ""


def number_key(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in value.split("."))


def enrich(report: dict, root: ET.Element, *, result: ET.Element | None = None) -> None:
    """Attach only references supported by unambiguous benchmark and profile evidence."""
    benchmarks = [b for b in root.iter(X + "Benchmark") if b.get("id") == report["benchmark_id"]]
    if result is not None:
        enclosing = [b for b in benchmarks if result in b.findall(X + "TestResult")]
        benchmarks = enclosing or benchmarks
    if len(benchmarks) != 1:
        return
    benchmark = benchmarks[0]
    profiles = [p for p in benchmark.findall(X + "Profile") if p.get("id") == report["profile_id"]]
    if len(profiles) != 1:
        return
    profile = profiles[0]
    paths = {
        path for ref in profile.findall(X + "reference") if (path := _benchmark_path(ref.get("href") or ref.text or ""))
    }
    title = _title(profile)
    if len(paths) != 1 or not re.search(r"\bCIS\b", title, re.I):
        return

    version = (profile.findtext(X + "version") or "").strip()
    report["benchmark_profile"] = {
        "title": title,
        "version": version,
        "content_version": (benchmark.findtext(X + "version") or "").strip(),
        "source": "embedded" if result is not None else "matched datastream",
    }
    definitions = {}
    for definition in benchmark.iter(X + "Rule"):
        identifier = definition.get("id")
        definitions[identifier] = None if identifier in definitions else definition
    for rule in report["rules"]:
        definition = definitions.get(rule["id"])
        ids = set()
        if definition is not None:
            official = _title(definition)
            if result is None and (not official or (rule["title"] and rule["title"] != official)):
                raise ValueError("Rule title mismatch in the supplied benchmark.")
            rule["title"] = official or rule["title"]
            for ref in definition.findall(X + "reference"):
                if _benchmark_path(ref.get("href", "")) not in paths:
                    continue
                value = (ref.text or "").strip()
                if re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,8}", value):
                    ids.add(value)
        rule["control_ids"] = sorted(ids, key=number_key)
    summarize(report)


def _status(results: set[str]) -> str:
    if "fail" in results:
        return "fail"
    if results - {"pass", "notapplicable"}:
        return "other"
    return "pass" if "pass" in results else "notapplicable"


def summarize(report: dict) -> None:
    """Each selected rule counts once. Each CIS number receives a separate roll-up."""
    labels = {}
    if (report["benchmark_id"], report["benchmark_profile"]["version"]) in {
        ("xccdf_org.ssgproject.content_benchmark_UBUNTU_22-04", "2.0.0"),
        ("xccdf_org.ssgproject.content_benchmark_ALMALINUX-9", "2.0.0"),
    }:
        labels = _CIS_LINUX_V2
    outcomes = defaultdict(set)
    categories = defaultdict(Counter)
    for rule in report["rules"]:
        if rule["result"] == "notselected":
            continue
        ids = rule["control_ids"]
        chapter = ids[0].split(".")[0] if ids else ""
        category = f"{chapter}   {labels.get(chapter, 'Benchmark section')}" if chapter else "Unmapped rules"
        rule["category"] = category
        categories[category][rule["result"]] += 1
        for identifier in ids:
            outcomes[identifier].add(rule["result"])
    controls = {key: _status(outcomes[key]) for key in sorted(outcomes, key=number_key)}
    report["control_results"] = controls
    report["control_counts"] = dict(Counter(controls.values()))
    report["category_counts"] = {name: dict(values) for name, values in categories.items()}
