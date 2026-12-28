# SPDX-License-Identifier: Apache-2.0
"""Self-contained SSM guest program. Only a small summary goes over SSM stdout."""

import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

NS = "{http://checklists.nist.gov/xccdf/1.2}"


def summarize(xml, config, exit_code):
    root = ET.fromstring(xml)
    if root.tag not in (NS + "Benchmark", NS + "TestResult"):
        raise ValueError("Expected XCCDF 1.2 results")
    results = list(root.iter(NS + "TestResult"))
    if len(results) != 1:
        raise ValueError("Expected one XCCDF assessment")
    result = results[0]
    profiles = result.findall(NS + "profile")
    if len(profiles) != 1 or profiles[0].get("idref") != config["profile"]:
        raise ValueError("Unexpected OpenSCAP profile")
    benchmarks = result.findall(NS + "benchmark")
    benchmark = root.get("id") if root.tag == NS + "Benchmark" else None
    if len(benchmarks) > 1:
        raise ValueError("Ambiguous benchmark")
    if benchmarks and benchmarks[0].get("id"):
        ref = benchmarks[0].get("id")
        if benchmark and ref != benchmark:
            raise ValueError("Inconsistent benchmark")
        benchmark = ref
    if config["benchmark"] and config["benchmark"] != benchmark:
        raise ValueError("Unexpected OpenSCAP benchmark")

    counts = Counter()
    failures = Counter()
    selected = config["controls"]
    pending = {key for key, enabled in selected.items() if enabled}
    for rule in result.findall(NS + "rule-result"):
        rule_id = rule.get("idref", "").strip()
        values = rule.findall(NS + "result")
        if not rule_id or len(values) != 1:
            raise ValueError("Invalid rule evidence")
        status = (values[0].text or "").strip()
        if status not in ("pass", "fail", "notselected", "notapplicable"):
            raise ValueError("Incomplete rule evidence")
        if rule_id in selected:
            if selected[rule_id] and status not in ("pass", "fail"):
                raise ValueError("Required control was not measured")
            if not selected[rule_id] and status != "notselected":
                raise ValueError("Control was not deselected")
            pending.discard(rule_id)
        counts[status] += 1
        if status == "fail":
            severity = rule.get("severity")
            failures[severity if severity in ("low", "medium", "high", "critical") else "unknown"] += 1
    if pending or not (counts["pass"] or counts["fail"]):
        raise ValueError("Missing evaluated controls")
    if exit_code != (2 if counts["fail"] else 0):
        raise ValueError("OpenSCAP exit code disagrees with rule results")
    return {
        "profile": config["profile"],
        "benchmark": benchmark,
        "counts": dict(counts),
        "failures": dict(failures),
        "exit_code": exit_code,
        "sha256": hashlib.sha256(xml).hexdigest(),
    }


def scan(config):
    with tempfile.TemporaryDirectory(prefix="bakex-scan-") as directory:
        results = Path(directory) / "results.xml"
        command = ["oscap", "xccdf", "eval", "--profile", config["profile"]]
        if config["tailoring"]:
            tailoring = Path(directory) / "tailoring.xml"
            tailoring.write_text(config["tailoring"], encoding="utf-8")
            command.extend(["--tailoring-file", str(tailoring)])
        command.extend(["--results", str(results), config["datastream"]])
        # Never reuse an old results file or mix scanner progress with the SSM receipt.
        run = subprocess.run(command, stdout=subprocess.DEVNULL, timeout=540)
        if run.returncode not in (0, 2):
            raise ValueError(f"OpenSCAP failed with exit code {run.returncode}")
        return summarize(results.read_bytes(), config, run.returncode)


if __name__ == "__main__":
    try:
        print(json.dumps(scan(json.loads(base64.b64decode(sys.argv[1])))))
    except (OSError, ValueError, ET.ParseError, subprocess.TimeoutExpired) as exc:
        sys.exit("BakeX assessment failed: " + str(exc))
