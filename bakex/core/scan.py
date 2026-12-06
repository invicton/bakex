# SPDX-License-Identifier: Apache-2.0
"""First-run scan workflow for local evidence and live OpenSCAP assessments."""

from __future__ import annotations

import argparse
import json
import math
import sys
import tarfile
import tempfile
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

from bakex.openscap.image_config import has_nonroot_identity, read_runtime_identity
from bakex.openscap.parser import parse_arf
from bakex.openscap.scanner import ScanError, scan_local_datastream

_SEVERITIES = ("critical", "high", "medium", "low")


def _archive_report(path: Path) -> dict:
    image_id, user = read_runtime_identity(path)
    status = "pass" if has_nonroot_identity(user) else "fail"
    return {
        "scope": "container-runtime-identity",
        "image_id": image_id,
        "configured_user": user,
        "counts": {status: 1},
        "rules": [
            {
                "id": "explicit-nonroot-uid-gid",
                "severity": "high",
                "title": "Declare a nonzero numeric UID and GID in the final image stage",
                "result": status,
            }
        ],
        "next_step": "Set USER to an appropriate nonzero UID:GID in the final Containerfile stage, then rebuild and rescan."
        if status == "fail"
        else "Test the image with its configured user and check application file permissions.",
    }


def _os_report(path: Path) -> dict:
    report = parse_arf(path, require_single=True)
    if not report["rules"] or any(not rule["id"] for rule in report["rules"]):
        raise ValueError("Expected XCCDF rule results with rule IDs.")
    if report["score"] is not None and not math.isfinite(report["score"]):
        raise ValueError("Invalid XCCDF score.")
    report["scope"] = "openscap-configuration"
    if report["counts"].get("fail"):
        report["next_step"] = (
            "Review the failed rule IDs, update the OS hardening recipe, then rebuild and rescan with the same profile."
        )
    else:
        report["next_step"] = (
            "Review assessment coverage and applicability, then repeat this profile after changes to the image."
        )
    return report


def _text(report: dict) -> str:
    lines = [f"BakeX scan — {report['outcome']} ({report['scope']})"]
    if report.get("profile_id"):
        lines.append(f"Profile: {report['profile_id']}")
    if "configured_user" in report:
        lines.append(f"Configured user: {report['configured_user']!r}")
    lines.append("Rule results: " + ", ".join(f"{k}={v}" for k, v in sorted(report["counts"].items())))
    issues = [r for r in report["rules"] if r["result"] not in ("pass", "notapplicable", "notselected", "fixed")]
    issues.sort(key=lambda r: (_SEVERITIES.index(r["severity"]) if r["severity"] in _SEVERITIES else 4, r["id"]))
    for rule in issues:
        lines.append(f"[{rule['severity']}] {rule['result']}  {rule['id']}  {rule['title']}".rstrip())
    lines.extend([report["next_step"], f"Report directory: {report['report_dir']}"])
    return "\n".join(lines)


def scan_command(args: argparse.Namespace) -> int:
    try:
        if bool(args.local) != bool(args.profile):
            raise ValueError("--local and --profile must be used together")
        parent = args.output_dir.resolve()
        parent.mkdir(parents=True, exist_ok=True)
        destination = parent / str(uuid.uuid4())
        with tempfile.TemporaryDirectory(prefix=".scan-", dir=parent) as tmp:
            staging = Path(tmp)
            if args.archive:
                report = _archive_report(args.archive)
            else:
                xml = scan_local_datastream(args.local, args.profile, staging) if args.local else args.results
                report = _os_report(xml)
            counts = report["counts"]
            incomplete = not (counts.get("pass") or counts.get("fail") or counts.get("fixed")) or bool(
                counts.keys() - {"pass", "fail", "fixed", "notselected", "notapplicable"}
            )
            report["outcome"] = "findings" if counts.get("fail") else "incomplete" if incomplete else "pass"
            report["incomplete"] = incomplete
            report["source"] = str((args.archive or args.results or args.local).resolve())
            report["report_dir"] = str(destination)
            machine = json.dumps(report, indent=2)
            human = _text(report)
            (staging / "report.json").write_text(machine + "\n", encoding="utf-8")
            (staging / "report.txt").write_text(human + "\n", encoding="utf-8")
            staging.rename(destination)
    except (OSError, ValueError, ET.ParseError, tarfile.TarError, ScanError) as exc:
        if args.json:
            print(json.dumps({"outcome": "error", "error": str(exc)}))
        else:
            print(f"bakex scan: {exc}", file=sys.stderr)
        return 2
    print(machine if args.json else human)
    return int(args.strict and report["outcome"] != "pass")
