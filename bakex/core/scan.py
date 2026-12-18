# SPDX-License-Identifier: Apache-2.0
"""First-run scan workflow for local evidence and live OpenSCAP assessments."""

from __future__ import annotations

import argparse
import json
import math
import os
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
        if bool(args.image) != bool(args.format):
            raise ValueError("--image and --format must be used together")
        guest = args.target == "local"
        with_pdf = guest or args.image is not None
        if with_pdf:
            from bakex.core.local_assessment import elevate_probe, render_pdf, report_stem, resolve_guest

            if args.output and (args.output_dir or args.output.suffix.lower() != ".pdf"):
                raise ValueError("--output requires a .pdf filename and cannot be combined with --output-dir")
            if args.output and os.path.lexists(args.output):
                raise ValueError(f"Output already exists: {args.output}")
        if guest:
            args.local, args.profile, label, stem, os_name = resolve_guest(args)
            elevated = elevate_probe(args)
        elif args.image:
            if args.datastream or args.privilege:
                raise ValueError("--datastream and --privilege require scan local")
            label = args.label or args.image.stem
            stem = report_stem(label)
        elif any((args.datastream, args.output, args.label, args.privilege, args.non_interactive, args.pdf)):
            raise ValueError("Local guest options require the positional target local")
        if bool(args.local) != bool(args.profile):
            raise ValueError("--local and --profile must be used together")
        parent = (args.output.parent if args.output else args.output_dir or Path("data/scans")).resolve()
        parent.mkdir(parents=True, exist_ok=True)
        destination = parent / str(uuid.uuid4())
        with tempfile.TemporaryDirectory(prefix=".scan-", dir=parent) as tmp:
            staging = Path(tmp)
            if args.image:
                from bakex.core.offline_image import inspect_template

                report = inspect_template(args.image, args.format)
            elif args.archive:
                report = _archive_report(args.archive)
            else:
                xml = (
                    scan_local_datastream(args.local, args.profile, staging, sudo=guest and elevated)
                    if args.local
                    else args.results
                )
                report = _os_report(xml)
            counts = report["counts"]
            incomplete = not (counts.get("pass") or counts.get("fail") or counts.get("fixed")) or bool(
                counts.keys() - {"pass", "fail", "fixed", "notselected", "notapplicable"}
            )
            report["outcome"] = "findings" if counts.get("fail") else "incomplete" if incomplete else "pass"
            report["incomplete"] = incomplete
            report["source"] = str((args.image or args.archive or args.results or args.local).resolve())
            report["report_dir"] = str(destination)
            base = "report"
            if with_pdf:
                pdf_stem = args.output.stem if args.output else stem
                pdf = args.output.absolute() if args.output else destination / f"{pdf_stem}.pdf"
                report.update(label=label, pdf=str(pdf))
                if guest:
                    base = pdf_stem
                    report.update(os=os_name, privileges="root" if elevated or os.geteuid() == 0 else "unprivileged")
                staged_pdf = staging / f"{pdf_stem}.pdf"
                staged_pdf.touch(mode=0o600, exist_ok=False)
                report["report_metadata"] = render_pdf(report, staged_pdf)
                if guest:
                    (staging / "results-arf.xml").rename(staging / f"{base}.xml")
            machine = json.dumps(report, indent=2)
            human = _text(report)
            (staging / f"{base}.json").write_text(machine + "\n", encoding="utf-8")
            (staging / f"{base}.txt").write_text(human + "\n", encoding="utf-8")
            if with_pdf:
                human += f"\nPDF: {pdf}"
            staging.rename(destination)
            if with_pdf and args.output:
                # Exclusive publication even if another scan chose the same filename.
                os.link(destination / staged_pdf.name, pdf)
    except (OSError, ValueError, ET.ParseError, tarfile.TarError, ScanError) as exc:
        if args.json:
            print(json.dumps({"outcome": "error", "error": str(exc)}))
        else:
            print(f"bakex scan: {exc}", file=sys.stderr)
        return 2
    print(machine if args.json else human)
    return int(args.strict and report["outcome"] != "pass")
