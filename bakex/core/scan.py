# SPDX-License-Identifier: Apache-2.0
"""First-run scan workflow for local evidence and live OpenSCAP assessments."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import tarfile
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

from bakex.core.scan_metadata import assessment_seconds, format_duration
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


def _os_report(path: Path, datastream: Path | None = None, *, include_target_ip: bool = False) -> dict:
    report = parse_arf(path, require_single=True, include_target_ip=include_target_ip)
    if not report["rules"] or any(not rule["id"] for rule in report["rules"]):
        raise ValueError("Expected XCCDF rule results with rule IDs.")
    if report["score"] is not None and not math.isfinite(report["score"]):
        raise ValueError("Invalid XCCDF score.")
    if datastream and not report.get("benchmark_profile") and "cis" in report["profile_id"].lower():
        from bakex.openscap.benchmark import enrich

        enrich(report, ET.parse(datastream).getroot())
    report["scope"] = "openscap-configuration"
    if report.get("offline"):
        from bakex.core.offline_cis import COVERAGE

        report["coverage"] = COVERAGE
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
    if "scan_duration_seconds" in report:
        lines.append(f"Scan duration: {format_duration(report['scan_duration_seconds'])}")
    if "target_ip" in report:
        lines.append(f"Target VM IP: {report['target_ip'] or 'Unavailable'}")
    if report["scope"] in {"offline-linux-template", "offline-cis"}:
        lines.append(f"Guest: {report['os']} ({report['architecture']}, {report['format']})")
        lines.append(f"Package format: {report['package_format']}")
        lines.append(f"Source SHA-256: {report['source_sha256'] or 'not requested'}")
    if report.get("offline"):
        lines.extend([report["coverage"], f"OpenSCAP: {report['scanner_version']}"])
    if report["scope"] == "offline-cis":
        lines.append(f"Content SHA-256: {report['datastream_sha256']}")
    if report["scope"] == "linux-baseline":
        support = report["lifecycle"]
        lines.extend(
            [
                f"Target: {report['label']} ({report['os']})",
                f"Lifecycle: {support['status']} ({support['scope']}, end {support['end'] or 'unknown'})",
                report["coverage"],
            ]
        )
    if report.get("profile_id"):
        lines.append(f"Profile: {report['profile_id']}")
    if "control_counts" in report:
        lines.append(
            "CIS recommendations: " + ", ".join(f"{k}={v}" for k, v in sorted(report["control_counts"].items()))
        )
    if "configured_user" in report:
        lines.append(f"Configured user: {report['configured_user']!r}")
    lines.append("Rule results: " + ", ".join(f"{k}={v}" for k, v in sorted(report["counts"].items())))
    issues = [r for r in report["rules"] if r["result"] not in ("pass", "notapplicable", "notselected", "fixed")]
    issues.sort(key=lambda r: (_SEVERITIES.index(r["severity"]) if r["severity"] in _SEVERITIES else 4, r["id"]))
    for rule in issues:
        refs = f"CIS {', '.join(rule['control_ids'])}  " if rule.get("control_ids") else ""
        lines.append(f"[{rule['severity']}] {rule['result']}  {refs}{rule['id']}  {rule['title']}".rstrip())
    lines.extend([report["next_step"], f"Report directory: {report['report_dir']}"])
    return "\n".join(lines)


def scan_command(args: argparse.Namespace) -> int:
    if args.private or args.production_safe:
        if (
            args.target != "local"
            or args.datastream is not None
            or args.profile is not None
            or args.output is not None
            or args.format
            or args.verify_source
            or args.include_target_ip
            or args.privilege not in (None, "never")
            or (args.label is not None and not re.fullmatch(r"vm-[0-9]{2,4}", args.label))
        ):
            error = (
                "Private scans require scan local. Use --output-dir, optional --label vm-01 "
                "and no profile, datastream, elevation, target IP or custom PDF path."
            )
        else:
            try:
                return _scan(args, private=True)
            except Exception:
                # Library and filesystem errors may include local paths or identities.
                error = "Private baseline failed. Check Linux support, probe limits and output directory access."
        if args.json:
            print(json.dumps({"outcome": "error", "error": error}))
        else:
            print(f"bakex scan: {error}", file=sys.stderr)
        return 2

    try:
        return _scan(args, private=False)
    except (OSError, ValueError, ET.ParseError, tarfile.TarError, ScanError) as exc:
        if args.json:
            print(json.dumps({"outcome": "error", "error": str(exc)}))
        else:
            print(f"bakex scan: {exc}", file=sys.stderr)
        return 2


def _scan(args: argparse.Namespace, *, private: bool) -> int:
    if bool(args.image) != bool(args.format):
        raise ValueError("--image and --format must be used together")
    if args.verify_source and not args.image:
        raise ValueError("--verify-source requires --image")
    guest = args.target == "local"
    replay = args.results is not None and args.pdf
    if args.include_target_ip and not (guest or replay):
        raise ValueError("--include-target-ip requires scan local or --results XML --pdf")
    with_pdf = guest or args.image is not None or replay
    if with_pdf:
        from bakex.core.local_assessment import elevate_probe, render_pdf, report_stem, resolve_guest

        if args.output and (args.output_dir or args.output.suffix.lower() != ".pdf"):
            raise ValueError("--output requires a .pdf filename and cannot be combined with --output-dir")
        if args.output and os.path.lexists(args.output):
            raise ValueError(f"Output already exists: {args.output}")
    if private:
        label = args.label or "guest"
        stem = report_stem(label)
    elif guest:
        args.local, args.profile, label, stem, os_name = resolve_guest(args)
        elevated = elevate_probe(args)
    elif replay:
        if args.privilege or args.profile or args.datastream:
            raise ValueError("Saved PDFs use only the profile and benchmark embedded in the XML.")
        label = args.label or "Saved assessment"
        stem = report_stem(label)
    elif args.image:
        if args.privilege:
            raise ValueError("--privilege requires scan local")
        if args.profile is not None and not args.profile.strip():
            raise ValueError("Expected a nonempty image profile such as cis-l1")
        if args.datastream and not args.profile:
            raise ValueError("Use --profile cis-l1 with --image and --datastream")
        label = args.label or args.image.stem
        stem = report_stem(label)
    elif any((args.datastream, args.output, args.label, args.privilege, args.non_interactive, args.pdf)):
        raise ValueError("Local guest options require the positional target local")
    if not args.image and bool(args.local) != bool(args.profile):
        raise ValueError("--local and --profile must be used together")
    parent = (args.output.parent if args.output else args.output_dir or Path("data/scans")).resolve()
    parent.mkdir(parents=True, exist_ok=True)
    destination = parent / str(uuid.uuid4())
    with tempfile.TemporaryDirectory(prefix=".scan-", dir=parent) as tmp:
        staging = Path(tmp)
        started = time.monotonic()
        if private:
            from bakex.core.linux_baseline import run_probe

            report = run_probe()
        elif args.image and args.profile:
            from bakex.core.offline_cis import scan_image

            report = scan_image(
                args.image, args.format, args.profile, args.datastream, staging, verify_source=args.verify_source
            )
        elif args.image:
            from bakex.core.offline_image import inspect_template

            report = inspect_template(args.image, args.format, verify_source=args.verify_source)
        elif args.archive:
            report = _archive_report(args.archive)
        else:
            xml = (
                scan_local_datastream(args.local, args.profile, staging, sudo=guest and elevated)
                if args.local
                else args.results
            )
            report = _os_report(xml, args.local, include_target_ip=args.include_target_ip)
        if with_pdf:
            if report["scope"] in {"linux-baseline", "offline-linux-template"}:
                report["scan_duration_seconds"] = round(time.monotonic() - started, 6)
            else:
                report["scan_duration_seconds"] = assessment_seconds(report["start_time"], report["end_time"])
        counts = report["counts"]
        incomplete = (
            report.get("offline", False)
            or not (counts.get("pass") or counts.get("fail") or counts.get("fixed"))
            or bool(counts.keys() - {"pass", "fail", "fixed", "notselected", "notapplicable"})
        )
        report["outcome"] = "findings" if counts.get("fail") else "incomplete" if incomplete else "pass"
        report["incomplete"] = incomplete
        if private:
            report["report_dir"] = destination.name
        else:
            report["source"] = str((args.image or args.archive or args.results or args.local).resolve())
            report["report_dir"] = str(destination)
        base = "report"
        if with_pdf:
            pdf_stem = args.output.stem if args.output else stem
            pdf = args.output.absolute() if args.output else destination / f"{pdf_stem}.pdf"
            report.update(label=label, pdf=str(Path(destination.name) / pdf.name) if private else str(pdf))
            if guest:
                base = pdf_stem
                if not private:
                    report.update(os=os_name, privileges="root" if elevated or os.geteuid() == 0 else "unprivileged")
            if replay:
                report.update(os="See source assessment", privileges="Unavailable in saved evidence")
            staged_pdf = staging / f"{pdf_stem}.pdf"
            staged_pdf.touch(mode=0o600, exist_ok=False)
            report["report_metadata"] = render_pdf(report, staged_pdf)
            if guest and not private:
                (staging / "results-arf.xml").rename(staging / f"{base}.xml")
        machine = json.dumps(report, indent=2)
        human = _text(report)
        for suffix, contents in (("json", machine), ("txt", human)):
            artifact = staging / f"{base}.{suffix}"
            artifact.touch(mode=0o600, exist_ok=False)
            artifact.write_text(contents + "\n", encoding="utf-8")
        if with_pdf:
            human += f"\nPDF: {report['pdf']}"
        staging.rename(destination)
        if with_pdf and args.output:
            # Exclusive publication even if another scan chose the same filename.
            os.link(destination / staged_pdf.name, pdf)
    print(machine if args.json else human)
    return int(args.strict and report["outcome"] != "pass")
