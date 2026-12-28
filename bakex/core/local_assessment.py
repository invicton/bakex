"""Interactive local-guest selection and PDF reporting."""

import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate

from bakex import __version__
from bakex.core.scan_metadata import format_duration

ALMA_CONTENT = Path("/usr/share/xml/scap/ssg/content/ssg-almalinux9-ds.xml")
ALMA_PROFILE = "xccdf_org.ssgproject.content_profile_cis_server_l1"
UBUNTU_CONTENT = Path("/usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml")
UBUNTU_PROFILE = "xccdf_org.ssgproject.content_profile_cis_level1_server"


def resolve_guest(args):
    if not sys.platform.startswith("linux"):
        raise ValueError("Local guest assessment requires Linux")
    release = platform.freedesktop_os_release()
    ubuntu = (release.get("ID"), release.get("VERSION_ID")) == ("ubuntu", "22.04")
    alma = release.get("ID") == "almalinux" and release.get("VERSION_ID", "").split(".")[0] == "9"
    if not (ubuntu or alma) and not (args.datastream and args.profile):
        raise ValueError(
            "Automatic profile selection supports Ubuntu 22.04 and AlmaLinux 9. Supply --datastream FILE and --profile ID or use --private for a limited baseline"
        )
    content = args.datastream or (ALMA_CONTENT if alma else UBUNTU_CONTENT)
    profile = args.profile or "cis-l1"
    if (ubuntu or alma) and profile == "cis-l1":
        profile = ALMA_PROFILE if alma else UBUNTU_PROFILE
    if not content.is_file():
        raise ValueError(f"Missing SCAP content: {content}. Supply a matching --datastream FILE")
    if not shutil.which("oscap"):
        raise ValueError("Install the OpenSCAP scanner (oscap) inside the guest")
    label = args.label or socket.gethostname()
    return content, profile, label, report_stem(label), release.get("PRETTY_NAME", release["ID"])


def report_stem(label):
    safe = re.sub(r"[^a-zA-Z0-9._-]+", "-", label).strip(".-")[:100] or "guest"
    return f"{safe}-{datetime.now(UTC):%Y%m%dT%H%M%SZ}"


def elevate_probe(args):
    if os.geteuid() == 0 or args.privilege == "never":
        return False
    interactive = not (args.json or args.non_interactive) and sys.stdin.isatty() and sys.stderr.isatty()
    if args.privilege != "require":
        if not interactive:
            return False
        print(
            "Some probes need root. [e]levate with sudo, [c]ontinue unprivileged, [q]uit (default c): ",
            end="",
            file=sys.stderr,
            flush=True,
        )
        choice = sys.stdin.readline().strip().lower()
        if choice in ("", "c"):
            return False
        if choice != "e":
            raise ValueError("Assessment cancelled")
    # Authenticate before running the probe; machine mode can only use existing privileges.
    check = subprocess.run(["sudo", *([] if interactive else ["-n"]), "-v"], check=False)
    if check.returncode:
        raise ValueError("sudo authorization unavailable; use --privilege never to assess without elevation")
    return True


def _page_frame(canvas, document):
    width, height = document.pagesize
    left, right = document.leftMargin, width - document.rightMargin
    canvas.saveState()
    canvas.setFillColor(colors.HexColor("#173645"))
    canvas.rect(0, height - 44, width, 44, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 17)
    canvas.drawString(left, height - 28, "BakeX")
    canvas.setFont("Helvetica", 10)
    canvas.drawRightString(right, height - 27, document.title.removeprefix("BakeX "))
    canvas.setStrokeColor(colors.HexColor("#A8BFC4"))
    canvas.line(left, 43, right, 43)
    x = left
    canvas.setFont("Helvetica", 9)
    canvas.setFillColor(colors.HexColor("#165867"))
    for label, url in (
        ("GitHub: invicton/bakex", "https://github.com/invicton/bakex"),
        ("PyPI: bakex", "https://pypi.org/project/bakex/"),
    ):
        canvas.drawString(x, 27, label)
        end = x + canvas.stringWidth(label, "Helvetica", 9)
        canvas.linkURL(url, (x, 24, end, 37), relative=0, thickness=0)
        x = end + 18
    canvas.drawRightString(right, 27, f"Page {document.page}")
    canvas.restoreState()


def render_pdf(report, path):
    metadata = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "bakex_version": __version__,
    }
    if report.get("offline"):
        metadata["preview"] = True
    if report.get("benchmark_profile"):
        from bakex.core.cis_report import render_cis_pdf

        metadata["pages"] = render_cis_pdf(report, path, metadata)
        return metadata
    styles = getSampleStyleSheet()
    story = [Paragraph("Assessment summary", styles["Heading1"])]
    fields = [
        ("Report generated (UTC)", metadata["generated_at"]),
        ("Rendered by", f"BakeX {metadata['bakex_version']}"),
        ("Target", report["label"]),
        ("Scan duration", format_duration(report.get("scan_duration_seconds"))),
    ]
    if "target_ip" in report:
        fields.append(("Target VM IP", report["target_ip"] or "Unavailable"))
    offline = report["scope"] == "offline-linux-template"
    if report["scope"] == "linux-baseline":
        support = report["lifecycle"]
        fields.extend(
            [
                ("Scope", "Private Linux baseline"),
                ("Operating system", report["os"]),
                ("Lifecycle", f"{support['status']} as of {support['as_of']}"),
                ("Support window", f"{support['scope']} ending {support['end'] or 'on an unknown date'}"),
                ("Coverage", report["coverage"]),
                ("Next step", report["next_step"]),
            ]
        )
    elif offline:
        fields.extend(
            [
                ("Scope", "Offline template hygiene (read-only)"),
                ("Guest OS", report["os"]),
                ("Architecture", report["architecture"]),
                ("Package format", report["package_format"]),
                ("Image format", report["format"]),
                ("Source SHA-256", report["source_sha256"] or "Not requested"),
                ("Coverage", "Three filesystem checks only. Runtime settings and OpenSCAP profiles were not assessed."),
                ("SSH key filenames", ", ".join(report["key_filenames"]) or "None detected"),
                ("Populated identity files", ", ".join(report["populated_identity_paths"]) or "None detected"),
            ]
        )
    else:
        fields.extend(
            [
                ("Scan completed", report.get("end_time") or "Unavailable in scan evidence"),
                ("Operating system", report["os"]),
                ("Profile", report["profile_id"]),
                ("Content", report.get("source", "Saved assessment")),
                ("Probe privileges", report["privileges"]),
            ]
        )
    if report.get("offline"):
        fields.append(("Coverage", report["coverage"]))
    if report["scope"] == "openscap-configuration" and "cis" in report["profile_id"].lower():
        fields.append(("CIS references", "No matching benchmark mapping. Only XCCDF IDs are shown."))
    fields.extend(
        [
            ("Outcome", report["outcome"]),
            ("Incomplete coverage", "yes" if report["incomplete"] else "no"),
            ("Rule results", ", ".join(f"{k}={v}" for k, v in sorted(report["counts"].items()))),
        ]
    )
    for name, value in fields:
        story.append(Paragraph(f"<b>{name}</b> &nbsp; {escape(str(value))}", styles["Normal"]))
    story.append(Paragraph("Rule results", styles["Heading2"]))
    palette = {
        "fail": "#A32A29",
        "error": "#864C00",
        "unknown": "#864C00",
        "notchecked": "#864C00",
        "pass": "#176446",
        "fixed": "#176446",
    }
    for rule in report["rules"]:
        result = rule["result"]
        color = palette.get(result, "#455762")
        text = (
            f'<font color="{color}"><b>{escape(result.upper())}</b></font> &nbsp; '
            f"{escape(rule['severity'])} &nbsp; {escape(rule['title'] or rule['id'])}"
        )
        if rule["title"]:
            text += f'<br/><font size="8" color="#455762">{escape(rule["id"])}</font>'
        if result == "fail" and rule.get("remediation"):
            text += "<br/>" + escape(rule["remediation"])
        story.append(Paragraph(text, styles["BodyText"]))
    document = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=48,
        rightMargin=48,
        topMargin=57,
        bottomMargin=54,
        title="BakeX Offline template assessment" if offline else "BakeX Linux guest assessment",
        author="BakeX",
        creator=f"BakeX {__version__}",
    )
    document.build(story, onFirstPage=_page_frame, onLaterPages=_page_frame)
    return metadata
