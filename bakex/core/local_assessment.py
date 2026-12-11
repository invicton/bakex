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

from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate

UBUNTU_CONTENT = Path("/usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml")
UBUNTU_PROFILE = "xccdf_org.ssgproject.content_profile_cis_level1_server"


def resolve_guest(args):
    if not sys.platform.startswith("linux"):
        raise ValueError("Local guest assessment requires Linux")
    release = platform.freedesktop_os_release()
    ubuntu = (release.get("ID"), release.get("VERSION_ID")) == ("ubuntu", "22.04")
    if not ubuntu and not (args.datastream and args.profile):
        raise ValueError("Automatic profile selection supports Ubuntu 22.04; supply --datastream FILE and --profile ID")
    content = args.datastream or UBUNTU_CONTENT
    profile = args.profile or "cis-l1"
    if ubuntu and profile == "cis-l1":
        profile = UBUNTU_PROFILE
    if not content.is_file():
        raise ValueError(f"Missing SCAP content: {content}. Supply a matching --datastream FILE")
    if not shutil.which("oscap"):
        raise ValueError("Install the OpenSCAP scanner (oscap) inside the guest")
    label = args.label or socket.gethostname()
    safe = re.sub(r"[^a-zA-Z0-9._-]+", "-", label).strip(".-")[:100] or "guest"
    stem = f"{safe}-{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
    return content, profile, label, stem, release.get("PRETTY_NAME", release["ID"])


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


def render_pdf(report, path):
    styles = getSampleStyleSheet()
    story = [Paragraph("BakeX local guest assessment", styles["Title"])]
    for line in [
        report["label"],
        report["os"],
        report["profile_id"],
        report["source"],
        f"Outcome: {report['outcome']} | Incomplete: {report['incomplete']}",
        f"Probe privileges: {report['privileges']}",
        "Rule results: " + ", ".join(f"{k}={v}" for k, v in sorted(report["counts"].items())),
    ]:
        story.append(Paragraph(escape(str(line)), styles["Normal"]))
    for rule in report["rules"]:
        line = f"{rule['result']} [{rule['severity']}] {rule['id']}  {rule['title']}"
        story.append(Paragraph(escape(line), styles["BodyText"]))
    SimpleDocTemplate(str(path), title="BakeX local guest assessment").build(story)
