# SPDX-License-Identifier: Apache-2.0
"""Paginate CIS evidence before drawing so the contents and bookmarks match the actual rows."""

from __future__ import annotations

from collections import Counter, defaultdict
from math import ceil

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfgen.canvas import Canvas

from bakex.core.scan_metadata import format_duration
from bakex.openscap.benchmark import number_key

W, H = A4
M = 36
R = W - M
NAVY, MUTED, PALE = "#102F43", "#486276", "#EDF3F6"
GREEN, RED, AMBER, TEAL = "#08634E", "#AE3037", "#8E510C", "#006F70"
CHART = ("#2463A3", "#D87D24", "#168775", "#79539F", "#BD4053", "#62A6D6", "#A48D36", "#596C79")
EXCLUDED = "Outside the selected profile"
ORDER = {"fail": 0, "pass": 2, "notapplicable": 3, "notselected": 4}
TOC_ROWS = 9
INDEX_ROWS = 25


def _wrap(text, size, width, bold=False):
    font = "Helvetica-Bold" if bold else "Helvetica"
    lines = []
    for line in simpleSplit(str(text), font, size, width):
        while stringWidth(line, font, size) > width:
            cut = int(len(line) * width / stringWidth(line, font, size))
            while cut > 1 and stringWidth(line[:cut], font, size) > width:
                cut -= 1
            lines.append(line[:cut])
            line = line[cut:]
        lines.append(line)
    return lines


def _row(rule):
    ids = rule["control_ids"] if rule["result"] != "notselected" else []
    refs = _wrap(", ".join(ids) or "—", 9, 78, True)
    title = _wrap(rule["title"] or "Untitled rule", 9.3, 335, True)
    evidence = _wrap(rule["id"], 7.8, 335)
    height = max(42, 15 + len(refs) * 11, 17 + len(title) * 11 + len(evidence) * 10)
    if height > 626:
        raise ValueError("Rule text exceeds a full PDF page.")
    return rule, refs, title, evidence, height


def _plan(report):
    groups = {}
    for rule in report["rules"]:
        groups.setdefault(rule.get("category", EXCLUDED), []).append(rule)
    names = sorted(groups, key=lambda n: int(n.split()[0]) if n[0].isdigit() else 10001 if n == EXCLUDED else 10000)
    pages, contents = [], []
    first = 2 + ceil(len(names) / TOC_ROWS) + ceil(len(report["control_results"]) / (2 * INDEX_ROWS))
    for name in names:
        start = first + len(pages)
        rows, used = [], 0
        for rule in sorted(
            groups[name], key=lambda r: (ORDER.get(r["result"], 1), number_key((r["control_ids"] or ["0"])[0]), r["id"])
        ):
            row = _row(rule)
            if used + row[-1] > 626:
                pages.append((name, rows))
                rows, used = [], 0
            rows.append(row)
            used += row[-1]
        pages.append((name, rows))
        contents.append((name, start, first + len(pages) - 1, Counter(r["result"] for r in groups[name])))
    return pages, contents


class _Report:
    def __init__(self, report, path, metadata):
        self.data = report
        self.offline = report.get("offline", False)
        self.meta = metadata
        self.pages, self.contents = _plan(report)
        self.chart_page = 1 + ceil(len(self.contents) / TOC_ROWS)
        self.index_pages = ceil(len(report["control_results"]) / (2 * INDEX_ROWS))
        self.total = self.chart_page + self.index_pages + len(self.pages)
        self.canvas = Canvas(str(path), pagesize=A4, pageCompression=1)
        self.canvas.setAuthor("BakeX")
        self.canvas.setCreator("BakeX " + metadata["bakex_version"])
        self.canvas.setTitle("BakeX | CIS benchmark assessment")

    def box(self, x, y, width, height, color):
        self.canvas.setFillColor(HexColor(color))
        self.canvas.rect(x, H - y - height, width, height, fill=1, stroke=0)

    def text(self, x, y, value, size=10, color=NAVY, bold=False, right=False, limit=None):
        value = str(value)
        font = "Helvetica-Bold" if bold else "Helvetica"
        if limit and stringWidth(value, font, size) > limit:
            size *= limit / stringWidth(value, font, size)
            if size < 6:
                raise ValueError("Report metadata too long for the CIS PDF layout.")
        self.canvas.setFont(font, size)
        self.canvas.setFillColor(HexColor(color))
        draw = self.canvas.drawRightString if right else self.canvas.drawString
        draw(x, H - y, value)

    def frame(self, title, bookmark):
        c = self.canvas
        page = c.getPageNumber()
        c.bookmarkPage(str(page))
        if bookmark:
            c.addOutlineEntry(title, str(page))
        self.box(0, 0, W, 48, NAVY)
        self.box(0, 48, W, 3, "#21B2A0")
        self.text(M, 31, "BakeX", 19, "#FFFFFF", True)
        heading = "CIS  /  OFFLINE FILESYSTEM  /  PREVIEW" if self.offline else "CIS  /  LINUX CONFIGURATION ASSESSMENT"
        self.text(R, 29, heading, 9, "#D4ECEF", True, True)
        self.box(M, H - 48, R - M, 1, "#CFDCE2")
        for x, text, url in (
            (M, "GitHub", "https://github.com/invicton/bakex"),
            (M + 48, "PyPI", "https://pypi.org/project/bakex/"),
        ):
            self.text(x, H - 26, text, 9, TEAL, True)
            c.linkURL(url, (x, 20, x + 36, 38), relative=0, thickness=0)
        self.text(
            M + 98, H - 26, "BakeX " + self.meta["bakex_version"] + (" (preview)" if self.offline else ""), 9, MUTED
        )
        if page > 1:
            self.text(R - 110, H - 26, "Back to contents", 9, TEAL, True, True)
            c.linkRect("", "1", (R - 190, 20, R - 108, 39), relative=0, thickness=0)
        self.text(R, H - 26, f"Page {page} of {self.total}", 9, NAVY, True, True)

    def link(self, y, page):
        self.canvas.linkRect("", str(page), (M, H - y - 8, R, H - y + 16), relative=0, thickness=0)

    def summary(self):
        data = self.data
        profile = data["benchmark_profile"]
        counts = Counter(data["counts"])
        selected = sum(counts.values()) - counts["notselected"]
        other = selected - counts["pass"] - counts["fail"] - counts["notapplicable"]
        for offset in range(0, len(self.contents), TOC_ROWS):
            self.frame("Summary and contents", offset == 0)
            self.text(M, 87, "Assessment summary", 23, NAVY, True)
            self.text(R, 86, data["outcome"].upper(), 11, RED if counts["fail"] else TEAL, True, True)
            self.text(M, 112, profile["title"], 13, TEAL, True, limit=R - M)
            self.text(M, 130, data["profile_id"], 9, MUTED, limit=R - M)
            for x, width, items in (
                (
                    M,
                    235,
                    [
                        ("Target", data["label"]),
                        ("System", data["os"]),
                        ("Benchmark", "v" + profile["version"] if profile["version"] else "Version unavailable"),
                        ("Content", (profile["content_version"] or "Unknown") + " / " + profile["source"]),
                        ("Scan duration", format_duration(data.get("scan_duration_seconds"))),
                    ],
                ),
                (
                    M + 246,
                    277,
                    [
                        ("Scan completed", data.get("end_time") or "Unavailable"),
                        ("Generated (UTC)", self.meta["generated_at"]),
                        ("Rendered by", "BakeX " + self.meta["bakex_version"] + (" (preview)" if self.offline else "")),
                        (
                            "Offline scan",
                            f"{data.get('format', 'saved XML').upper()} / OpenSCAP {data['scanner_version']}",
                        )
                        if self.offline
                        else ("Probe privileges", data["privileges"]),
                    ]
                    + ([("Target VM IP", data["target_ip"] or "Unavailable")] if "target_ip" in data else []),
                ),
            ):
                for i, (label, value) in enumerate(items):
                    y = 151 + i * 15
                    self.text(x, y, label, 9, MUTED)
                    inset = 79 if x == M else 85
                    self.text(x + inset, y, value, 9, NAVY, True, limit=width - inset)
            for i, (label, value, color) in enumerate(
                (
                    ("PASSED", counts["pass"], GREEN),
                    ("FAILED", counts["fail"], RED),
                    ("NOT APPLICABLE", counts["notapplicable"], MUTED),
                    ("OTHER", other, AMBER),
                )
            ):
                x = M + i * 133
                self.box(x, 227, 124, 63, PALE)
                self.box(x, 227, 3, 63, color)
                self.text(x + 12, 255, value, 22, color, True)
                self.text(x + 12, 277, label, 8.5, color, True)
            self.text(
                M,
                312,
                f"{selected} selected rules   /   {counts['notselected']} outside profile   /   {sum(counts.values())} total",
                10,
                NAVY,
                True,
            )
            self.text(R, 312, "Incomplete coverage: " + ("yes" if data["incomplete"] else "no"), 9, MUTED, right=True)
            if self.offline:
                self.text(M, 329, data["coverage"], 9, AMBER, True, limit=R - M)
            self.text(M, 352, "Table of contents" + ("  /  continued" if offset else ""), 17, NAVY, True)
            self.text(R, 351, "Select a row to jump to that section", 9, TEAL, right=True)
            self.box(M, 366, R - M, 25, NAVY)
            self.text(M + 9, 382, "SECTION", 8, "#FFFFFF", True)
            for x, label in zip((346, 395, 444, 493, R - 10), ("PASS", "FAIL", "N/A", "OTHER", "PAGES"), strict=True):
                self.text(x, 382, label, 8, "#FFFFFF", True, True)
            self.text(M + 9, 410, "Assessment summary and contents", 10)
            self.text(R - 10, 410, self.page_range(1, self.chart_page - 1), 10, TEAL, True, True)
            self.link(410, 1)
            self.text(M + 9, 438, "Failures by category and CIS recommendations", 10)
            self.text(R - 10, 438, self.chart_page, 10, TEAL, True, True)
            self.link(438, self.chart_page)
            if self.index_pages:
                self.text(M + 9, 466, "CIS control index", 10)
                self.text(
                    R - 10,
                    466,
                    self.page_range(self.chart_page + 1, self.chart_page + self.index_pages),
                    10,
                    TEAL,
                    True,
                    True,
                )
                self.link(466, self.chart_page + 1)
            for i, (name, start, end, values) in enumerate(self.contents[offset : offset + TOC_ROWS]):
                y = (494 if self.index_pages else 466) + i * 28
                if i % 2 == 0:
                    self.box(M, y - 17, R - M, 26, PALE)
                self.text(M + 9, y, name, 10, NAVY, True)
                numbers = [values[k] for k in ("pass", "fail", "notapplicable")]
                if name == EXCLUDED:
                    self.text(493, y, f"{sum(values.values())} excluded", 9, MUTED, right=True)
                else:
                    for x, value, color in zip(
                        (346, 395, 444, 493),
                        [*numbers, sum(values.values()) - sum(numbers)],
                        (GREEN, RED, MUTED, AMBER),
                        strict=True,
                    ):
                        self.text(x, y, value, 10, color, True, True)
                self.text(R - 10, y, self.page_range(start, end), 10, TEAL, True, True)
                self.link(y, start)
            self.text(
                M, 755, "N/A means the rule did not apply. Other includes errors, unchecked rules and fixes.", 9, MUTED
            )
            self.text(
                M,
                772,
                "Rule totals count each result once. A single recommendation may require several rules.",
                9,
                MUTED,
            )
            self.canvas.showPage()

    @staticmethod
    def page_range(first, last):
        return str(first) if first == last else f"{first}–{last}"

    def breakdown(self):
        self.frame("Failures by category and CIS recommendations", True)
        self.text(M, 89, "Failures by category", 23, NAVY, True)
        counts = Counter(self.data["counts"])
        total = counts["fail"]
        self.text(
            M, 112, "Share of all failed rules, grouped by the first referenced CIS benchmark section.", 10, MUTED
        )
        parts = [(name, values["fail"]) for name, _, _, values in self.contents if values["fail"]]
        if len(parts) > 8:
            parts = parts[:7] + [("Remaining sections", sum(v for _, v in parts[7:]))]
        c = self.canvas
        y0 = H - 253
        start = 90
        if not parts:
            self.box(M, 161, R - M, 95, PALE)
            self.text(M + 20, 207, "No failed rules to plot", 17, TEAL, True)
            self.text(
                M + 20, 231, "Review incomplete checks and applicability before using this assessment.", 10, MUTED
            )
        else:
            for i, (name, count) in enumerate(parts):
                extent = 360 * count / total
                color = CHART[i]
                c.setFillColor(HexColor(color))
                c.setStrokeColor(HexColor("#FFFFFF"))
                c.setLineWidth(1.3)
                c.wedge(46, y0 - 100, 246, y0 + 100, start - extent, extent, stroke=1, fill=1)
                start -= extent
                y = 169 + i * 26
                self.box(275, y - 9, 10, 10, color)
                self.text(294, y, name, 9.6, NAVY, True)
                self.text(493, y, count, 10, NAVY, True, True)
                self.text(R, y, f"{count / total:.1%}", 10, MUTED, right=True)
            c.setFillColor(HexColor("#FFFFFF"))
            c.circle(146, y0, 62, fill=1, stroke=0)
            self.text(146 + stringWidth(str(total), "Helvetica-Bold", 27) / 2, 254, total, 27, NAVY, True, True)
            self.text(114, 275, "FAILED RULES", 9, RED, True)
        self.box(M, 389, R - M, 1, "#CFDCE2")
        self.text(M, 427, "CIS recommendations", 18, NAVY, True)
        values = Counter(self.data["control_counts"])
        self.text(M, 450, f"{sum(values.values())} distinct numbers referenced by selected rules", 11, MUTED)
        for i, (key, title, color) in enumerate(
            (
                ("pass", "Passed", GREEN),
                ("fail", "Failed", RED),
                ("notapplicable", "N/A", MUTED),
                ("other", "Other", AMBER),
            )
        ):
            x = M + i * 132
            self.box(x, 472, 125, 59, PALE)
            self.text(x + 10, 496, values[key], 18, color, True)
            self.text(x + 10, 518, title, 10, color, True)
        self.text(M, 568, "How to read the totals", 14, NAVY, True)
        explanations = [
            "A failure takes priority over every other result for the same CIS number.",
            "Otherwise, any unresolved or fixed result gives Other. A pass with only N/A results gives Passed.",
            "Numbers with only inapplicable rules are N/A. Unmapped and unselected rules add no numbers.",
            "One rule can reference multiple numbers. The category chart counts that rule only once.",
            "This summary covers mapped checks only. It cannot establish full benchmark compliance.",
        ]
        for i, line in enumerate(explanations):
            self.text(M, 595 + i * 22, line, 10, MUTED, limit=R - M)
        unmapped = sum(1 for r in self.data["rules"] if r["result"] != "notselected" and not r["control_ids"])
        self.text(
            M, 726, f"Selected rules without a verified CIS number: {unmapped}", 10, AMBER if unmapped else TEAL, True
        )
        self.text(M, 750, self.data["benchmark_id"], 9, MUTED, limit=R - M)
        if self.data["scope"] == "offline-cis":
            self.text(M, 768, "Disk SHA-256", 8, MUTED, True)
            self.text(M + 80, 768, self.data["source_sha256"] or "Not requested", 8, NAVY)
            self.text(M, 783, "SCAP SHA-256", 8, MUTED, True)
            self.text(M + 80, 783, self.data["datastream_sha256"], 8, NAVY)
        c.showPage()

    def index(self):
        entries = list(self.data["control_results"].items())
        links = defaultdict(list)
        for page, (name, rows) in enumerate(self.pages, self.chart_page + self.index_pages + 1):
            if name != EXCLUDED:
                for rule, *_ in rows:
                    for number in rule["control_ids"]:
                        links[number].append((ORDER.get(rule["result"], 1), page))
        for offset in range(0, len(entries), INDEX_ROWS * 2):
            self.frame("CIS control index", offset == 0)
            self.text(M, 87, "CIS control index", 19, NAVY, True)
            self.text(
                M,
                109,
                "Select a number for its first failed check or, if none failed, its highest-priority result.",
                10,
                MUTED,
            )
            for i, (number, status) in enumerate(entries[offset : offset + INDEX_ROWS * 2]):
                column, row = divmod(i, INDEX_ROWS)
                x, y = M + column * 267, 162 + row * 24
                if row == 0:
                    self.box(x, 122, 255, 23, NAVY)
                    for dx, heading in ((8, "CIS ID"), (106, "RESULT"), (163, "RULES"), (216, "PAGE")):
                        self.text(x + dx, 137, heading, 8, "#FFFFFF", True)
                if row % 2 == 0:
                    self.box(x, y - 16, 255, 24, PALE)
                page = min(links[number])[1]
                color = {"pass": GREEN, "fail": RED, "notapplicable": MUTED}.get(status, AMBER)
                self.text(x + 8, y, number, 9.5, TEAL, True, limit=96)
                self.text(x + 106, y, "N/A" if status == "notapplicable" else status.upper(), 9, color, True)
                self.text(x + 187, y, len(links[number]), 9, NAVY, right=True)
                self.text(x + 240, y, page, 9, TEAL, True, True)
                self.canvas.linkRect("", str(page), (x, H - y - 7, x + 255, H - y + 16), relative=0, thickness=0)
            self.text(
                M,
                772,
                "Each row combines the selected rules for one CIS recommendation. A rule can appear under multiple IDs.",
                9,
                MUTED,
                limit=R - M,
            )
            self.canvas.showPage()

    def build(self):
        self.summary()
        self.breakdown()
        self.index()
        previous = None
        counts = Counter(self.data["counts"])
        for name, rows in self.pages:
            self.frame(name, name != previous)
            previous = name
            self.text(M, 87, name, 19, NAVY, True)
            self.text(M, 108, self.data["profile_id"], 9, MUTED, limit=R - M)
            self.box(M, 121, R - M, 23, NAVY)
            for x, heading in ((M + 7, "CIS ID"), (128, "RULE  /  XCCDF ID"), (473, "RESULT")):
                self.text(x, 136, heading, 8, "#FFFFFF", True)
            y = 145
            for i, (rule, refs, title, evidence, height) in enumerate(rows):
                if i % 2 == 0:
                    self.box(M, y, R - M, height, PALE)
                color = {"fail": RED, "pass": GREEN, "notapplicable": MUTED, "notselected": MUTED}.get(
                    rule["result"], AMBER
                )
                for j, line in enumerate(refs):
                    self.text(M + 7, y + 15 + j * 11, line, 9, TEAL, True)
                for j, line in enumerate(title):
                    self.text(128, y + 15 + j * 11, line, 9.3, NAVY, True)
                for j, line in enumerate(evidence):
                    self.text(128, y + 17 + len(title) * 11 + j * 10, line, 7.8, MUTED)
                result = {"notapplicable": "N/A", "notselected": "EXCLUDED"}.get(rule["result"], rule["result"].upper())
                self.text(473, y + 15, result, 9, color, True, limit=79)
                self.text(473, y + 29, rule["severity"], 8, MUTED, limit=79)
                y += height
            self.text(
                M,
                783,
                f"Rule totals   /   pass={counts['pass']}     fail={counts['fail']}     N/A={counts['notapplicable']}     excluded={counts['notselected']}",
                9,
                NAVY,
                True,
            )
            self.canvas.showPage()
        self.canvas.save()
        return self.total


def render_cis_pdf(report, path, metadata):
    return _Report(report, path, metadata).build()
