"""CyberEase reports, adapted from the upstream Markdown and FPDF exports."""
import csv
from io import StringIO
import json
from fpdf import FPDF

TITLE = "CyberEase v0.2 - Website Security Report"


def _csv_safe(value):
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def generate_csv(result):
    buf = StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Type", "Severity", "Name", "Evidence", "Impact", "Action", "Verify"])
    for f in result.findings:
        writer.writerow([
            _csv_safe("Finding"),
            _csv_safe(f.severity),
            _csv_safe(f.name),
            _csv_safe(f.evidence),
            _csv_safe(f.impact),
            _csv_safe(f.action),
            _csv_safe(f.verify),
        ])
    for adv in getattr(result, "advisories", ()):
        writer.writerow([
            _csv_safe("Advisory"),
            _csv_safe("Optional"),
            _csv_safe(adv.name),
            _csv_safe(adv.evidence),
            _csv_safe("Defense-in-depth"),
            _csv_safe(adv.recommendation),
            _csv_safe("Rescan HTTPS response"),
        ])
    return buf.getvalue().encode("utf-8")


def report_summary(result):
    lines = [
        f"Fictional classroom target: {result.label} ({result.target})",
        f"Health score: {result.score}/100 - {result.rating}",
        f"Calculation: 100 minus {result.deduction} finding points, with a minimum of zero.",
        "Findings: " + ", ".join(f"{severity} {count}" for severity, count in result.counts.items()),
    ]
    if getattr(result, "scanned_at", ""):
        lines.append(f"Scanned at: {result.scanned_at}")
    lines.extend(result.observations)
    return lines


def finding_details(finding):
    return [
        f"Evidence: {finding.evidence}",
        f"Business impact: {finding.impact}",
        f"Recommended action: {finding.action}",
        f"How to verify: {finding.verify}",
    ]


def generate_markdown(result):
    lines = [f"# {TITLE}", "", *[f"- {line}" for line in report_summary(result)], "", "## Findings", ""]
    if not result.findings:
        lines.append("No findings in the completed checks.")
    for finding in result.findings:
        lines.extend([
            f"### {finding.severity} - {finding.name}", "",
            *[f"- {line}" for line in finding_details(finding)], "",
        ])
        if getattr(finding, "snippets", None):
            nginx = finding.snippets.get("Nginx")
            if nginx:
                lines.extend(["```nginx", nginx, "```", ""])
    advisories = getattr(result, "advisories", ())
    if advisories:
        lines.extend(["## Optional Best-Practice Advisories (Non-Scoring)", ""])
        for adv in advisories:
            lines.extend([f"- **{adv.name}** — {adv.evidence} {adv.recommendation}"])
        lines.append("")
    lines.extend(["", "Classroom prototype. This report covers the bundled response checks."])
    return ("\n".join(lines) + "\n").encode("utf-8")


def generate_json(result):
    payload = {
        "schema_version": "0.2",
        "title": TITLE,
        "target": result.target,
        "label": result.label,
        "scanned_at": getattr(result, "scanned_at", ""),
        "score": result.score,
        "rating": result.rating,
        "deduction": result.deduction,
        "counts": result.counts,
        "observations": list(result.observations),
        "findings": [
            {
                "name": f.name,
                "severity": f.severity,
                "evidence": f.evidence,
                "impact": f.impact,
                "action": f.action,
                "verify": f.verify,
                "snippets": getattr(f, "snippets", {}),
            }
            for f in result.findings
        ],
        "advisories": [
            {"name": a.name, "evidence": a.evidence, "recommendation": a.recommendation}
            for a in getattr(result, "advisories", ())
        ],
        "note": "Classroom prototype. This report covers the bundled response checks.",
    }
    return (json.dumps(payload, indent=2) + "\n").encode("utf-8")


def generate_pdf(result):
    pdf = FPDF()
    pdf.set_title(TITLE)
    pdf.add_page()

    def line(text, size=11, style=""):
        pdf.set_font("Helvetica", style, size)
        # Core Helvetica supports Latin-1. Keep reports readable even if an
        # unexpected response header uses characters outside that range.
        text = text.encode("latin-1", errors="replace").decode("latin-1")
        pdf.multi_cell(0, 6, text, new_x="LMARGIN", new_y="NEXT")

    line(TITLE, 17, "B")
    pdf.ln(4)
    for text in report_summary(result):
        line(text)
    pdf.ln(4)
    line("Findings", 14, "B")
    if not result.findings:
        line("No findings in the completed checks.")
    for finding in result.findings:
        pdf.ln(2)
        line(f"{finding.severity} - {finding.name}", 11, "B")
        for text in finding_details(finding):
            line(text)
    advisories = getattr(result, "advisories", ())
    if advisories:
        pdf.ln(3)
        line("Optional Best-Practice Advisories (Non-Scoring)", 12, "B")
        for adv in advisories:
            line(f"- {adv.name}: {adv.recommendation}", 10)
    pdf.ln(3)
    line("Classroom prototype. This report covers the bundled response checks.", 9, "I")
    return bytes(pdf.output())
