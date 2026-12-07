"""CyberEase reports, adapted from the upstream Markdown and FPDF exports."""
from fpdf import FPDF

TITLE = "CyberEase v0.1 - Website Security Report"


def report_summary(result):
    return [
        f"Fictional classroom target: {result.label} ({result.target})",
        f"Health score: {result.score}/100 - {result.rating}",
        f"Calculation: 100 minus {result.deduction} finding points, with a minimum of zero.",
        "Findings: " + ", ".join(f"{severity} {count}" for severity, count in result.counts.items()),
        *result.observations,
    ]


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
    lines.extend(["", "Classroom prototype. This report covers the bundled response checks."])
    return ("\n".join(lines) + "\n").encode("utf-8")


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
    pdf.ln(3)
    line("Classroom prototype. This report covers the bundled response checks.", 9, "I")
    return bytes(pdf.output())
