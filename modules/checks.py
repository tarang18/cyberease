"""Passive response checks adapted from FortifyWebX (MIT, see LICENSE)."""
from dataclasses import dataclass

SCORE_DEDUCTIONS = {"High": 60, "Medium": 12, "Low": 6, "Info": 2}


@dataclass(frozen=True)
class Finding:
    name: str
    severity: str
    evidence: str
    impact: str
    action: str
    verify: str


# Reuse the upstream set of baseline headers and their severity levels.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "Medium", "Unexpected scripts can put customer data at risk.",
        "Configure a Content Security Policy that permits only the sources your site needs.",
    ),
    "Strict-Transport-Security": (
        "Medium", "Returning customers may connect over unencrypted HTTP.",
        "Add Strict-Transport-Security to HTTPS responses after confirming HTTPS works everywhere.",
    ),
    "X-Frame-Options": (
        "Low", "An outside page could frame your site and mislead visitors into clicking it.",
        "Set X-Frame-Options to DENY or SAMEORIGIN, depending on your framing needs.",
    ),
    "X-Content-Type-Options": (
        "Low", "Browsers may guess the wrong type for a file and interpret it as active content.",
        "Set X-Content-Type-Options to nosniff and serve files with the correct Content-Type.",
    ),
}


def check_security_headers(headers):
    findings = []
    for name, (severity, impact, action) in SECURITY_HEADERS.items():
        if not (headers.get(name) or "").strip():
            findings.append(Finding(
                f"Missing {name}", severity, f"HTTPS response had no non-empty {name} header.",
                impact, action, f"Rescan and confirm {name} appears on the HTTPS response.",
            ))
    return findings


def check_cookie_security(cookie_headers):
    findings = []
    for header in cookie_headers:
        cookie, *attributes = header.split(";")
        name = cookie.partition("=")[0].strip()
        flags = {attribute.strip().lower() for attribute in attributes}
        missing = [flag for flag in ("Secure", "HttpOnly") if flag.lower() not in flags]
        if missing:
            findings.append(Finding(
                f"Cookie attributes missing for {name}", "Medium" if "HttpOnly" in missing else "Low",
                f"HTTPS Set-Cookie for {name} lacks {', '.join(missing)}.",
                "A session cookie without these protections may be exposed through scripts or over HTTP.",
                "Set Secure and HttpOnly on session cookies that do not require JavaScript access.",
                "Rescan or inspect Set-Cookie in developer tools and confirm both flags are present.",
            ))
    return findings


def summarize(findings):
    findings = sorted(findings, key=lambda item: SCORE_DEDUCTIONS[item.severity], reverse=True)
    counts = {level: sum(item.severity == level for item in findings) for level in SCORE_DEDUCTIONS}
    deduction = sum(SCORE_DEDUCTIONS[item.severity] for item in findings)
    score = max(0, 100 - deduction)
    rating = "Good" if score >= 80 else "Moderate" if score >= 50 else "High Risk"
    return findings, counts, score, rating, deduction
