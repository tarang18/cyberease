"""Inspect two HTTP responses from a known, bundled target."""
from dataclasses import dataclass
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPSConnection, HTTPException
import ssl

from demo_site import HOST, TARGETS
from modules.checks import (
    Finding,
    check_cookie_security,
    check_extended_advisories,
    check_security_headers,
    snippets_for,
    summarize,
)

TIMEOUT = 3


class ScanError(Exception):
    pass


@dataclass(frozen=True)
class ScanResult:
    target: str
    label: str
    observations: tuple
    findings: list
    counts: dict
    score: int
    rating: str
    deduction: int
    advisories: tuple = ()
    scanned_at: str = ""


def observe(connection, path):
    # http.client neither follows redirects nor uses environment proxies.
    try:
        connection.request("GET", path, headers={"User-Agent": "CyberEase/0.2"})
        response = connection.getresponse()
        return response.status, response.headers
    finally:
        connection.close()


def scan_target(site, target):
    path = next((path for path in TARGETS if target == site.url(path)), None)
    if path is None:
        raise ValueError("Enter one of the two bundled target URLs shown below.")

    try:
        http_status, http_headers = observe(HTTPConnection(HOST, site.http_port, timeout=TIMEOUT), path)
    except (OSError, HTTPException) as error:
        raise ScanError("The sample HTTP site did not respond. Restart CyberEase and try again.") from error

    findings = []
    observations = []
    advisories = []
    expected_redirect = site.url(path, secure=True)
    if http_status in {301, 302, 303, 307, 308} and http_headers.get("Location") == expected_redirect:
        observations.append(f"HTTP {http_status} redirects to the bundled HTTPS page.")
    else:
        observations.append(f"HTTP {http_status} did not redirect to the expected HTTPS page.")
        title = "HTTP does not redirect to HTTPS"
        findings.append(Finding(
            title, "Medium",
            f"HTTP returned {http_status} without the expected HTTPS redirect.",
            "Customers who follow old HTTP links can load the page without encryption.",
            "Configure the HTTP listener to redirect visitors to the equivalent HTTPS page.",
            "Rescan and confirm the HTTP listener returns a redirect pointing to HTTPS.",
            snippets_for(title),
        ))

    try:
        status, headers = observe(
            HTTPSConnection(HOST, site.https_port, timeout=TIMEOUT, context=site.client_tls), path
        )
    except ssl.SSLCertVerificationError as error:
        observations.append("The HTTPS certificate did not pass chain, identity or validity checks. Header and cookie checks were skipped.")
        title = "TLS certificate failed verification"
        findings.append(Finding(
            title, "High", error.verify_message,
            "Browsers may display a warning and customers can lose confidence in the site.",
            "Use a valid certificate with the correct hostname and complete chain.",
            "Rescan and confirm HTTPS succeeds with certificate verification enabled.",
            snippets_for(title),
        ))
    except (OSError, HTTPException) as error:
        raise ScanError("The sample HTTPS site did not respond. Restart CyberEase and try again.") from error
    else:
        if status != 200:
            raise ScanError(f"The sample HTTPS page returned HTTP {status}. Restart CyberEase and try again.")
        observations.append(f"HTTPS {status}. The certificate passed local CA, identity and validity checks.")
        cookies = headers.get_all("Set-Cookie", [])
        findings.extend(check_security_headers(headers))
        findings.extend(check_cookie_security(cookies))
        advisories.extend(check_extended_advisories(headers, cookies))

    scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return ScanResult(
        target,
        TARGETS[path],
        tuple(observations),
        *summarize(findings),
        advisories=tuple(advisories),
        scanned_at=scanned_at,
    )
