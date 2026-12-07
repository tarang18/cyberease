"""Inspect two HTTP responses from a known, bundled target."""
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPSConnection, HTTPException
import ssl

from demo_site import HOST, TARGETS
from modules.checks import Finding, check_cookie_security, check_security_headers, summarize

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


def observe(connection, path):
    # http.client neither follows redirects nor uses environment proxies.
    try:
        connection.request("GET", path, headers={"User-Agent": "CyberEase/0.1"})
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
    expected_redirect = site.url(path, secure=True)
    if http_status in {301, 302, 303, 307, 308} and http_headers.get("Location") == expected_redirect:
        observations.append(f"HTTP {http_status} redirects to the bundled HTTPS page.")
    else:
        observations.append(f"HTTP {http_status} did not redirect to the expected HTTPS page.")
        findings.append(Finding(
            "HTTP does not redirect to HTTPS", "Medium",
            f"HTTP returned {http_status} without the expected HTTPS redirect.",
            "Customers who follow old HTTP links can load the page without encryption.",
            "Configure the HTTP listener to redirect visitors to the equivalent HTTPS page.",
            "Rescan and confirm the HTTP listener returns a redirect pointing to HTTPS.",
        ))

    try:
        status, headers = observe(
            HTTPSConnection(HOST, site.https_port, timeout=TIMEOUT, context=site.client_tls), path
        )
    except ssl.SSLCertVerificationError as error:
        observations.append("The HTTPS certificate did not pass chain, identity or validity checks. Header and cookie checks were skipped.")
        findings.append(Finding(
            "TLS certificate failed verification", "High", error.verify_message,
            "Browsers may display a warning and customers can lose confidence in the site.",
            "Use a valid certificate with the correct hostname and complete chain.",
            "Rescan and confirm HTTPS succeeds with certificate verification enabled.",
        ))
    except (OSError, HTTPException) as error:
        raise ScanError("The sample HTTPS site did not respond. Restart CyberEase and try again.") from error
    else:
        if status != 200:
            raise ScanError(f"The sample HTTPS page returned HTTP {status}. Restart CyberEase and try again.")
        observations.append(f"HTTPS {status}. The certificate passed local CA, identity and validity checks.")
        findings.extend(check_security_headers(headers))
        findings.extend(check_cookie_security(headers.get_all("Set-Cookie", [])))

    return ScanResult(target, TARGETS[path], tuple(observations), *summarize(findings))
