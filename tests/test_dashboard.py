from contextlib import ExitStack
from dataclasses import replace
from http.client import HTTPConnection
import re
import ssl
import unittest
from unittest.mock import patch

from app import create_app
from demo_site import HOST, serve_demo
from modules.checks import Finding, check_cookie_security, summarize
from modules.scanner import scan_target


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = ExitStack()
        cls.addClassCleanup(stack.close)
        cls.site = stack.enter_context(serve_demo())
        cls.client = create_app(cls.site).test_client()

    def scan(self, path):
        return self.client.post("/scan", data={"target": self.site.url(path)})

    def test_dashboard_starts_unscanned(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Unscanned", response.data)
        self.assertIn(b"Suspicious Link Checker", response.data)
        self.assertTrue(response.headers["Content-Security-Policy"])
        with self.client.get("/static/favicon.png") as icon:
            self.assertIn(b"\x89PNG", icon.data)

    def test_baseline_http_serves_the_fictional_site(self):
        connection = HTTPConnection(HOST, self.site.http_port, timeout=3)
        try:
            connection.request("GET", "/baseline")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertIn(b"Bluebird Books", response.read())
        finally:
            connection.close()

    def test_baseline_reports_observed_findings_and_high_risk(self):
        result = scan_target(self.site, self.site.url("/baseline"))
        self.assertEqual(result.counts, {"High": 0, "Medium": 4, "Low": 2, "Info": 0})
        self.assertEqual((result.score, result.rating, result.deduction), (40, "High Risk", 60))
        response = self.scan("/baseline")
        self.assertEqual(response.status_code, 200)
        for text in [b"Missing Content-Security-Policy", b"Cookie attributes missing", b"How to verify"]:
            self.assertIn(text, response.data)

    def test_corrected_changes_the_actual_responses(self):
        result = scan_target(self.site, self.site.url("/corrected"))
        self.assertEqual((result.score, result.rating, result.findings), (100, "Good", []))
        self.assertIn("HTTP 308", result.observations[0])
        self.assertIn("certificate passed", result.observations[1])

    def test_untrusted_certificate_records_skipped_checks(self):
        site = replace(self.site, client_tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
        result = scan_target(site, site.url("/corrected"))
        self.assertIn("checks were skipped", result.observations[1])
        self.assertEqual((result.score, result.counts["High"]), (40, 1))

    def test_exact_target_matching_rejects_invalid_input_without_connection(self):
        for target in ("", "https://example.com", self.site.url("/baseline") + "?x=1"):
            with self.subTest(target=target), patch("modules.scanner.observe") as observe:
                response = self.client.post("/scan", data={"target": target})
                self.assertEqual(response.status_code, 400)
                self.assertIn(b"bundled target URLs", response.data)
                observe.assert_not_called()

    def test_unavailable_sample_returns_friendly_error(self):
        with patch("modules.scanner.observe", side_effect=TimeoutError):
            response = self.scan("/baseline")
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"Restart CyberEase", response.data)

    def test_cross_origin_scan_is_rejected(self):
        response = self.client.post("/scan", headers={"Origin": "https://example.com"})
        self.assertEqual(response.status_code, 403)

    def test_large_request_is_rejected(self):
        response = self.client.post("/scan", data={"target": "a" * 5000})
        self.assertEqual(response.status_code, 413)
        self.assertIn(b"request was too large", response.data)

    def test_report_downloads_match_each_scan(self):
        baseline_response = self.scan("/baseline")
        baseline = re.search(rb'href="(/report/[a-f0-9]+)\.md"', baseline_response.data)[1].decode()
        corrected_response = self.scan("/corrected")
        corrected = re.search(rb'href="(/report/[a-f0-9]+)\.md"', corrected_response.data)[1].decode()
        markdown = self.client.get(baseline + ".md")
        self.assertIn(b"Baseline", markdown.data)
        self.assertIn(b"40/100", markdown.data)
        self.assertIn(b"Recommended action", markdown.data)
        self.assertIn(b"100/100", self.client.get(corrected + ".md").data)
        pdf = self.client.get(baseline + ".pdf")
        self.assertEqual(pdf.mimetype, "application/pdf")
        self.assertTrue(pdf.data.startswith(b"%PDF-"))
        self.assertIn("CyberEase_v0.1_baseline.pdf", pdf.headers["Content-Disposition"])
        self.assertEqual(self.client.get(baseline + ".txt").status_code, 404)
        self.assertEqual(create_app(self.site).test_client().get(baseline + ".md").status_code, 404)


class CheckTests(unittest.TestCase):
    def test_cookie_flags_require_an_exact_attribute(self):
        finding, = check_cookie_security(["demo=Secure-HttpOnly; Path=/; securex"])
        self.assertIn("Secure, HttpOnly", finding.evidence)
        self.assertNotIn("Secure-HttpOnly", finding.evidence)
        self.assertEqual(check_cookie_security(["demo=fictional; secure; httponly"]), [])

    def test_score_bands_and_floor(self):
        finding = Finding("Test", "Medium", "", "", "", "")
        self.assertEqual(summarize([finding] * 2)[2:4], (76, "Moderate"))
        self.assertEqual(summarize([finding] * 10)[2:4], (0, "High Risk"))


if __name__ == "__main__":
    unittest.main()
