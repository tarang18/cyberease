"""Optional browser checks against a running dashboard. Requires Playwright."""
import argparse
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def verify(base_url, screenshots):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 950}, accept_downloads=True)
        errors = []
        requests = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("request", lambda request: requests.append(request.url))
        page.goto(base_url, wait_until="networkidle")
        expect(page.get_by_text("Unscanned")).to_be_visible()
        if screenshots:
            page.screenshot(path=screenshots / "CyberEase_Dashboard.png", full_page=True)

        page.get_by_role("button", name="Baseline sample").click()
        page.get_by_role("button", name="Run scan").click()
        expect(page.locator("#score-value")).to_have_text("40 / 100")
        expect(page.get_by_text("Missing Content-Security-Policy")).to_be_visible()
        page.get_by_text("Missing Content-Security-Policy").click()
        expect(page.get_by_text("Unexpected scripts can put customer data at risk.")).to_be_visible()
        if screenshots:
            page.screenshot(path=screenshots / "CyberEase_Baseline.png", full_page=True)
        for label, suffix in (("Markdown", ".md"), ("PDF report", ".pdf")):
            with page.expect_download() as event:
                page.get_by_role("link", name=label).click()
            download = event.value
            assert download.suggested_filename == "CyberEase_v0.1_baseline" + suffix
            assert download.failure() is None

        page.get_by_role("button", name="Corrected sample").click()
        page.get_by_role("button", name="Run scan").click()
        expect(page.locator("#score-value")).to_have_text("100 / 100")
        expect(page.get_by_text("No findings in the completed checks.")).to_be_visible()

        before = len(requests)
        password = page.get_by_label("Sample password")
        for value, expected in (
            ("Bluebird1234567!", "Weak"),
            ("Cedar-Ibis7", "Moderate"),
            ("Maple!Cedar?Orbit7", "Strong estimate"),
        ):
            password.fill(value)
            expect(page.locator("#password-result")).to_contain_text(expected)

        link = page.get_by_label("Link to check")
        link.fill("https://example.com")
        page.get_by_role("button", name="Check link").click()
        expect(page.locator("#link-result")).to_contain_text("No signals")
        link.fill("http://shop.example@192.0.2.10/%6Cogin")
        link.press("Enter")
        expect(page.locator("#link-result")).to_contain_text("4 risk signal")
        link.fill("https://xn--bcher-kva.example")
        link.press("Enter")
        expect(page.locator("#link-result")).to_contain_text("lookalike characters")
        assert len(requests) == before, "Browser tools unexpectedly sent a request."
        if screenshots:
            page.screenshot(path=screenshots / "CyberEase_Corrected.png", full_page=True)

        page.get_by_label("Sample website URL").fill("https://example.com")
        page.get_by_role("button", name="Run scan").click()
        expect(page.get_by_role("alert")).to_contain_text("bundled target URLs")
        assert not errors, errors
        assert all(url.startswith(base_url.rstrip("/") + "/") for url in requests), requests

        page.set_viewport_size({"width": 390, "height": 844})
        page.goto(base_url)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "Mobile layout overflows."
        browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("url", help="URL printed by the CyberEase launcher")
    parser.add_argument("--screenshots", type=Path, help="Directory for optional screenshots")
    args = parser.parse_args()
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    verify(args.url, args.screenshots)
    print("Browser smoke checks passed.")
