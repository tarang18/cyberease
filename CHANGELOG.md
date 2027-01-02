# Changelog

## CyberEase v0.2

- Added dual Light/Dark theme, animated radial SVG Security Health Gauge, scan history strip, and automatic Before vs After comparison (`Baseline` vs `Corrected` score delta).
- Added copyable server remediation snippets (`Nginx`, `Apache`, `Express`, `Cloudflare`) inside every website finding, plus non-scoring defense-in-depth advisories (`Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `SameSite`).
- Added Header Posture Matrix table, formula-safe `GET /report/<id>.csv` export, `GET /report/<id>.json` export, `GET /scan/<id>` scan reopen, `GET /health`, `SECURITY.md`, and `@media print` report styling.
- Upgraded the browser-only toolkit with a live password strength meter, 5-item checklist, local CSPRNG passphrase generator (`crypto.getRandomValues`), enhanced URL checks (shorteners, risky TLDs, open-redirect params), and an offline Message Phishing Helper.
- Updated hero header copy and export chip to list `MD·PDF·CSV` plus JSON.
- Relaxed `launch.py` Python requirement from strictly `3.12` to `>=3.11`.
- Expanded tests to 15 Python unit tests plus 4 JavaScript browser-tool tests (`tests/test_browser_tools.mjs`).

## CyberEase v0.1 · Design Thinking 2026

- Rebranded FortifyWebX as CyberEase and rebuilt the Flask interface as one responsive dashboard with a local favicon and upstream credits.
- Adapted the upstream security header checks, cookie checks, severity labels and report export. Cookie flags are now tested as exact attributes, with values omitted from findings.
- Added a fictional storefront with baseline and corrected HTTP/HTTPS configurations, a per-launch classroom certificate, explicit certificate and redirect checks, fixed loopback targets, response timeouts and transport errors.
- Added a bounded health score, severity counts, evidence and business-focused remediation and verification steps.
- Added browser-only password strength estimates and URL heuristics.
- Preserved Markdown and PDF downloads with in-memory scan state and branding.
- Added Python 3.12 launchers with local environment initialization, dependency change detection, automatic browser opening and default-port fallback.
- Retired the upstream crawler and general-purpose CLI, deployment Procfile, old screenshots and sample reports. Removed requests, HTML parsing, terminal color and Gunicorn from the runtime requirements. The classroom release uses Flask, fpdf2, trustme and the Python standard library.
- Added dashboard, HTTP/TLS and browser checks, beginner documentation, demo steps and a portable source archive. The upstream MIT license remains intact.

The original app bound to all interfaces and enabled debug mode by default when self-hosted. Its crawl and check stages could request the same page multiple times, and its hosted demo depended on an external target. CyberEase binds to loopback and inspects the two responses needed for each comparison.
