# Changelog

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
