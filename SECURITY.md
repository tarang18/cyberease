# Security Policy — CyberEase

CyberEase is a local, defensive educational security dashboard designed to run exclusively on loopback (`127.0.0.1`).

## Built-In Safety Boundaries

- **Loopback Only:** Both the Flask dashboard and the bundled Bluebird Books HTTP/HTTPS demo servers bind strictly to `127.0.0.1`.
- **Exact Target Allowlist:** The scanner accepts only the two bundled demo URLs printed on the dashboard. Arbitrary external hosts and query strings are rejected with HTTP `400` before any socket is opened.
- **Zero Outbound Calls in Browser Tools:** Password Security, Suspicious Link Checker, and Message Phishing Helper execute 100% locally in the browser and never transmit user input.
- **Strict Response Headers:** Enforces `Content-Security-Policy` (`default-src 'self'`, no inline scripts), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and `Cache-Control: no-store`.
- **CSRF & Size Guards:** Rejects cross-origin `POST /scan` requests (`403`) and caps request payloads at `4 KB` (`413`).
- **Spreadsheet-Safe CSV Export:** Escapes leading formula-trigger characters (`=`, `+`, `-`, `@`, tab, CR) in exported CSV cells.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `tarang18/cyberease` rather than opening a public issue.
