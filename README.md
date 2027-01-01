# CyberEase v0.2

**Cybersecurity Made for Small Businesses**

One Dashboard. No Security Team Required.

CyberEase is a **Design Thinking 2026** local security dashboard. It uses two configurations of Bluebird Books, a fictional business, to show how everyday website settings affect customer security — plus copy-ready server fixes and private browser-only safety tools.

## Prototype Preview

![CyberEase v0.2 dashboard preview](docs/images/prototype-dashboard.png)

## Features

- **Security Health Score** shows an animated radial 0–100 gauge, risk category, severity totals, scan history, and automatic **Before vs After** comparison delta.
- **Website Vulnerability Scanner** reads real HTTP and HTTPS responses from the two bundled sample URLs. It checks HTTPS, local certificate validation, redirection, four security headers, two cookie attributes, plus non-scoring defense-in-depth advisories (`Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `SameSite`).
- **Copy-Ready Fix-It Snippets** provide switchable `Nginx`, `Apache`, `Express`, and `Cloudflare` remediation snippets for every finding.
- **Password Security** estimates strength and entropy locally with a 5-point checklist and an offline CSPRNG passphrase generator. Input stays in the browser.
- **Suspicious Link Checker** flags URL structure risks (HTTPS, `@` spoofing, subdomains, IP hosts, escapes, punycode, shorteners, risky TLDs, redirect params) in the browser without opening the link.
- **Message Phishing Helper** flags urgency, credential, invoice, and generic-greeting lures inside pasted email/SMS text 100% offline.
- **Security Recommendations** describe evidence, business impact, remediation and verification steps, plus a **Header Posture Matrix** table. Export as **Markdown**, **PDF**, **JSON**, formula-safe **CSV**, or **Print**.
- **Security Policy:** See [SECURITY.md](SECURITY.md) for loopback, target-allowlist, CSP, and CSRF guarantees.
- **Light / Dark Studio Theme** toggle persisted locally in the browser.

## Install and launch

Install **Python 3.11+** (3.12 recommended) with pip and venv support. On Windows use a 64-bit build, and on Apple Silicon use a native arm64 build. Choose the appropriate installer from the [Python downloads page](https://www.python.org/downloads/). Use a current browser with JavaScript enabled.

Extract the whole ZIP into a writable directory. On first launch the script creates `.venv` in the project and installs dependencies, which ordinarily requires internet access. Subsequent launches reuse the installed dependencies and can run offline.

| Platform | Launch from the extracted `CyberEase` directory |
| --- | --- |
| macOS | `sh ./start_mac.command` in Terminal |
| Windows 10 or 11 | Double-click `start_windows.bat`, or type `start_windows.bat` in Command Prompt |
| Ubuntu | `sh ./start_linux.sh` in a terminal |

The launcher opens the dashboard at **http://127.0.0.1:5000** when available or tries **http://127.0.0.1:5001**. Use the exact URL printed in the launcher window. Keep that window open during the demo and press **Ctrl+C** to stop.

For a first run without internet, prepare a wheel directory for the same operating system, architecture and Python 3.12 on a connected machine. Run `python -m pip download --only-binary=:all: -r requirements.txt -d wheels`. Copy that directory alongside the app and set `PIP_NO_INDEX=1` and `PIP_FIND_LINKS` to its absolute path before running the launcher. Dependencies can also be installed by the launcher ahead of class on the presentation laptop.

## Architecture

`launch.py` sets up the Python environment. `app.py` binds the Flask dashboard to loopback using Werkzeug with debug disabled. `demo_site.py` starts two loopback listeners on OS-assigned ports for the storefront. It uses a fresh local certificate authority per launch, trusted only by the scanner. `modules/` inspect responses, calculate the score and generate download bytes. The HTML resides in `templates/`, the fictional storefront in `demo/`, and CSS, JavaScript and the favicon in `static/`.

## Tests

With the application dependencies installed, run one of these commands from the project directory.

- macOS or Linux: `.venv/bin/python -m unittest discover -s tests -v`
- Windows Command Prompt: `.venv\Scripts\python.exe -m unittest discover -s tests -v`

The tests start their own loopback fixtures. Playwright browser verification is optional and documented in [AGENTS.md](AGENTS.md).

## Classroom scope

The scanner accepts exactly the two sample URLs printed in the dashboard. Its score covers the completed response checks on one sample page. Header checks cover presence and the cookie check covers Secure and HttpOnly attributes. Certificate validation uses the classroom authority, so the HTTPS sample may show a browser certificate warning if opened directly. Use the dashboard to run the comparison. The HSTS check observes the header on the sample. Browsers apply HSTS to domain names rather than IP addresses.

Password and link results are heuristics. Reports cover only the website scan and are held in memory for the latest 20 scans until the app closes. Download a copy before stopping the launcher.

## Upstream credits

Based on FortifyWebX Scanner by Musfira, commit `ab5b2df0b49cf5cc352f9db1be650014aed101b7`. CyberEase adapts its Flask architecture, header and cookie checks, severity labels, and Markdown and FPDF reporting. The dashboard, health-score formula, remediation guidance, local fixtures, browser tools, launchers and test suite are new. The upstream MIT license and copyright notice are preserved in [LICENSE](LICENSE). [FortifyWebX Scanner](https://github.com/MUSFIRA-ZAFAR/fortifywebx-scanner)

- [Demo guide](DEMO_GUIDE.md)
- [Project explanation and viva questions](PROJECT_EXPLANATION.md)
- [Troubleshooting](TROUBLESHOOTING.md)
- [Changelog](CHANGELOG.md)
