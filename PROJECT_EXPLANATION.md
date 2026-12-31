# How CyberEase works

Small business owners may know they need to secure their website but have trouble turning technical settings into decisions. CyberEase connects a real observation, such as a missing response header, to a business consequence and an action the owner can discuss with their website provider.

## From the browser to Flask

The browser loads an HTML page styled with CSS. Submitting **Run scan** sends a short POST request with the selected sample URL to Flask. Flask checks that the URL matches one of the two bundled URLs and calls Python code to inspect the sample response. Flask then fills in the same template with the results. Browser JavaScript handles the sample buttons and runs the password and link tools locally.

## How a scan collects evidence

Both sample configurations serve the same fictional storefront. Python makes a GET request to the chosen sample's HTTP path and a separate GET request to its HTTPS path. It compares the HTTP status and redirect destination to the expected HTTPS URL and validates the HTTPS certificate against a local classroom authority. It checks the HTTPS message for four protective headers and the Secure and HttpOnly cookie attributes. The response determines each finding. CyberEase requests the two known paths directly and does not follow returned redirects.

## How scoring works

Start at 100. Each High finding subtracts 60 points, Medium subtracts 12, Low subtracts 6, and Info subtracts 2. Zero is the floor. Scores from 80 to 100 are **Good**, 50 to 79 are **Moderate**, and 0 to 49 are **High Risk**. The baseline has four Medium and two Low findings, so the score is 100 − 48 − 12 = 40. The corrected setup has no findings and scores 100. A TLS verification failure skips the HTTPS header and cookie checks and records a High finding.

## How the browser tools work

Password Security looks at length, a small set of common patterns, adjacent characters such as `1234`, and short repeating patterns. A longer unique passphrase can score well. The field stays out of the scan form, and JavaScript sends and stores no password.

Suspicious Link Checker parses URL text locally. Examples of warning signals include HTTP, an `@` that hides the destination, a long hostname, a numeric IP, escaped text and internationalized hostnames. These signals can occur for legitimate reasons, and deceptive URLs may have none of them.

## What we reused and added

The upstream FortifyWebX repository provided a Flask web frontend, response-header and cookie checks, severity labels and Markdown/PDF reports. In CyberEase, Python handles HTTP and TLS, findings, scoring and reports. Flask handles routes and templates. The two sample servers, local certificate authority, dashboard, revised scoring, remediation text, browser-only tools, launchers and tests are CyberEase additions.

## Limits and future work

The demo covers one bundled page at a time. It checks header presence and selected cookie attributes, plus non-scoring defense-in-depth advisories (`Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `SameSite`). Copy-ready `Nginx`, `Apache`, `Express`, and `Cloudflare` fix snippets, **Before vs After** comparisons, JSON/Markdown/PDF exports, and three browser-only safety tools (**Password Security**, **Suspicious Link Checker**, **Message Phishing Helper**) are included in `v0.2`. It performs no authenticated checks, scanning of public sites, or ongoing monitoring. A score of 100 means all completed scoring checks on the sample passed.

## 15 viva questions

1. **What problem does CyberEase address?** It helps small business owners understand a few common website settings and see what to fix.
2. **What is Flask?** Flask is a Python framework that receives browser requests and returns web pages or downloads.
3. **What does the browser send for a scan?** It sends the chosen sample URL as a form field in a POST request.
4. **Why do you compare two configurations of the same page?** Holding the content constant makes it easy to see the effect of the configuration changes.
5. **What does HTTPS do?** It encrypts data between client and server and uses a certificate to verify the server's identity.
6. **Why check both HTTP and HTTPS?** HTTPS can work while HTTP still serves the page without encryption. Checking both shows whether HTTP redirects.
7. **What does Content-Security-Policy do?** It limits which resources the browser can load and how the page can be embedded, depending on the policy.
8. **Why use Secure and HttpOnly on session cookies?** Secure limits sending the cookie to secure connections. HttpOnly prevents page JavaScript from reading it.
9. **How does CyberEase calculate 40 for the baseline?** It subtracts 12 points for each of four Medium findings and 6 points for each of two Low findings.
10. **What does a 100 score mean?** No findings were recorded in that run's completed checks.
11. **Why is the password check local?** The browser can evaluate a fictional password without sending it to Flask.
12. **Does a long password always get a strong estimate?** Common words, sequences and repeated chunks can still produce a Weak result.
13. **What does a link warning tell you?** It identifies a URL feature worth inspecting. A signal alone does not prove a link is phishing.
14. **Why use a virtual environment?** It keeps the project's Python packages separate from other project and system packages.
15. **What came from the upstream repository?** The main foundations were Flask, passive header and cookie checks, severity labels, and Markdown and PDF exports.
