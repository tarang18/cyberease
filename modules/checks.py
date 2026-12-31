"""Passive response checks adapted from FortifyWebX (MIT, see LICENSE)."""
from dataclasses import dataclass, field

SCORE_DEDUCTIONS = {"High": 60, "Medium": 12, "Low": 6, "Info": 2}


@dataclass(frozen=True)
class Finding:
    name: str
    severity: str
    evidence: str
    impact: str
    action: str
    verify: str
    snippets: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Advisory:
    name: str
    evidence: str
    recommendation: str


# Server fix-it snippets keyed by finding name prefix (copy-ready for small businesses).
REMEDIATION_SNIPPETS = {
    "Missing Content-Security-Policy": {
        "Nginx": 'add_header Content-Security-Policy "default-src \'self\'; frame-ancestors \'none\'" always;',
        "Apache": 'Header always set Content-Security-Policy "default-src \'self\'; frame-ancestors \'none\'"',
        "Express": "app.use(helmet.contentSecurityPolicy({ directives: { defaultSrc: [\"'self'\"], frameAncestors: [\"'none'\"] } }));",
        "Cloudflare": "/*\n  Content-Security-Policy: default-src 'self'; frame-ancestors 'none'",
    },
    "Missing Strict-Transport-Security": {
        "Nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        "Apache": 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
        "Express": "app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));",
        "Cloudflare": "/*\n  Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "Missing X-Frame-Options": {
        "Nginx": 'add_header X-Frame-Options "DENY" always;',
        "Apache": 'Header always set X-Frame-Options "DENY"',
        "Express": 'app.use(helmet.frameguard({ action: "deny" }));',
        "Cloudflare": "/*\n  X-Frame-Options: DENY",
    },
    "Missing X-Content-Type-Options": {
        "Nginx": 'add_header X-Content-Type-Options "nosniff" always;',
        "Apache": 'Header always set X-Content-Type-Options "nosniff"',
        "Express": "app.use(helmet.noSniff());",
        "Cloudflare": "/*\n  X-Content-Type-Options: nosniff",
    },
    "HTTP does not redirect to HTTPS": {
        "Nginx": "server {\n  listen 80;\n  return 308 https://$host$request_uri;\n}",
        "Apache": "RewriteEngine On\nRewriteCond %{HTTPS} !=on\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=308,L]",
        "Express": "if (!req.secure) return res.redirect(308, `https://${req.headers.host}${req.originalUrl}`);",
        "Cloudflare": "# Enable SSL/TLS -> Edge Certificates -> Always Use HTTPS",
    },
    "Cookie attributes missing": {
        "Nginx": 'proxy_cookie_flags ~ secure httponly samesite=lax;',
        "Apache": "Header edit Set-Cookie ^(.*)$ $1;HttpOnly;Secure;SameSite=Lax",
        "Express": 'res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });',
        "Cloudflare": "# Configure Secure, HttpOnly, and SameSite=Lax at your origin cookie emitter",
    },
    "TLS certificate failed verification": {
        "Nginx": "ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;\nssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;",
        "Apache": "SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem\nSSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem",
        "Express": "// Terminate TLS via Caddy, Nginx, or Cloudflare with a valid CA-issued certificate.",
        "Cloudflare": "# Enable Full (Strict) SSL mode with a valid origin certificate",
    },
}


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

EXTENDED_HEADERS = {
    "Referrer-Policy": "Set Referrer-Policy: strict-origin-when-cross-origin to avoid leaking full URLs to third parties.",
    "Permissions-Policy": "Set Permissions-Policy: camera=(), microphone=(), geolocation=() to limit browser feature exposure.",
    "Cross-Origin-Opener-Policy": "Set Cross-Origin-Opener-Policy: same-origin to isolate top-level browsing contexts.",
}


def snippets_for(name):
    for prefix, mapping in REMEDIATION_SNIPPETS.items():
        if name.startswith(prefix):
            return dict(mapping)
    return {}


def check_security_headers(headers):
    findings = []
    for name, (severity, impact, action) in SECURITY_HEADERS.items():
        if not (headers.get(name) or "").strip():
            title = f"Missing {name}"
            findings.append(Finding(
                title, severity, f"HTTPS response had no non-empty {name} header.",
                impact, action, f"Rescan and confirm {name} appears on the HTTPS response.",
                snippets_for(title),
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
            title = f"Cookie attributes missing for {name}"
            findings.append(Finding(
                title, "Medium" if "HttpOnly" in missing else "Low",
                f"HTTPS Set-Cookie for {name} lacks {', '.join(missing)}.",
                "A session cookie without these protections may be exposed through scripts or over HTTP.",
                "Set Secure and HttpOnly on session cookies that do not require JavaScript access.",
                "Rescan or inspect Set-Cookie in developer tools and confirm both flags are present.",
                snippets_for(title),
            ))
    return findings


def check_extended_advisories(headers, cookie_headers):
    """Non-scoring modern defense-in-depth advisories."""
    advisories = []
    for name, rec in EXTENDED_HEADERS.items():
        if not (headers.get(name) or "").strip():
            advisories.append(Advisory(
                f"Consider adding {name}",
                f"HTTPS response did not include {name}.",
                rec,
            ))
    for header in cookie_headers:
        cookie, *attributes = header.split(";")
        name = cookie.partition("=")[0].strip()
        has_samesite = any(attr.strip().lower().startswith("samesite=") for attr in attributes)
        if not has_samesite:
            advisories.append(Advisory(
                f"Consider adding SameSite on {name}",
                f"HTTPS Set-Cookie for {name} omits an explicit SameSite attribute.",
                "Add SameSite=Lax (or Strict for high-sensitivity sessions) to help defend against CSRF.",
            ))
    return advisories


def summarize(findings):
    findings = sorted(findings, key=lambda item: SCORE_DEDUCTIONS[item.severity], reverse=True)
    counts = {level: sum(item.severity == level for item in findings) for level in SCORE_DEDUCTIONS}
    deduction = sum(SCORE_DEDUCTIONS[item.severity] for item in findings)
    score = max(0, 100 - deduction)
    rating = "Good" if score >= 80 else "Moderate" if score >= 50 else "High Risk"
    return findings, counts, score, rating, deduction
