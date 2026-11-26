"""Passive website security auditor.

Conducts non-invasive, passive security checks against web targets:
- SSL/TLS certificate validity & configuration
- HTTP to HTTPS redirection & transport security
- HTTP Security Headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
- Cookie security attributes (Secure, HttpOnly, SameSite)
- Server & technology information disclosure
- Reconnaissance & sensitive endpoints (robots.txt, security.txt, .git, .env)
- HTML & client-side risks (mixed content, insecure form actions, tabnabbing, comment secrets, outdated libraries)
- Groq-LLM-powered contextual web security review
"""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional

import requests

from warden.models import Finding, ScanReport, ScanSummary, Severity
from warden.scanner.aggregator import aggregate, severity_counts
from warden.scanner.llm_reviewer import (
    GROQ_API_URL,
    LLMReviewError,
    _chunk,
    _extract_json_array,
    _get_api_key,
)
from warden.scanner.safe_target import UnsafeTargetError, validate_public_url

DEFAULT_TIMEOUT = 8.0
USER_AGENT = "Warden-Security-Auditor/0.1 (+https://github.com/warden/warden; passive security review)"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024

WEB_LLM_SYSTEM_PROMPT = """You are a senior web application security auditor reviewing a website's passive security scan results.

You will be given:
1. Target URL, HTTP status code, and final destination URL
2. Response headers and SSL/TLS configuration
3. Cookie attributes and security flags
4. Discovered metadata, robots.txt directives, and client-side HTML indicators
5. Deterministic static findings already flagged

Your job is strictly to perform a CONTEXTUAL review of the website's security posture and explain realistic risks and defense-in-depth mitigations.
You must NEVER output exploit payloads, attack scripts, or step-by-step penetration testing exploitation steps.

Identify weaknesses such as:
- Defense-in-depth gaps in header configuration (e.g. CSP bypass vectors given specific script sources)
- Insecure session management patterns
- Architectural information disclosure
- Missing security contact / vulnerability disclosure policy implications
- Clickjacking, MIME-sniffing, or CORS implications specific to the site's profile

Respond with ONLY a JSON array of finding objects (no markdown fences, no explanatory text):
[
  {
    "title": "Short descriptive title",
    "description": "1-3 sentences describing the weakness and why it poses risk",
    "severity": "critical" | "high" | "medium" | "low" | "info",
    "category": "headers" | "cookies" | "ssl" | "disclosure" | "client-side" | "policy",
    "file_path": "Header name, endpoint, or URL component",
    "snippet": "Short relevant snippet or header value (or null)",
    "recommendation": "1-2 sentences with concrete remediation / configuration directives",
    "confidence": 0.9
  }
]

If you have no additional findings beyond what is already evident, return an empty array: []
"""


def _normalize_url(raw_url: str) -> str:
    """Ensure URL has an HTTP or HTTPS scheme."""
    url = raw_url.strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url
    return url


def _safe_get(url: str, **kwargs: Any) -> requests.Response:
    """Fetch one public URL without following unvalidated redirects."""
    validate_public_url(url)
    headers = kwargs.pop("headers", {"User-Agent": USER_AGENT})
    timeout = kwargs.pop("timeout", DEFAULT_TIMEOUT)
    response = requests.get(
        url,
        timeout=timeout,
        headers=headers,
        stream=True,
        allow_redirects=False,
        **kwargs,
    )
    content = bytearray()
    for chunk in response.iter_content(chunk_size=64 * 1024):
        remaining = MAX_RESPONSE_BYTES - len(content)
        if remaining <= 0:
            break
        content.extend(chunk[:remaining])
        if len(chunk) > remaining:
            break
    response._content = bytes(content)
    response._content_consumed = True
    response.close()
    return response


def _get_following_public_redirects(url: str) -> requests.Response:
    current_url = url
    for _ in range(6):
        response = _safe_get(current_url)
        if response.status_code not in (301, 302, 303, 307, 308):
            return response
        location = response.headers.get("Location")
        if not location:
            return response
        next_url = urllib.parse.urljoin(current_url, location)
        validate_public_url(next_url)
        current_url = next_url
    raise UnsafeTargetError("The target redirected too many times.")


def _check_tls_cert(hostname: str, port: int = 443) -> tuple[dict[str, Any], list[Finding]]:
    """Inspect SSL/TLS certificate and protocol safely."""
    findings: list[Finding] = []
    cert_info: dict[str, Any] = {}

    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except Exception:
        ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=DEFAULT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()
                cert_info = {
                    "version": version,
                    "cipher": cipher[0] if cipher else "unknown",
                    "subject": dict(x[0] for x in cert.get("subject", ())),
                    "issuer": dict(x[0] for x in cert.get("issuer", ())),
                    "notAfter": cert.get("notAfter"),
                    "notBefore": cert.get("notBefore"),
                }

                # Check expiration
                if cert.get("notAfter"):
                    # Format: 'May 15 12:00:00 2025 GMT'
                    expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (expiry - datetime.now(timezone.utc)).days
                    if days_left < 0:
                        findings.append(Finding(
                            id="web:ssl-cert-expired",
                            title="SSL/TLS Certificate Expired",
                            description=f"The SSL certificate for {hostname} expired {abs(days_left)} days ago.",
                            severity=Severity.CRITICAL,
                            category="ssl",
                            file_path=f"https://{hostname}",
                            snippet=f"Expired on: {cert.get('notAfter')}",
                            recommendation="Renew the SSL/TLS certificate immediately using Let's Encrypt or your certificate authority.",
                            source="static",
                            confidence=1.0,
                        ))
                    elif days_left < 14:
                        findings.append(Finding(
                            id="web:ssl-cert-expiring-soon",
                            title=f"SSL/TLS Certificate Expiring in {days_left} Days",
                            description=f"The SSL certificate for {hostname} will expire soon ({days_left} days remaining).",
                            severity=Severity.HIGH if days_left < 7 else Severity.MEDIUM,
                            category="ssl",
                            file_path=f"https://{hostname}",
                            snippet=f"Expires on: {cert.get('notAfter')}",
                            recommendation="Ensure automated certificate renewal (e.g. certbot or ACME client) is active and renewing before expiration.",
                            source="static",
                            confidence=1.0,
                        ))

                # Check deprecated TLS version
                if version in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
                    findings.append(Finding(
                        id="web:deprecated-tls-version",
                        title=f"Deprecated TLS Protocol ({version}) Negotiated",
                        description=f"The server negotiated {version}, which is deprecated, insecure, and vulnerable to cryptographic attacks.",
                        severity=Severity.HIGH,
                        category="ssl",
                        file_path=f"https://{hostname}",
                        snippet=f"Negotiated protocol: {version}",
                        recommendation="Disable TLS 1.0, 1.1 and SSL protocols. Enforce TLS 1.2 or TLS 1.3 in web server/load balancer settings.",
                        source="static",
                        confidence=1.0,
                    ))

    except ssl.SSLCertVerificationError as e:
        findings.append(Finding(
            id="web:ssl-cert-invalid",
            title="SSL/TLS Certificate Verification Failed",
            description=f"The certificate for {hostname} is untrusted or self-signed: {str(e)}",
            severity=Severity.CRITICAL,
            category="ssl",
            file_path=f"https://{hostname}",
            snippet=str(e),
            recommendation="Install a valid SSL/TLS certificate issued by a trusted Certificate Authority (e.g. Let's Encrypt).",
            source="static",
            confidence=1.0,
        ))
    except Exception as e:
        cert_info["error"] = str(e)

    return cert_info, findings


def _check_http_to_https_redirect(parsed_url: urllib.parse.ParseResult) -> list[Finding]:
    """Test if plain HTTP redirects to HTTPS."""
    findings: list[Finding] = []
    http_url = f"http://{parsed_url.netloc}{parsed_url.path or '/'}"
    try:
        r = _safe_get(
            http_url,
        )
        location = r.headers.get("Location", "")
        if r.status_code in (301, 302, 307, 308) and location.startswith("https://"):
            # Good: properly redirects to HTTPS
            pass
        elif r.status_code < 400:
            findings.append(Finding(
                id="web:no-http-to-https-redirect",
                title="Unencrypted HTTP Not Redirected to HTTPS",
                description="Plain HTTP requests to the server are served without redirecting to HTTPS, allowing unencrypted eavesdropping and downgrade attacks.",
                severity=Severity.HIGH,
                category="ssl",
                file_path=http_url,
                snippet=f"HTTP status {r.status_code}, Location: '{location}'",
                recommendation="Configure your web server or load balancer to issue an HTTP 301 Permanent Redirect to HTTPS for all requests.",
                source="static",
                confidence=0.95,
            ))
    except Exception:
        # HTTP port might be completely closed, which is safe/fine
        pass
    return findings


def _check_security_headers(headers: dict[str, str], url: str) -> list[Finding]:
    """Audit HTTP security response headers."""
    findings: list[Finding] = []
    norm_headers = {k.lower(): v for k, v in headers.items()}

    # 1. Strict-Transport-Security (HSTS)
    hsts = norm_headers.get("strict-transport-security")
    if not hsts:
        findings.append(Finding(
            id="web:missing-hsts",
            title="Missing Strict-Transport-Security (HSTS) Header",
            description="The HSTS header is missing, allowing potential SSL stripping and man-in-the-middle attacks.",
            severity=Severity.HIGH,
            category="headers",
            file_path=url,
            snippet=None,
            recommendation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' to all HTTPS responses.",
            source="static",
            confidence=1.0,
        ))
    else:
        # Check max-age
        max_age_match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
        if max_age_match:
            max_age = int(max_age_match.group(1))
            if max_age < 15768000:  # < 6 months
                findings.append(Finding(
                    id="web:weak-hsts-maxage",
                    title="Short HSTS max-age Duration",
                    description=f"HSTS max-age is set to {max_age} seconds, which is less than the recommended 1 year (31536000 seconds).",
                    severity=Severity.LOW,
                    category="headers",
                    file_path=url,
                    snippet=f"Strict-Transport-Security: {hsts}",
                    recommendation="Increase HSTS max-age to at least 31536000 (1 year).",
                    source="static",
                    confidence=0.9,
                ))
        if "includesubdomains" not in hsts.lower():
            findings.append(Finding(
                id="web:hsts-missing-includesubdomains",
                title="HSTS Missing 'includeSubDomains' Directive",
                description="The HSTS policy does not cover subdomains, leaving subdomains vulnerable to MITM attacks.",
                severity=Severity.LOW,
                category="headers",
                file_path=url,
                snippet=f"Strict-Transport-Security: {hsts}",
                recommendation="Add '; includeSubDomains' to your Strict-Transport-Security header directive.",
                source="static",
                confidence=0.85,
            ))

    # 2. Content-Security-Policy (CSP)
    csp = norm_headers.get("content-security-policy")
    if not csp:
        findings.append(Finding(
            id="web:missing-csp",
            title="Missing Content-Security-Policy (CSP) Header",
            description="Content-Security-Policy header is absent. CSP provides defense-in-depth against Cross-Site Scripting (XSS) and data injection.",
            severity=Severity.MEDIUM,
            category="headers",
            file_path=url,
            snippet=None,
            recommendation="Implement a robust CSP, starting with 'default-src \\'self\\'; script-src \\'self\\'; object-src \\'none\\'; base-uri \\'self\\';'.",
            source="static",
            confidence=1.0,
        ))
    else:
        if "'unsafe-inline'" in csp.lower():
            findings.append(Finding(
                id="web:csp-unsafe-inline",
                title="Content-Security-Policy Contains 'unsafe-inline'",
                description="The CSP allows 'unsafe-inline' scripts or styles, substantially weakening protection against XSS vulnerabilities.",
                severity=Severity.MEDIUM,
                category="headers",
                file_path=url,
                snippet=f"Content-Security-Policy: {csp[:160]}...",
                recommendation="Replace 'unsafe-inline' with cryptographic nonces (e.g. 'nonce-rAnd0m') or SHA-256 hashes.",
                source="static",
                confidence=0.95,
            ))
        if "'unsafe-eval'" in csp.lower():
            findings.append(Finding(
                id="web:csp-unsafe-eval",
                title="Content-Security-Policy Contains 'unsafe-eval'",
                description="The CSP allows 'unsafe-eval', permitting runtime string-to-code execution (eval, setTimeout, new Function).",
                severity=Severity.MEDIUM,
                category="headers",
                file_path=url,
                snippet=f"Content-Security-Policy: {csp[:160]}...",
                recommendation="Refactor dynamic evaluations and remove 'unsafe-eval' from your script-src directive.",
                source="static",
                confidence=0.95,
            ))
        if re.search(r"script-src[^;]*\*", csp, re.IGNORECASE):
            findings.append(Finding(
                id="web:csp-wildcard-source",
                title="Content-Security-Policy Uses Wildcard (*) in script-src",
                description="Wildcard '*' in script-src allows executing scripts from any external domain, negating XSS protection.",
                severity=Severity.HIGH,
                category="headers",
                file_path=url,
                snippet=f"Content-Security-Policy: {csp[:160]}...",
                recommendation="Specify explicit trusted origins or nonces instead of wildcard '*' in script-src.",
                source="static",
                confidence=0.95,
            ))

    # 3. X-Frame-Options (Clickjacking)
    xfo = norm_headers.get("x-frame-options")
    frame_ancestors = "frame-ancestors" in (csp or "").lower()
    if not xfo and not frame_ancestors:
        findings.append(Finding(
            id="web:missing-x-frame-options",
            title="Missing Anti-Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
            description="Neither X-Frame-Options nor CSP 'frame-ancestors' is specified, allowing the website to be framed inside an iframe for Clickjacking attacks.",
            severity=Severity.MEDIUM,
            category="headers",
            file_path=url,
            snippet=None,
            recommendation="Set 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN', and include 'frame-ancestors \\'self\\';' in CSP.",
            source="static",
            confidence=1.0,
        ))

    # 4. X-Content-Type-Options
    xcto = norm_headers.get("x-content-type-options")
    if not xcto or "nosniff" not in xcto.lower():
        findings.append(Finding(
            id="web:missing-x-content-type-options",
            title="Missing X-Content-Type-Options: nosniff",
            description="The X-Content-Type-Options header is missing or not set to 'nosniff'. Browsers may perform MIME sniffing and execute disguised scripts.",
            severity=Severity.LOW,
            category="headers",
            file_path=url,
            snippet=f"X-Content-Type-Options: {xcto}" if xcto else None,
            recommendation="Add 'X-Content-Type-Options: nosniff' to all HTTP responses.",
            source="static",
            confidence=1.0,
        ))

    # 5. Referrer-Policy
    rp = norm_headers.get("referrer-policy")
    if not rp:
        findings.append(Finding(
            id="web:missing-referrer-policy",
            title="Missing Referrer-Policy Header",
            description="No Referrer-Policy header is set. User navigation can leak sensitive URL query parameters, tokens, or paths to third-party domains.",
            severity=Severity.LOW,
            category="headers",
            file_path=url,
            snippet=None,
            recommendation="Add 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
            source="static",
            confidence=0.95,
        ))
    elif "unsafe-url" in rp.lower():
        findings.append(Finding(
            id="web:unsafe-referrer-policy",
            title="Insecure Referrer-Policy ('unsafe-url')",
            description="Referrer-Policy is set to 'unsafe-url', transmitting full URL paths and query parameters to any destination over unencrypted HTTP.",
            severity=Severity.MEDIUM,
            category="headers",
            file_path=url,
            snippet=f"Referrer-Policy: {rp}",
            recommendation="Change Referrer-Policy to 'strict-origin-when-cross-origin' or 'same-origin'.",
            source="static",
            confidence=1.0,
        ))

    # 6. Permissions-Policy
    pp = norm_headers.get("permissions-policy")
    if not pp:
        findings.append(Finding(
            id="web:missing-permissions-policy",
            title="Missing Permissions-Policy Header",
            description="Permissions-Policy (formerly Feature-Policy) is not defined, leaving browser APIs (camera, microphone, geolocation) unrestricted.",
            severity=Severity.INFO,
            category="headers",
            file_path=url,
            snippet=None,
            recommendation="Add 'Permissions-Policy: camera=(), microphone=(), geolocation=()' to restrict unused sensitive browser features.",
            source="static",
            confidence=0.9,
        ))

    # 7. Information disclosure: Server and X-Powered-By
    server = norm_headers.get("server")
    if server:
        # Check if version numbers are disclosed
        if re.search(r"/\d+(\.\d+)*", server):
            findings.append(Finding(
                id="web:server-version-disclosure",
                title=f"Detailed Web Server Version Disclosed ({server})",
                description=f"The Server header reveals exact software version information: '{server}'. This aids attackers in targeting known CVEs.",
                severity=Severity.LOW,
                category="disclosure",
                file_path=url,
                snippet=f"Server: {server}",
                recommendation="Disable banner version tokens (e.g. 'ServerTokens Prod' in Apache or 'server_tokens off;' in Nginx).",
                source="static",
                confidence=0.95,
            ))

    powered_by = norm_headers.get("x-powered-by")
    if powered_by:
        findings.append(Finding(
            id="web:x-powered-by-disclosure",
            title=f"Backend Technology Disclosed via X-Powered-By ({powered_by})",
            description=f"The X-Powered-By header advertises underlying server-side framework details: '{powered_by}'.",
            severity=Severity.LOW,
            category="disclosure",
            file_path=url,
            snippet=f"X-Powered-By: {powered_by}",
            recommendation="Remove the X-Powered-By header (e.g. app.disable('x-powered-by') in Express or expose_php = Off in php.ini).",
            source="static",
            confidence=1.0,
        ))

    # 8. Cross-Origin policies
    coop = norm_headers.get("cross-origin-opener-policy")
    if not coop:
        findings.append(Finding(
            id="web:missing-coop",
            title="Missing Cross-Origin-Opener-Policy (COOP)",
            description="COOP is missing, meaning browsing contexts can be accessed cross-origin via window.opener, risking Spectre/XS-Leaks.",
            severity=Severity.INFO,
            category="headers",
            file_path=url,
            snippet=None,
            recommendation="Consider adding 'Cross-Origin-Opener-Policy: same-origin'.",
            source="static",
            confidence=0.85,
        ))

    return findings


def _check_cookies(response: requests.Response, url: str) -> list[Finding]:
    """Inspect Set-Cookie headers for Secure, HttpOnly, and SameSite."""
    findings: list[Finding] = []
    set_cookie_headers = [v for k, v in response.raw.headers.items() if k.lower() == "set-cookie"]

    for raw_cookie in set_cookie_headers:
        cookie_parts = [p.strip() for p in raw_cookie.split(";")]
        name_val = cookie_parts[0] if cookie_parts else "cookie"
        name = name_val.split("=")[0].strip()
        flags = [p.lower() for p in cookie_parts[1:]]

        # Is it a sensitive/session cookie?
        is_session = any(k in name.lower() for k in ("sess", "auth", "token", "jwt", "id", "login", "key", "sid"))

        # Check Secure flag
        if "secure" not in flags and url.startswith("https://"):
            findings.append(Finding(
                id=f"web:cookie-missing-secure:{name}",
                title=f"Cookie '{name}' Missing 'Secure' Flag",
                description=f"The cookie '{name}' does not have the 'Secure' attribute, allowing it to be transmitted in cleartext over unencrypted HTTP.",
                severity=Severity.HIGH if is_session else Severity.MEDIUM,
                category="cookies",
                file_path=f"Set-Cookie: {name}",
                snippet=raw_cookie[:140],
                recommendation=f"Add '; Secure' when setting cookie '{name}'.",
                source="static",
                confidence=1.0,
            ))

        # Check HttpOnly flag
        if "httponly" not in flags:
            findings.append(Finding(
                id=f"web:cookie-missing-httponly:{name}",
                title=f"Cookie '{name}' Missing 'HttpOnly' Flag",
                description=f"The cookie '{name}' lacks the 'HttpOnly' flag, making it accessible to client-side JavaScript and vulnerable to theft via XSS.",
                severity=Severity.HIGH if is_session else Severity.LOW,
                category="cookies",
                file_path=f"Set-Cookie: {name}",
                snippet=raw_cookie[:140],
                recommendation=f"Add '; HttpOnly' when setting cookie '{name}' if JavaScript access is not required.",
                source="static",
                confidence=1.0,
            ))

        # Check SameSite
        samesite_present = any(f.startswith("samesite") for f in flags)
        if not samesite_present:
            findings.append(Finding(
                id=f"web:cookie-missing-samesite:{name}",
                title=f"Cookie '{name}' Missing 'SameSite' Attribute",
                description=f"The cookie '{name}' does not specify a 'SameSite' policy, increasing vulnerability to Cross-Site Request Forgery (CSRF).",
                severity=Severity.MEDIUM if is_session else Severity.LOW,
                category="cookies",
                file_path=f"Set-Cookie: {name}",
                snippet=raw_cookie[:140],
                recommendation=f"Set '; SameSite=Lax' or '; SameSite=Strict' for cookie '{name}'.",
                source="static",
                confidence=0.9,
            ))
        elif "samesite=none" in flags and "secure" not in flags:
            findings.append(Finding(
                id=f"web:cookie-samesite-none-insecure:{name}",
                title=f"Cookie '{name}' Uses SameSite=None Without Secure",
                description=f"SameSite=None without the Secure attribute is rejected by modern browsers and constitutes an insecure configuration.",
                severity=Severity.HIGH,
                category="cookies",
                file_path=f"Set-Cookie: {name}",
                snippet=raw_cookie[:140],
                recommendation=f"Whenever 'SameSite=None' is used, always include the 'Secure' attribute.",
                source="static",
                confidence=1.0,
            ))

    return findings


def _check_html_content(html: str, base_url: str) -> list[Finding]:
    """Examine client-side HTML for mixed content, insecure forms, tabnabbing, and secrets."""
    findings: list[Finding] = []
    is_https = base_url.startswith("https://")

    # 1. Mixed Content
    if is_https:
        mixed_scripts = re.findall(r'<script[^>]+src=["\'](http://[^"\']+)["\']', html, re.IGNORECASE)
        for src in mixed_scripts[:3]:
            findings.append(Finding(
                id=f"web:mixed-content-script:{src}",
                title="Mixed Active Content: Insecure HTTP Script on HTTPS",
                description=f"The page loads an executable script over unencrypted HTTP: '{src}'. Attackers can tamper with the script in transit to execute arbitrary JavaScript.",
                severity=Severity.HIGH,
                category="client-side",
                file_path=base_url,
                snippet=f'<script src="{src}">',
                recommendation=f"Change script source '{src}' to use 'https://' or protocol-relative '//'.",
                source="static",
                confidence=1.0,
            ))

        mixed_links = re.findall(r'<link[^>]+href=["\'](http://[^"\']+)["\']', html, re.IGNORECASE)
        for href in mixed_links[:2]:
            findings.append(Finding(
                id=f"web:mixed-content-link:{href}",
                title="Mixed Content: Insecure HTTP Stylesheet/Resource on HTTPS",
                description=f"Resource loaded over HTTP: '{href}'.",
                severity=Severity.MEDIUM,
                category="client-side",
                file_path=base_url,
                snippet=f'<link href="{href}">',
                recommendation="Update resource URLs to use HTTPS.",
                source="static",
                confidence=0.95,
            ))

    # 2. Insecure Form Actions
    form_actions = re.findall(r'<form[^>]+action=["\'](http://[^"\']+)["\']', html, re.IGNORECASE)
    for act in form_actions[:2]:
        findings.append(Finding(
            id=f"web:insecure-form-action:{act}",
            title="Insecure Form Action Submitting Over HTTP",
            description=f"A form on this page submits user input to an unencrypted HTTP destination: '{act}'. User credentials or data can be intercepted.",
            severity=Severity.HIGH,
            category="client-side",
            file_path=base_url,
            snippet=f'<form action="{act}">',
            recommendation="Submit all forms to secure HTTPS endpoints.",
            source="static",
            confidence=1.0,
        ))

    # 3. Tabnabbing (target="_blank" without rel="noopener noreferrer")
    blank_links = re.findall(r'<a\s+[^>]*target=["\']_blank["\'][^>]*>', html, re.IGNORECASE)
    unprotected_blanks = [tag for tag in blank_links if "noopener" not in tag.lower() and "noreferrer" not in tag.lower()]
    if unprotected_blanks:
        findings.append(Finding(
            id="web:target-blank-tabnabbing",
            title=f"Reverse Tabnabbing Risk ({len(unprotected_blanks)} Link(s) with target='_blank')",
            description="Links opening in a new tab without rel='noopener noreferrer' allow the target page to manipulate window.opener and perform phishing redirects.",
            severity=Severity.LOW,
            category="client-side",
            file_path=base_url,
            snippet=unprotected_blanks[0][:140],
            recommendation="Add rel='noopener noreferrer' to all <a target='_blank'> tags.",
            source="static",
            confidence=0.9,
        ))

    # 4. Outdated / Vulnerable JavaScript Libraries
    jquery_matches = re.findall(r'jquery[.-]([0-2]\.\d+\.\d+|3\.[0-4]\.\d+)', html, re.IGNORECASE)
    if jquery_matches:
        v = jquery_matches[0]
        findings.append(Finding(
            id=f"web:outdated-jquery:{v}",
            title=f"Potentially Vulnerable jQuery Version Detected ({v})",
            description=f"jQuery version {v} was detected. Versions prior to 3.5.0 suffer from Cross-Site Scripting (XSS) vulnerabilities (CVE-2020-11022, CVE-2020-11023).",
            severity=Severity.MEDIUM,
            category="client-side",
            file_path=base_url,
            snippet=f"Detected version: {v}",
            recommendation="Upgrade jQuery to version 3.7.1 or higher.",
            source="static",
            confidence=0.85,
        ))

    # 5. HTML Comments Leaking Secrets or Internal Notes
    comments = re.findall(r'<!--(.*?)-->', html, re.DOTALL)
    for c in comments:
        c_clean = c.strip()
        if re.search(r'(?:api[_-]?key|secret|password|passwd|auth[_-]?token|internal[_-]?ip)\s*[:=]\s*["\']?[a-zA-Z0-9_\-\.]{8,}', c_clean, re.IGNORECASE):
            findings.append(Finding(
                id="web:html-comment-credential-leak",
                title="Credential or Secret Found in HTML Comment",
                description="An HTML comment in the public page source appears to contain hardcoded credentials, API keys, or access tokens.",
                severity=Severity.HIGH,
                category="secrets",
                file_path=base_url,
                snippet=f"<!-- {c_clean[:120]}... -->",
                recommendation="Remove sensitive comments from client-side markup before deploying to production.",
                source="static",
                confidence=0.9,
            ))
            break

    return findings


def _probe_passive_endpoints(base_url: str) -> tuple[int, list[Finding], dict[str, Any]]:
    """Passively check robots.txt, security.txt, and detect exposed sensitive files."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    parsed = urllib.parse.urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    # 1. robots.txt
    probed_count = 1
    robots_url = f"{origin}/robots.txt"
    try:
        r = _safe_get(robots_url)
        if r.status_code == 200 and "text" in r.headers.get("Content-Type", ""):
            meta["robots_txt_found"] = True
            lines = r.text.splitlines()
            disallowed = [
                line.split(":", 1)[1].strip()
                for line in lines
                if line.lower().startswith("disallow:") and len(line.split(":", 1)) > 1
            ]
            sensitive_disallowed = [
                p for p in disallowed if any(w in p.lower() for w in ("admin", "backup", "secret", "private", "api/internal", "config", "staging", "db"))
            ]
            if sensitive_disallowed:
                findings.append(Finding(
                    id="web:robots-sensitive-paths",
                    title=f"Sensitive Administrative Paths Disclosed in robots.txt ({len(sensitive_disallowed)} Path(s))",
                    description=f"robots.txt lists sensitive or administrative paths that may aid attacker reconnaissance: {', '.join(sensitive_disallowed[:4])}.",
                    severity=Severity.INFO,
                    category="disclosure",
                    file_path=robots_url,
                    snippet="\n".join(f"Disallow: {p}" for p in sensitive_disallowed[:5]),
                    recommendation="Rely on strong authentication and access controls for admin endpoints rather than relying on robots.txt for security by obscurity.",
                    source="static",
                    confidence=0.95,
                ))
    except Exception:
        pass

    # 2. .well-known/security.txt
    probed_count += 1
    sec_txt_url = f"{origin}/.well-known/security.txt"
    try:
        r = _safe_get(sec_txt_url)
        if r.status_code == 200 and ("Contact:" in r.text or "contact:" in r.text):
            meta["security_txt_present"] = True
        else:
            findings.append(Finding(
                id="web:missing-security-txt",
                title="Missing security.txt Contact Information (RFC 9116)",
                description="The target does not publish a security.txt file at /.well-known/security.txt, making it harder for security researchers to report vulnerabilities responsibly.",
                severity=Severity.INFO,
                category="disclosure",
                file_path=sec_txt_url,
                snippet=None,
                recommendation="Publish a /.well-known/security.txt file following RFC 9116 with your security contact email or disclosure program link.",
                source="static",
                confidence=0.9,
            ))
    except Exception:
        pass

    # 3. Check for exposed .git/HEAD
    probed_count += 1
    git_url = f"{origin}/.git/HEAD"
    try:
        r = _safe_get(git_url)
        if r.status_code == 200 and r.text.strip().startswith("ref: refs/"):
            findings.append(Finding(
                id="web:exposed-git-repository",
                title="CRITICAL: Exposed .git Repository Detected",
                description="The .git/HEAD file is publicly readable, indicating the entire Git repository and source code history may be exposed and downloadable.",
                severity=Severity.CRITICAL,
                category="exposure",
                file_path=git_url,
                snippet=r.text.strip()[:100],
                recommendation="Block all access to hidden files and directories ('.*') in your web server configuration immediately.",
                source="static",
                confidence=1.0,
            ))
    except Exception:
        pass

    # 4. Check for exposed .env
    probed_count += 1
    env_url = f"{origin}/.env"
    try:
        r = _safe_get(env_url)
        if r.status_code == 200 and re.search(r'(DB_|DATABASE_|SECRET_|APP_KEY|API_KEY|PASSWORD|TOKEN)=', r.text):
            findings.append(Finding(
                id="web:exposed-env-file",
                title="CRITICAL: Publicly Accessible .env Configuration File",
                description="A .env file containing environment credentials and API secrets is publicly accessible.",
                severity=Severity.CRITICAL,
                category="exposure",
                file_path=env_url,
                snippet="[REDACTED environment variables detected]",
                recommendation="Revoke all exposed credentials immediately and configure web server rules to deny access to .env files.",
                source="static",
                confidence=1.0,
            ))
    except Exception:
        pass

    return probed_count, findings, meta


def _run_web_llm_review(
    target_url: str,
    status_code: int,
    headers: dict[str, str],
    cert_info: dict[str, Any],
    existing_findings: list[Finding],
    html_sample: str,
    meta: dict[str, Any],
    model: str = "openai/gpt-oss-120b",
) -> list[Finding]:
    """Run Groq contextual LLM review on the web audit results."""
    api_key = _get_api_key()

    # Build concise context summary for LLM
    headers_summary = {k: v for k, v in headers.items() if k.lower() in (
        "server", "x-powered-by", "content-security-policy", "strict-transport-security",
        "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy",
        "access-control-allow-origin", "set-cookie", "content-type"
    )}

    existing_titles = [f.title for f in existing_findings]

    prompt_data = {
        "target_url": target_url,
        "status_code": status_code,
        "key_headers": headers_summary,
        "tls_cert": cert_info,
        "metadata": meta,
        "existing_static_findings": existing_titles[:10],
        "html_sample": html_sample[:2500],
    }

    user_message = f"Please review this web target's passive security profile:\n\n{json.dumps(prompt_data, indent=2)}"

    headers_req = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    models_to_try = [model] + [m for m in ("openai/gpt-oss-120b", "openai/gpt-oss-20b", "qwen/qwen3.8-27b", "llama-3.3-70b-versatile") if m != model]

    last_error = "No configured model was available."
    for m in models_to_try:
        payload = {
            "model": m,
            "messages": [
                {"role": "system", "content": WEB_LLM_SYSTEM_PROMPT},
                {"role": "user", "content": user_message},
            ],
            "temperature": 0.1,
        }
        try:
            resp = requests.post(GROQ_API_URL, headers=headers_req, json=payload, timeout=25.0)
            if resp.status_code == 404:
                last_error = f"Model {m} was not available."
                continue
            if resp.status_code != 200:
                last_error = f"Provider returned HTTP {resp.status_code}."
                continue
            data = resp.json()
            raw_content = data["choices"][0]["message"]["content"]
            raw_items = _extract_json_array(raw_content)

            findings: list[Finding] = []
            for item in raw_items:
                try:
                    findings.append(Finding(
                        id=f"llm:web:{uuid.uuid4().hex[:6]}",
                        title=item["title"],
                        description=item["description"],
                        severity=Severity(item["severity"].lower()),
                        category=item.get("category", "web-architecture"),
                        file_path=item.get("file_path") or target_url,
                        snippet=item.get("snippet"),
                        recommendation=item["recommendation"],
                        source="llm",
                        confidence=float(item.get("confidence", 0.85)),
                    ))
                except (KeyError, TypeError, ValueError) as exc:
                    raise LLMReviewError("LLM response contained invalid web finding data.") from exc
            return findings
        except requests.RequestException as exc:
            last_error = f"Provider request failed ({type(exc).__name__})."
            continue
    raise LLMReviewError(f"Web LLM review failed: {last_error}")


def audit_website(
    target_url: str,
    use_llm: bool = True,
    model: str = "openai/gpt-oss-120b",
    on_progress: Optional[Callable[[int, int, str], None]] = None,
) -> ScanReport:
    """Run a comprehensive passive security audit of a website."""
    start_time = time.monotonic()
    normalized_url = _normalize_url(target_url)
    validate_public_url(normalized_url)
    parsed = urllib.parse.urlparse(normalized_url)
    hostname = parsed.hostname or ""

    all_findings: list[Finding] = []
    files_scanned = 1

    # Step 1: SSL/TLS
    if on_progress:
        on_progress(1, 6, f"Inspecting SSL/TLS certificate for {hostname}")
    cert_info, tls_findings = _check_tls_cert(hostname, parsed.port or 443)
    all_findings.extend(tls_findings)

    # Step 2: HTTP -> HTTPS redirect
    if on_progress:
        on_progress(2, 6, "Checking HTTP to HTTPS redirection")
    redirect_findings = _check_http_to_https_redirect(parsed)
    all_findings.extend(redirect_findings)

    # Step 3: Fetch main page
    if on_progress:
        on_progress(3, 6, f"Fetching {normalized_url} and analyzing HTTP response headers")
    try:
        response = _get_following_public_redirects(normalized_url)
        status_code = response.status_code
        resp_headers = dict(response.headers)
        html_content = response.text
    except Exception as e:
        # If fetch fails, report critical connectivity finding
        duration = time.monotonic() - start_time
        err_finding = Finding(
            id="web:unreachable",
            title=f"Target Host Unreachable ({type(e).__name__})",
            description=f"Could not connect to {normalized_url}: {str(e)}",
            severity=Severity.HIGH,
            category="network",
            file_path=normalized_url,
            snippet=None,
            recommendation="Verify the target URL, domain DNS resolution, and network accessibility.",
            source="static",
            confidence=1.0,
        )
        all_findings.append(err_finding)
        summary = ScanSummary(
            scan_id=str(uuid.uuid4()),
            target_path=normalized_url,
            files_scanned=files_scanned,
            files_skipped=0,
            total_findings=len(all_findings),
            by_severity=severity_counts(all_findings),
            duration_seconds=duration,
            scan_type="website",
        )
        return ScanReport(summary=summary, findings=all_findings)

    # Step 4: Security Headers & Cookies
    all_findings.extend(_check_security_headers(resp_headers, normalized_url))
    all_findings.extend(_check_cookies(response, normalized_url))

    # Step 5: HTML content inspection
    if on_progress:
        on_progress(4, 6, "Inspecting client-side HTML, scripts, forms, and comments")
    all_findings.extend(_check_html_content(html_content, normalized_url))

    # Step 6: Passive endpoint probes (robots.txt, security.txt, sensitive paths)
    if on_progress:
        on_progress(5, 6, "Probing passive endpoints (robots.txt, security.txt, repository leaks)")
    probed_count, endpoint_findings, meta = _probe_passive_endpoints(normalized_url)
    files_scanned += probed_count
    all_findings.extend(endpoint_findings)

    # Step 7: Groq Contextual LLM Review
    if use_llm:
        if on_progress:
            on_progress(6, 6, "Executing Groq AI contextual web security assessment")
        try:
            llm_findings = _run_web_llm_review(
                target_url=normalized_url,
                status_code=status_code,
                headers=resp_headers,
                cert_info=cert_info,
                existing_findings=all_findings,
                html_sample=html_content[:3000],
                meta=meta,
                model=model,
            )
            all_findings.extend(llm_findings)
        except Exception as error:
            all_findings.append(Finding(
                id="llm:web-review-incomplete",
                title="Contextual Web Review Unavailable",
                description=f"The deterministic website checks completed, but contextual review failed ({type(error).__name__}).",
                severity=Severity.INFO,
                category="review",
                file_path=normalized_url,
                recommendation="Check GROQ_API_KEY, provider availability, and network access, then rerun the audit.",
                source="llm",
                confidence=1.0,
            ))

    # Deduplicate and rank
    deduped = aggregate(all_findings)
    duration = time.monotonic() - start_time

    summary = ScanSummary(
        scan_id=str(uuid.uuid4()),
        target_path=normalized_url,
        files_scanned=files_scanned,
        files_skipped=0,
        total_findings=len(deduped),
        by_severity=severity_counts(deduped),
        duration_seconds=duration,
        scan_type="website",
    )

    return ScanReport(summary=summary, findings=deduped)
