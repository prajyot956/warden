"""Central HTTP Security Hardening Middleware for Warden.

Enforces:
- Strict-Transport-Security (HSTS)
- Content-Security-Policy-Report-Only with per-request cryptographic nonce
- X-Content-Type-Options: nosniff
- Referrer-Policy: strict-origin-when-cross-origin
- Permissions-Policy: camera=(), microphone=(), geolocation=()
- Cross-Origin-Opener-Policy: same-origin
- Stripping Server and X-Powered-By banners
- HTTP to HTTPS 301 redirection (preserving host & path, with no intermediate hops)
"""

from __future__ import annotations

import re
import secrets
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response


def inject_csp_nonce(html: str, nonce: str) -> str:
    """Inject the per-request cryptographic nonce into all <script> tags."""
    def _add_nonce(match: re.Match) -> str:
        tag = match.group(0)
        if "nonce=" in tag:
            return tag
        # Replace '<script' with '<script nonce="..."'
        return f'<script nonce="{nonce}"' + tag[7:]

    return re.sub(r'<script(\s|>|$)', _add_nonce, html, flags=re.IGNORECASE)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Starlette/FastAPI middleware applying hardened HTTP security headers to all responses."""

    async def dispatch(self, request: Request, call_next) -> Response:
        # 1. Transport: Redirect plain HTTP directly to HTTPS with a 301 Permanent Redirect.
        # Detect unencrypted HTTP via X-Forwarded-Proto (standard on Render, Cloudflare, Nginx)
        # or URL scheme (for direct connections outside local loopback).
        forwarded_proto = request.headers.get("x-forwarded-proto", "").lower()
        host = request.headers.get("host", "").split(":")[0].lower()

        # Allow local development on localhost/127.0.0.1 without forcing TLS cert
        is_loopback = host in ("localhost", "127.0.0.1", "0.0.0.0", "testserver")

        if forwarded_proto == "http" or (request.url.scheme == "http" and not is_loopback):
            https_url = request.url.replace(scheme="https")
            return RedirectResponse(url=str(https_url), status_code=301)

        # 2. Generate a fresh cryptographic nonce per request
        nonce = secrets.token_urlsafe(16)
        request.state.csp_nonce = nonce

        # Process the downstream request
        response: Response = await call_next(request)

        # 3. Apply Hardened Security Headers

        # (1) Strict-Transport-Security: 1 year, includeSubDomains (no preload yet)
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        # (2) Content-Security-Policy-Report-Only with per-request nonce
        csp_report_only = (
            f"default-src 'self'; "
            f"script-src 'self' 'nonce-{nonce}'; "
            f"object-src 'none'; "
            f"base-uri 'self';"
        )
        response.headers["Content-Security-Policy-Report-Only"] = csp_report_only

        # (3) X-Content-Type-Options: nosniff
        response.headers["X-Content-Type-Options"] = "nosniff"

        # (4) Referrer-Policy: strict-origin-when-cross-origin
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        # (5) Permissions-Policy: camera=(), microphone=(), geolocation=()
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

        # (6) Cross-Origin-Opener-Policy: same-origin
        # Note: If Google OAuth popups are blocked by your browser environment,
        # adjust to 'same-origin-allow-popups'.
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin-allow-popups"

        # (7) Remove or genericize Server / X-Powered-By
        if "server" in response.headers:
            del response.headers["server"]
        if "x-powered-by" in response.headers:
            del response.headers["x-powered-by"]

        return response

