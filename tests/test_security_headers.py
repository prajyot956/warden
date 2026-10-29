"""Automated test suite verifying hardened HTTP security configuration in Warden."""

from fastapi.testclient import TestClient
from warden.main import app

client = TestClient(app, base_url="http://testserver")


def test_hsts_header():
    """Verify HSTS header is present with max-age=31536000; includeSubDomains (no preload)."""
    response = client.get("/health")
    assert response.status_code == 200
    hsts = response.headers.get("strict-transport-security")
    assert hsts == "max-age=31536000; includeSubDomains"
    assert "preload" not in hsts


def test_csp_report_only_and_nonce():
    """Verify CSP-Report-Only mode, directive contents, and per-request nonce generation."""
    r1 = client.get("/")
    r2 = client.get("/")

    csp1 = r1.headers.get("content-security-policy-report-only")
    csp2 = r2.headers.get("content-security-policy-report-only")

    assert csp1 is not None, "Content-Security-Policy-Report-Only header must be present"
    assert "default-src 'self'" in csp1
    assert "script-src 'self' 'nonce-" in csp1
    assert "object-src 'none'" in csp1
    assert "base-uri 'self'" in csp1

    # Ensure enforced CSP is not active while in Report-Only mode
    assert "content-security-policy" not in r1.headers

    # Verify each request generates a fresh unique nonce
    assert csp1 != csp2, "Per-request CSP nonce must be cryptographically unique"

    # Verify nonce is injected into HTML script tags
    assert 'nonce="' in r1.text


def test_mime_sniffing_and_referrer_policy():
    """Verify X-Content-Type-Options and Referrer-Policy."""
    response = client.get("/health")
    assert response.headers.get("x-content-type-options") == "nosniff"
    assert response.headers.get("referrer-policy") == "strict-origin-when-cross-origin"


def test_permissions_policy():
    """Verify Permissions-Policy header blocks camera, microphone, and geolocation."""
    response = client.get("/health")
    assert response.headers.get("permissions-policy") == "camera=(), microphone=(), geolocation=()"


def test_cross_origin_opener_policy():
    """Verify COOP header is set to same-origin."""
    response = client.get("/health")
    assert response.headers.get("cross-origin-opener-policy") == "same-origin"


def test_server_and_x_powered_by_stripped():
    """Verify Server and X-Powered-By banners are absent."""
    response = client.get("/health")
    assert "server" not in response.headers
    assert "x-powered-by" not in response.headers


def test_content_type_encoding():
    """Verify Content-Type is text/html; charset=utf-8 and matches HTML meta charset."""
    response = client.get("/")
    assert response.status_code == 200
    content_type = response.headers.get("content-type", "").lower()
    assert "text/html" in content_type
    assert "charset=utf-8" in content_type
    assert '<meta charset="UTF-8">' in response.text or '<meta charset="utf-8">' in response.text.lower()


def test_http_to_https_301_redirect():
    """Verify requests arriving over plain HTTP (e.g. via proxy) are 301 redirected to HTTPS."""
    # TestClient sends request with X-Forwarded-Proto: http
    response = client.get(
        "/health",
        headers={"X-Forwarded-Proto": "http", "Host": "warden.example.com"},
        follow_redirects=False,
    )
    assert response.status_code == 301
    assert response.headers.get("location") == "https://warden.example.com/health"


def test_cookie_security_attributes():
    """Verify session cookies have Secure, HttpOnly, and SameSite=Lax flags."""
    login_resp = client.post("/auth/demo")
    assert login_resp.status_code == 200

    set_cookie = login_resp.headers.get("set-cookie")
    assert set_cookie is not None
    set_cookie_lower = set_cookie.lower()

    assert "httponly" in set_cookie_lower
    assert "secure" in set_cookie_lower
    assert "samesite=lax" in set_cookie_lower


def test_robots_txt_no_private_paths():
    """Verify robots.txt exists and contains no administrative or private paths."""
    response = client.get("/robots.txt")
    assert response.status_code == 200
    assert "text/plain" in response.headers.get("content-type", "")

    body = response.text.lower()
    assert "user-agent: *" in body
    assert "allow: /" in body

    # Must NOT disclose administrative or private paths
    for sensitive in ("admin", "private", "report", "scan", "auth", "secret"):
        assert f"disallow: /{sensitive}" not in body
        assert f"disallow: {sensitive}" not in body


if __name__ == "__main__":
    import sys
    if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    tests = [
        test_hsts_header,
        test_csp_report_only_and_nonce,
        test_mime_sniffing_and_referrer_policy,
        test_permissions_policy,
        test_cross_origin_opener_policy,
        test_server_and_x_powered_by_stripped,
        test_content_type_encoding,
        test_http_to_https_301_redirect,
        test_cookie_security_attributes,
        test_robots_txt_no_private_paths,
    ]
    passed = 0
    for test in tests:
        try:
            test()
            print(f"[PASS] {test.__name__}")
            passed += 1
        except Exception as e:
            print(f"[FAIL] {test.__name__}: {e}")
            raise
    print(f"\nAll {passed}/{len(tests)} security tests passed successfully!")
