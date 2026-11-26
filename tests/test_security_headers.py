"""Automated test suite verifying hardened HTTP security configuration in Warden."""

import os
import tempfile
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from warden import storage
from warden.auth import UserProfile, create_session
from warden.main import app
from warden.models import Finding, ScanReport, ScanSummary, Severity
from warden.scanner.aggregator import aggregate
from warden.scanner.safe_target import UnsafeTargetError, validate_public_url
from warden.main import _safe_extract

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
    """Verify COOP allows trusted authentication popups."""
    response = client.get("/health")
    assert response.headers.get("cross-origin-opener-policy") == "same-origin-allow-popups"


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


def test_scan_api_requires_authentication():
    response = client.post("/scan/web", json={"url": "https://example.com", "use_llm": False})
    assert response.status_code == 401
    assert client.get("/reports").status_code == 401
    upload_response = client.post(
        "/scan",
        files={"file": ("sample.zip", b"not-a-zip", "application/zip")},
    )
    assert upload_response.status_code == 401
    assert upload_response.headers.get("strict-transport-security") == "max-age=31536000; includeSubDomains"
    oversized = client.post(
        "/scan",
        headers={"content-length": str(21 * 1024 * 1024)},
    )
    assert oversized.status_code == 413


def test_admin_activity_requires_allowlisted_role():
    old_db_path = os.environ.get("WARDEN_DB_PATH")
    old_admin_emails = os.environ.get("WARDEN_ADMIN_EMAILS")
    with tempfile.TemporaryDirectory() as temp_dir:
        os.environ["WARDEN_DB_PATH"] = str(Path(temp_dir) / "test.sqlite3")
        os.environ["WARDEN_ADMIN_EMAILS"] = "admin@example.com"
        try:
            secure_client = TestClient(app, base_url="https://testserver")
            login = secure_client.post("/auth/demo")
            assert login.status_code == 200
            assert login.json()["user"]["role"] == "user"
            assert secure_client.get("/admin/activity").status_code == 403
            owner_id = secure_client.get("/auth/me").json()["user"]["id"]
            report = ScanReport(
                summary=ScanSummary(
                    scan_id="test-report",
                    target_path="test-target",
                    files_scanned=1,
                    files_skipped=0,
                    total_findings=0,
                    by_severity={"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                    duration_seconds=0.1,
                ),
                findings=[],
            )
            storage.save_report(report, owner_id)
            assert secure_client.get("/report/test-report").status_code == 200

            other_user = UserProfile(
                id="regular-google",
                email="member@example.com",
                name="Member",
                provider="google",
            )
            other_token = create_session(other_user)
            other_client = TestClient(app, base_url="https://testserver")
            other_client.cookies.set("warden_session", other_token)
            assert other_client.get("/report/test-report").status_code == 404

            admin = UserProfile(
                id="google-admin",
                email="admin@example.com",
                name="Admin",
                provider="google",
                role="admin",
            )
            token = create_session(admin)
            admin_client = TestClient(app, base_url="https://testserver")
            admin_client.cookies.set("warden_session", token)
            assert admin_client.get("/admin/activity").status_code == 200
            assert admin_client.get("/admin/users").json()
            assert admin_client.get("/report/test-report").status_code == 404
        finally:
            if old_db_path is None:
                os.environ.pop("WARDEN_DB_PATH", None)
            else:
                os.environ["WARDEN_DB_PATH"] = old_db_path
            if old_admin_emails is None:
                os.environ.pop("WARDEN_ADMIN_EMAILS", None)
            else:
                os.environ["WARDEN_ADMIN_EMAILS"] = old_admin_emails


def test_private_web_targets_are_rejected():
    try:
        validate_public_url("http://127.0.0.1/")
    except UnsafeTargetError:
        pass
    else:
        raise AssertionError("Loopback scan target should be rejected.")


def test_zip_slip_archive_is_rejected():
    with tempfile.TemporaryDirectory() as temp_dir:
        zip_path = Path(temp_dir) / "unsafe.zip"
        destination = Path(temp_dir) / "extract"
        destination.mkdir()
        with zipfile.ZipFile(zip_path, "w") as archive:
            archive.writestr("../escaped.txt", "unsafe")
        try:
            with zipfile.ZipFile(zip_path) as archive:
                _safe_extract(archive, str(destination))
        except Exception as exc:
            assert getattr(exc, "status_code", None) == 400
        else:
            raise AssertionError("Zip traversal archive should be rejected.")


def test_aggregator_deduplicates_file_level_findings_without_merging_distinct_issues():
    first = Finding(
        id="llm:one",
        title="Missing authentication",
        description="No line location.",
        severity=Severity.HIGH,
        category="auth",
        file_path="config.yaml",
        recommendation="Require authentication.",
        source="llm",
        confidence=0.9,
    )
    duplicate = first.model_copy(update={"id": "llm:two", "confidence": 0.7})
    distinct = first.model_copy(update={"id": "llm:three", "title": "Weak authorization"})
    assert aggregate([first, duplicate, distinct]) == [first, distinct]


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
        test_scan_api_requires_authentication,
        test_admin_activity_requires_allowlisted_role,
        test_private_web_targets_are_rejected,
        test_zip_slip_archive_is_rejected,
        test_aggregator_deduplicates_file_level_findings_without_merging_distinct_issues,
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
