"""FastAPI app exposing Warden as an HTTP service, interactive web UI, and Google Auth.

Hardened with central security middleware:
- HSTS (1 year, includeSubDomains)
- CSP-Report-Only with per-request cryptographic nonce
- X-Content-Type-Options: nosniff
- Referrer-Policy: strict-origin-when-cross-origin
- Permissions-Policy: camera=(), microphone=(), geolocation=()
- Cross-Origin-Opener-Policy: same-origin-allow-popups
- Server / X-Powered-By header stripping
- HTTP -> HTTPS 301 redirection
- Strict cookie flags (Secure, HttpOnly, SameSite=Lax)
"""

from __future__ import annotations

import os
import stat
import tempfile
import threading
import zipfile
from typing import Optional

from dotenv import load_dotenv
from fastapi import Cookie, Depends, FastAPI, File, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from warden import __version__
from warden.auditor import run_audit
from warden.auth import (
    SESSION_COOKIE_NAME,
    AuthStatusResponse,
    GoogleAuthRequest,
    UserProfile,
    create_demo_session,
    create_session,
    get_google_client_id,
    get_admin_emails,
    get_session_user,
    revoke_session,
    verify_google_credential,
)
from warden.models import ScanReport, ScanSummary
from warden.report import to_markdown
from warden import storage
from warden.scanner.safe_target import UnsafeTargetError
from warden.scanner.web_scanner import audit_website
from warden.security import SecurityHeadersMiddleware, inject_csp_nonce

load_dotenv()

app = FastAPI(
    title="Warden",
    description="AI-assisted configuration, code & website security auditor (passive review only).",
    version=__version__,
)

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
STATIC_INDEX = os.path.join(STATIC_DIR, "index.html")

# Mount /static for images, assets
if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_UPLOAD_REQUEST_BYTES = MAX_UPLOAD_BYTES + 64 * 1024
MAX_EXTRACTED_BYTES = 100 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 2000
_SCAN_SLOTS = threading.BoundedSemaphore(value=2)


class _UploadTooLarge(Exception):
    pass


class ScanUploadSizeLimitMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] != "http"
            or scope.get("method") != "POST"
            or scope.get("path") != "/scan"
        ):
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length")
        if content_length:
            try:
                if int(content_length) > MAX_UPLOAD_REQUEST_BYTES:
                    await self._send_too_large(send)
                    return
            except ValueError:
                await self._send_bad_request(send)
                return

        received = 0
        response_started = False

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > MAX_UPLOAD_REQUEST_BYTES:
                    raise _UploadTooLarge()
            return message

        async def tracked_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _UploadTooLarge:
            if not response_started:
                await self._send_too_large(send)

    @staticmethod
    async def _send_too_large(send):
        body = b'{"detail":"Zip uploads are limited to 20 MB."}'
        await send({
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body})

    @staticmethod
    async def _send_bad_request(send):
        body = b'{"detail":"Invalid Content-Length header."}'
        await send({
            "type": "http.response.start",
            "status": 400,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body})


class WebScanRequest(BaseModel):
    url: str = Field(..., max_length=2048, description="Target website URL to audit (e.g. https://example.com)")
    use_llm: bool = Field(default=True, description="Enable Groq AI contextual review")
    model: str = Field(default="openai/gpt-oss-120b", description="Groq model name")


def _safe_extract(zf: zipfile.ZipFile, dest: str) -> None:
    """Extract a bounded zip while rejecting traversal and special-file entries."""
    dest_abs = os.path.realpath(dest)
    members = zf.infolist()
    if len(members) > MAX_ARCHIVE_ENTRIES:
        raise HTTPException(status_code=413, detail="Archive contains too many entries.")
    if sum(member.file_size for member in members) > MAX_EXTRACTED_BYTES:
        raise HTTPException(status_code=413, detail="Archive expands beyond the allowed size.")

    for member in members:
        normalized_name = member.filename.replace("\\", "/")
        parts = normalized_name.split("/")
        if (
            not normalized_name
            or "\x00" in normalized_name
            or normalized_name.startswith("/")
            or any(part in ("", ".", "..") for part in parts if part)
            or (len(normalized_name) >= 2 and normalized_name[1] == ":")
        ):
            raise HTTPException(status_code=400, detail="Unsafe path in archive.")
        member_mode = (member.external_attr >> 16) & 0o170000
        if member_mode not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise HTTPException(status_code=400, detail="Archive contains unsupported file types.")
        member_path = os.path.realpath(os.path.join(dest_abs, *parts))
        try:
            is_inside = os.path.commonpath([dest_abs, member_path]) == dest_abs
        except ValueError:
            is_inside = False
        if not is_inside:
            raise HTTPException(status_code=400, detail=f"Unsafe path in archive: {member.filename}")
        zf.extract(member, dest_abs)


def _resolve_session_user(
    warden_session: Optional[str] = Cookie(None),
    authorization: Optional[str] = Header(None),
) -> Optional[UserProfile]:
    token = warden_session
    if not token and authorization and authorization.startswith("Bearer "):
        token = authorization.split("Bearer ", 1)[1].strip()
    return get_session_user(token)


def require_user(
    request: Request,
    user: Optional[UserProfile] = Depends(_resolve_session_user),
) -> UserProfile:
    user = getattr(request.state, "authenticated_user", user)
    if user is None:
        raise HTTPException(status_code=401, detail="Sign in to use the security console.")
    return user


def require_admin(user: UserProfile = Depends(require_user)) -> UserProfile:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator access is required.")
    return user


def _acquire_scan_slot() -> None:
    if not _SCAN_SLOTS.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="Warden is at scan capacity. Try again shortly.")


@app.middleware("http")
async def preauthorize_console_api(request: Request, call_next):
    protected = (
        request.url.path in ("/scan", "/scan/web", "/reports")
        or request.url.path.startswith("/report/")
        or request.url.path.startswith("/admin/")
    )
    if protected:
        user = _resolve_session_user(
            request.cookies.get(SESSION_COOKIE_NAME),
            request.headers.get("authorization"),
        )
        if user is None:
            return JSONResponse(
                status_code=401,
                content={"detail": "Sign in to use the security console."},
            )
        request.state.authenticated_user = user
    return await call_next(request)


# Keep hardening outside the early authentication middleware so rejected requests
# receive the same response security headers as normal responses.
app.add_middleware(ScanUploadSizeLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)


@app.get("/", response_class=HTMLResponse)
def index_page(request: Request):
    """Serve the Warden interactive Security Auditor UI and Briefing page with injected CSP nonce."""
    nonce = getattr(request.state, "csp_nonce", "")
    if os.path.exists(STATIC_INDEX):
        with open(STATIC_INDEX, "r", encoding="utf-8") as f:
            content = f.read()
            if nonce:
                content = inject_csp_nonce(content, nonce)
            return HTMLResponse(content=content, media_type="text/html; charset=utf-8")
    return HTMLResponse(content="<h1>Warden API Running</h1><p>static/index.html not found</p>", media_type="text/html; charset=utf-8")


@app.get("/ui", response_class=HTMLResponse)
def ui_page(request: Request):
    return index_page(request)


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt():
    """Serve clean robots.txt that avoids exposing sensitive admin/private paths."""
    robots_path = os.path.join(STATIC_DIR, "robots.txt")
    if os.path.exists(robots_path):
        with open(robots_path, "r", encoding="utf-8") as f:
            return PlainTextResponse(content=f.read(), media_type="text/plain; charset=utf-8")
    return PlainTextResponse(content="User-agent: *\nAllow: /\n", media_type="text/plain; charset=utf-8")


# ---------------------------------------------------------------------------
# Authentication Endpoints (Google OAuth & Session Management)
# ---------------------------------------------------------------------------

@app.get("/auth/me", response_model=AuthStatusResponse)
def get_current_user_status(
    warden_session: Optional[str] = Cookie(None),
    authorization: Optional[str] = Header(None),
):
    """Return the currently authenticated user and Google Client ID configuration."""
    user = _resolve_session_user(warden_session, authorization)
    client_id = get_google_client_id()
    return AuthStatusResponse(
        authenticated=user is not None,
        user=user,
        google_client_id=client_id if client_id else None,
    )


@app.post("/auth/google")
def login_with_google(req: GoogleAuthRequest, response: Response):
    """Verify Google Identity Services credential token and establish a session."""
    try:
        user = verify_google_credential(req.credential)
    except Exception:
        raise HTTPException(status_code=401, detail="Google authentication failed.")

    token = create_session(user)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=60 * 60 * 24 * 7,
    )
    return {"status": "ok", "user": user}


@app.post("/auth/demo")
def login_demo_account(response: Response):
    """One-click authentication for local testing or demo environments."""
    token, user = create_demo_session()
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=60 * 60 * 24 * 7,
    )
    return {"status": "ok", "user": user}


@app.post("/auth/logout")
def logout(
    response: Response,
    warden_session: Optional[str] = Cookie(None),
    authorization: Optional[str] = Header(None),
):
    """Invalidate the session and clear cookies."""
    token = warden_session
    if not token and authorization and authorization.startswith("Bearer "):
        token = authorization.split("Bearer ", 1)[1].strip()

    user = get_session_user(token)
    if user:
        storage.record_activity(user.id, user.email, "logout", {})
    revoke_session(token)
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Health & Status
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {
        "status": "ok",
        "version": __version__,
        "groq_configured": bool(os.environ.get("GROQ_API_KEY")),
        "google_auth_configured": bool(get_google_client_id()),
    }


@app.post("/scan/web", response_model=ScanReport)
def scan_website_endpoint(
    req: WebScanRequest,
    user: UserProfile = Depends(require_user),
):
    """Run a passive security audit on a website URL."""
    url = req.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="Target URL cannot be empty.")

    _acquire_scan_slot()
    try:
        report = audit_website(
            target_url=url,
            use_llm=req.use_llm,
            model=req.model,
        )
        storage.save_report(report, user.id)
        return report
    except UnsafeTargetError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        raise HTTPException(status_code=500, detail="Website scan failed.")
    finally:
        _SCAN_SLOTS.release()


@app.post("/scan", response_model=ScanReport)
async def scan_upload(
    file: UploadFile = File(..., description="A .zip of the codebase/config tree to audit"),
    use_llm: bool = True,
    max_files: int = Query(default=400, ge=1, le=1000),
    model: str = "openai/gpt-oss-120b",
    user: UserProfile = Depends(require_user),
):
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip uploads are supported.")
    if file.size is not None and file.size > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Zip uploads are limited to 20 MB.")

    _acquire_scan_slot()
    try:
        with tempfile.TemporaryDirectory(prefix="warden_scan_") as tmp_dir:
            zip_path = os.path.join(tmp_dir, "upload.zip")
            uploaded_bytes = 0
            with open(zip_path, "wb") as destination:
                while True:
                    chunk = file.file.read(64 * 1024)
                    if not chunk:
                        break
                    uploaded_bytes += len(chunk)
                    if uploaded_bytes > MAX_UPLOAD_BYTES:
                        raise HTTPException(status_code=413, detail="Zip uploads are limited to 20 MB.")
                    destination.write(chunk)

            extract_dir = os.path.join(tmp_dir, "extracted")
            os.makedirs(extract_dir, exist_ok=True)

            try:
                with zipfile.ZipFile(zip_path) as zf:
                    _safe_extract(zf, extract_dir)
            except (zipfile.BadZipFile, RuntimeError):
                raise HTTPException(status_code=400, detail="Invalid or encrypted zip file.")

            report = run_audit(
                extract_dir, use_llm=use_llm, max_files=max_files, model=model
            )
        storage.save_report(report, user.id)
        return report
    finally:
        _SCAN_SLOTS.release()


@app.get("/reports", response_model=list[ScanSummary])
def list_reports(user: UserProfile = Depends(require_user)):
    """List the current user's recent scan summaries."""
    return [report.summary for report in storage.list_reports(user.id)]


@app.delete("/reports", status_code=204)
def clear_reports(user: UserProfile = Depends(require_user)):
    storage.delete_reports(user.id)


@app.get("/report/{scan_id}", response_model=ScanReport)
def get_report(scan_id: str, user: UserProfile = Depends(require_user)):
    report = storage.get_report(scan_id, user.id)
    if not report:
        raise HTTPException(status_code=404, detail="No report with that scan_id.")
    return report


@app.get("/report/{scan_id}/markdown", response_class=PlainTextResponse)
def get_report_markdown(scan_id: str, user: UserProfile = Depends(require_user)):
    report = storage.get_report(scan_id, user.id)
    if not report:
        raise HTTPException(status_code=404, detail="No report with that scan_id.")
    return to_markdown(report)


@app.get("/admin/activity")
def admin_activity(
    limit: int = Query(default=200, ge=1, le=500),
    _: UserProfile = Depends(require_admin),
):
    return storage.list_activity(limit)


@app.get("/admin/users")
def admin_users(_: UserProfile = Depends(require_admin)):
    admin_emails = get_admin_emails()
    users = storage.list_users()
    for user in users:
        user["role"] = (
            "admin"
            if user["provider"] == "google" and user["email"].lower() in admin_emails
            else "user"
        )
    return users


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("warden.main:app", host="0.0.0.0", port=port, reload=False, server_header=False)
