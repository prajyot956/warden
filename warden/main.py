"""FastAPI app exposing Warden as an HTTP service, interactive web UI, and Google Auth.

Hardened with central security middleware:
- HSTS (1 year, includeSubDomains)
- CSP-Report-Only with per-request cryptographic nonce
- X-Content-Type-Options: nosniff
- Referrer-Policy: strict-origin-when-cross-origin
- Permissions-Policy: camera=(), microphone=(), geolocation=()
- Cross-Origin-Opener-Policy: same-origin
- Server / X-Powered-By header stripping
- HTTP -> HTTPS 301 redirection
- Strict cookie flags (Secure, HttpOnly, SameSite=Lax)
"""

from __future__ import annotations

import os
import shutil
import tempfile
import zipfile
from typing import Optional

from dotenv import load_dotenv
from fastapi import Cookie, FastAPI, File, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse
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
    get_session_user,
    revoke_session,
    verify_google_credential,
)
from warden.models import ScanReport, ScanSummary
from warden.report import to_markdown
from warden.scanner.web_scanner import audit_website
from warden.security import SecurityHeadersMiddleware, inject_csp_nonce

load_dotenv()

app = FastAPI(
    title="Warden",
    description="AI-assisted configuration, code & website security auditor (passive review only).",
    version=__version__,
)

# Register Central Security Hardening Middleware
app.add_middleware(SecurityHeadersMiddleware)

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
STATIC_INDEX = os.path.join(STATIC_DIR, "index.html")

# Mount /static for images, assets
if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# In-memory report store, keyed by scan_id. Fine for a single-process dev/demo
# deployment; swap for a real datastore if you productionize this.
_REPORTS: dict[str, ScanReport] = {}


class WebScanRequest(BaseModel):
    url: str = Field(..., description="Target website URL to audit (e.g. https://example.com)")
    use_llm: bool = Field(default=True, description="Enable Groq AI contextual review")
    model: str = Field(default="openai/gpt-oss-120b", description="Groq model name")


def _safe_extract(zf: zipfile.ZipFile, dest: str) -> None:
    """Extract a zip while rejecting path traversal ('zip slip') entries."""
    dest_abs = os.path.realpath(dest)
    for member in zf.infolist():
        member_path = os.path.realpath(os.path.join(dest_abs, member.filename))
        if os.path.commonpath([dest_abs, member_path]) != dest_abs:
            raise HTTPException(status_code=400, detail=f"Unsafe path in archive: {member.filename}")
        zf.extract(member, dest_abs)


def _resolve_session_user(
    warden_session: Optional[str] = None,
    authorization: Optional[str] = None,
) -> Optional[UserProfile]:
    token = warden_session
    if not token and authorization and authorization.startswith("Bearer "):
        token = authorization.split("Bearer ", 1)[1].strip()
    return get_session_user(token)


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
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Google authentication failed: {str(e)}")

    token = create_session(user)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=60 * 60 * 24 * 7,
    )
    return {"status": "ok", "token": token, "user": user}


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
    return {"status": "ok", "token": token, "user": user}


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


# ---------------------------------------------------------------------------
# Scanning Endpoints
# ---------------------------------------------------------------------------

@app.post("/scan/web", response_model=ScanReport)
def scan_website_endpoint(req: WebScanRequest):
    """Run a passive security audit on a website URL."""
    url = req.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="Target URL cannot be empty.")

    try:
        report = audit_website(
            target_url=url,
            use_llm=req.use_llm,
            model=req.model,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Website scan failed: {str(e)}")

    _REPORTS[report.summary.scan_id] = report
    return report


@app.post("/scan", response_model=ScanReport)
async def scan_upload(
    file: UploadFile = File(..., description="A .zip of the codebase/config tree to audit"),
    use_llm: bool = True,
    max_files: int = 400,
    model: str = "openai/gpt-oss-120b",
):
    if not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip uploads are supported.")

    with tempfile.TemporaryDirectory(prefix="warden_scan_") as tmp_dir:
        zip_path = os.path.join(tmp_dir, "upload.zip")
        with open(zip_path, "wb") as f:
            shutil.copyfileobj(file.file, f)

        extract_dir = os.path.join(tmp_dir, "extracted")
        os.makedirs(extract_dir, exist_ok=True)

        try:
            with zipfile.ZipFile(zip_path) as zf:
                _safe_extract(zf, extract_dir)
        except zipfile.BadZipFile:
            raise HTTPException(status_code=400, detail="Not a valid zip file.")

        report = run_audit(
            extract_dir, use_llm=use_llm, max_files=max_files, model=model
        )

    _REPORTS[report.summary.scan_id] = report
    return report


@app.get("/reports", response_model=list[ScanSummary])
def list_reports():
    """List recent scan summaries."""
    return [r.summary for r in _REPORTS.values()]


@app.get("/report/{scan_id}", response_model=ScanReport)
def get_report(scan_id: str):
    report = _REPORTS.get(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="No report with that scan_id.")
    return report


@app.get("/report/{scan_id}/markdown", response_class=PlainTextResponse)
def get_report_markdown(scan_id: str):
    report = _REPORTS.get(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="No report with that scan_id.")
    return to_markdown(report)


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("warden.main:app", host="0.0.0.0", port=port, reload=False, server_header=False)
