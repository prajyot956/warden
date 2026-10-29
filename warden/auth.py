"""Authentication module supporting Google OAuth 2.0 (Google Identity Services) and session handling."""

from __future__ import annotations

import os
import time
import uuid
from typing import Any, Optional

from google.auth.transport import requests as google_requests
from google.oauth2 import id_token
from pydantic import BaseModel

# In-memory session store: token -> session dict
# For production clusters, back with Redis or database.
_SESSIONS: dict[str, dict[str, Any]] = {}
SESSION_COOKIE_NAME = "warden_session"
SESSION_TTL_SECONDS = 60 * 60 * 24 * 7  # 7 days


class UserProfile(BaseModel):
    id: str
    email: str
    name: str
    picture: Optional[str] = None
    email_verified: bool = True
    provider: str = "google"


class AuthStatusResponse(BaseModel):
    authenticated: bool
    user: Optional[UserProfile] = None
    google_client_id: Optional[str] = None


class GoogleAuthRequest(BaseModel):
    credential: str


def get_google_client_id() -> str:
    """Return the configured Google Client ID from environment."""
    return os.environ.get("GOOGLE_CLIENT_ID", "").strip()


def verify_google_credential(credential: str) -> UserProfile:
    """Verify Google ID token (JWT) using Google's public certificates."""
    req = google_requests.Request()
    client_id = get_google_client_id() or None

    # verify_oauth2_token validates the signature against Google certs,
    # expiration timestamp, and client_id (audience) if specified.
    id_info = id_token.verify_oauth2_token(credential, req, client_id)

    # Ensure email is present
    email = id_info.get("email")
    if not email:
        raise ValueError("Google token did not contain an email address.")

    user = UserProfile(
        id=id_info.get("sub", str(uuid.uuid4())),
        email=email,
        name=id_info.get("name", email.split("@")[0]),
        picture=id_info.get("picture"),
        email_verified=id_info.get("email_verified", True),
        provider="google",
    )
    return user


def create_session(user: UserProfile) -> str:
    """Create a new authenticated session token."""
    token = uuid.uuid4().hex + uuid.uuid4().hex
    _SESSIONS[token] = {
        "user": user.model_dump(),
        "created_at": time.time(),
        "expires_at": time.time() + SESSION_TTL_SECONDS,
    }
    return token


def get_session_user(token: Optional[str]) -> Optional[UserProfile]:
    """Retrieve and validate session user from token."""
    if not token or token not in _SESSIONS:
        return None

    session = _SESSIONS[token]
    if time.time() > session["expires_at"]:
        del _SESSIONS[token]
        return None

    return UserProfile(**session["user"])


def revoke_session(token: Optional[str]) -> None:
    """Remove session from store."""
    if token and token in _SESSIONS:
        del _SESSIONS[token]


def create_demo_session(
    email: str = "security.lead@warden-audit.io",
    name: str = "Security Lead",
    picture: str = "https://images.unsplash.com/photo-1534528741775-53994a69daeb?auto=format&fit=crop&w=128&q=80",
) -> tuple[str, UserProfile]:
    """Generate a valid session for local testing or demo mode."""
    user = UserProfile(
        id=f"demo-{uuid.uuid4().hex[:8]}",
        email=email,
        name=name,
        picture=picture,
        email_verified=True,
        provider="google-demo",
    )
    token = create_session(user)
    return token, user

