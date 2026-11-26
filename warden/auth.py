"""Authentication module supporting Google OAuth 2.0 (Google Identity Services) and session handling."""

from __future__ import annotations

import os
import secrets
import time
import uuid
from typing import Optional

from google.auth.transport import requests as google_requests
from google.oauth2 import id_token
from pydantic import BaseModel

from warden import storage

SESSION_COOKIE_NAME = "warden_session"
SESSION_TTL_SECONDS = 60 * 60 * 24 * 7  # 7 days


class UserProfile(BaseModel):
    id: str
    email: str
    name: str
    picture: Optional[str] = None
    email_verified: bool = True
    provider: str = "google"
    role: str = "user"


class AuthStatusResponse(BaseModel):
    authenticated: bool
    user: Optional[UserProfile] = None
    google_client_id: Optional[str] = None


class GoogleAuthRequest(BaseModel):
    credential: str


def get_google_client_id() -> str:
    """Return the configured Google Client ID from environment."""
    return os.environ.get("GOOGLE_CLIENT_ID", "").strip()


def get_admin_emails() -> set[str]:
    """Return normalized Google email addresses allowed to administer Warden."""
    return {
        email.strip().lower()
        for email in os.environ.get("WARDEN_ADMIN_EMAILS", "").split(",")
        if email.strip()
    }


def verify_google_credential(credential: str) -> UserProfile:
    """Verify Google ID token (JWT) using Google's public certificates."""
    client_id = get_google_client_id()
    if not client_id:
        raise ValueError("Google sign-in is not configured.")
    req = google_requests.Request()

    # verify_oauth2_token validates the signature against Google certs,
    # expiration timestamp, and client_id (audience) if specified.
    id_info = id_token.verify_oauth2_token(credential, req, client_id)

    email = id_info.get("email")
    if not email:
        raise ValueError("Google token did not contain an email address.")
    if id_info.get("email_verified") is not True:
        raise ValueError("Google account email is not verified.")

    user = UserProfile(
        id=id_info.get("sub", str(uuid.uuid4())),
        email=email,
        name=id_info.get("name", email.split("@")[0]),
        picture=id_info.get("picture"),
        email_verified=True,
        provider="google",
        role="admin" if email.lower() in get_admin_emails() else "user",
    )
    return user


def create_session(user: UserProfile) -> str:
    """Create a new authenticated session token."""
    token = secrets.token_urlsafe(32)
    storage.create_session(
        token=token,
        user=user.model_dump(),
        role=user.role,
        expires_at=time.time() + SESSION_TTL_SECONDS,
    )
    return token


def get_session_user(token: Optional[str]) -> Optional[UserProfile]:
    """Retrieve and validate session user from token."""
    session = storage.get_session(token)
    if not session:
        return None

    current_role = (
        "admin"
        if session["provider"] == "google" and session["email"].lower() in get_admin_emails()
        else "user"
    )
    if session["role"] != current_role:
        storage.update_user_role(session["id"], current_role)
        session["role"] = current_role
    return UserProfile(**session)


def revoke_session(token: Optional[str]) -> None:
    """Remove session from store."""
    storage.revoke_session(token)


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
        provider="demo",
        role="user",
    )
    token = create_session(user)
    return token, user

