"""SQLite persistence for sessions, reports, users, and audit activity."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Optional

from warden.models import ScanReport


def _database_path() -> str:
    path = os.environ.get("WARDEN_DB_PATH", "warden.sqlite3")
    resolved = os.path.abspath(path)
    os.makedirs(os.path.dirname(resolved), exist_ok=True)
    return resolved


@contextmanager
def _connect():
    connection = sqlite3.connect(_database_path(), timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL COLLATE NOCASE UNIQUE,
            name TEXT NOT NULL,
            picture TEXT,
            provider TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
        CREATE TABLE IF NOT EXISTS reports (
            scan_id TEXT PRIMARY KEY,
            owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            report_json TEXT NOT NULL,
            created_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS reports_owner_idx ON reports(owner_id, created_at DESC);
        CREATE TABLE IF NOT EXISTS activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_id TEXT,
            actor_email TEXT NOT NULL,
            event TEXT NOT NULL,
            details_json TEXT NOT NULL,
            created_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS activity_created_idx ON activity(created_at DESC);
        """
    )
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _trim_activity(connection: sqlite3.Connection) -> None:
    connection.execute(
        "DELETE FROM activity WHERE id NOT IN (SELECT id FROM activity ORDER BY created_at DESC LIMIT 50000)"
    )


def create_session(token: str, user: dict[str, Any], role: str, expires_at: float) -> None:
    now = time.time()
    with _connect() as connection:
        connection.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        connection.execute(
            """
            INSERT INTO users (id, email, name, picture, provider, role, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(email) DO UPDATE SET
                name = excluded.name,
                picture = excluded.picture,
                provider = excluded.provider,
                role = excluded.role,
                last_seen = excluded.last_seen
            """,
            (
                user["id"], user["email"], user["name"], user.get("picture"),
                user.get("provider", "google"), role, now, now,
            ),
        )
        stored_user = connection.execute(
            "SELECT id, role FROM users WHERE email = ?", (user["email"],)
        ).fetchone()
        if user.get("provider") == "demo":
            connection.execute("DELETE FROM sessions WHERE user_id = ?", (stored_user["id"],))
        connection.execute(
            "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
            (_token_hash(token), stored_user["id"], expires_at),
        )
        connection.execute(
            "INSERT INTO activity (actor_id, actor_email, event, details_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (stored_user["id"], user["email"], "login", json.dumps({"role": role}), now),
        )
        _trim_activity(connection)


def get_session(token: Optional[str]) -> Optional[dict[str, Any]]:
    if not token:
        return None
    now = time.time()
    with _connect() as connection:
        connection.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        row = connection.execute(
            """
            SELECT u.id, u.email, u.name, u.picture, u.provider, u.role
            FROM sessions s JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ?
            """,
            (_token_hash(token), now),
        ).fetchone()
    return dict(row) if row else None


def update_user_role(user_id: str, role: str) -> None:
    with _connect() as connection:
        connection.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))


def revoke_session(token: Optional[str]) -> None:
    if not token:
        return
    with _connect() as connection:
        connection.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))


def record_activity(actor_id: str, actor_email: str, event: str, details: dict[str, Any]) -> None:
    with _connect() as connection:
        connection.execute(
            "INSERT INTO activity (actor_id, actor_email, event, details_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (actor_id, actor_email, event, json.dumps(details), time.time()),
        )
        _trim_activity(connection)


def save_report(report: ScanReport, owner_id: str) -> None:
    now = time.time()
    with _connect() as connection:
        connection.execute(
            "INSERT INTO reports (scan_id, owner_id, report_json, created_at) VALUES (?, ?, ?, ?)",
            (report.summary.scan_id, owner_id, report.model_dump_json(), now),
        )
        connection.execute(
            "INSERT INTO activity (actor_id, actor_email, event, details_json, created_at) "
            "SELECT id, email, ?, ?, ? FROM users WHERE id = ?",
            (
                "scan_completed",
                json.dumps({
                    "scan_id": report.summary.scan_id,
                    "scan_type": report.summary.scan_type,
                    "target": report.summary.target_path,
                    "findings": report.summary.total_findings,
                }),
                now,
                owner_id,
            ),
        )
        connection.execute(
            """
            DELETE FROM reports
            WHERE owner_id = ? AND scan_id NOT IN (
                SELECT scan_id FROM reports WHERE owner_id = ?
                ORDER BY created_at DESC LIMIT 100
            )
            """,
            (owner_id, owner_id),
        )
        _trim_activity(connection)


def list_reports(owner_id: str) -> list[ScanReport]:
    with _connect() as connection:
        rows = connection.execute(
            "SELECT report_json FROM reports WHERE owner_id = ? ORDER BY created_at DESC LIMIT 100",
            (owner_id,),
        ).fetchall()
    return [ScanReport.model_validate_json(row["report_json"]) for row in rows]


def delete_reports(owner_id: str) -> None:
    with _connect() as connection:
        connection.execute("DELETE FROM reports WHERE owner_id = ?", (owner_id,))
        connection.execute(
            "INSERT INTO activity (actor_id, actor_email, event, details_json, created_at) "
            "SELECT id, email, ?, ?, ? FROM users WHERE id = ?",
            ("reports_cleared", "{}", time.time(), owner_id),
        )
        _trim_activity(connection)


def get_report(scan_id: str, owner_id: str) -> Optional[ScanReport]:
    with _connect() as connection:
        row = connection.execute(
            "SELECT report_json FROM reports WHERE scan_id = ? AND owner_id = ?",
            (scan_id, owner_id),
        ).fetchone()
    return ScanReport.model_validate_json(row["report_json"]) if row else None


def list_activity(limit: int = 200) -> list[dict[str, Any]]:
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT id, actor_id, actor_email, event, details_json, created_at
            FROM activity ORDER BY created_at DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["details"] = json.loads(item.pop("details_json"))
        result.append(item)
    return result


def list_users() -> list[dict[str, Any]]:
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT id, email, name, picture, provider, role, first_seen, last_seen
            FROM users ORDER BY last_seen DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]
