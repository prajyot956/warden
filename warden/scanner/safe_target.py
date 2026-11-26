"""Validation helpers that keep website scans on public HTTP(S) targets."""

from __future__ import annotations

import ipaddress
import socket
import urllib.parse


class UnsafeTargetError(ValueError):
    """Raised when a website scan target could reach a non-public address."""


def validate_public_url(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise UnsafeTargetError("Only absolute HTTP or HTTPS URLs are allowed.")
    if parsed.username or parsed.password:
        raise UnsafeTargetError("Credentials are not allowed in scan URLs.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeTargetError("The target URL has an invalid port.") from exc
    if port not in (None, 80, 443):
        raise UnsafeTargetError("Only standard HTTP and HTTPS ports are allowed.")

    hostname = parsed.hostname.rstrip(".").lower()
    if hostname in ("localhost", "metadata.google.internal") or hostname.endswith(
        (".localhost", ".local", ".internal", ".test")
    ):
        raise UnsafeTargetError("Private and local network targets are not allowed.")

    try:
        addresses = {
            ipaddress.ip_address(result[4][0].split("%", 1)[0])
            for result in socket.getaddrinfo(hostname, port or (443 if parsed.scheme == "https" else 80))
        }
    except (OSError, ValueError) as exc:
        raise UnsafeTargetError("The target hostname could not be resolved.") from exc
    if not addresses or any(not address.is_global for address in addresses):
        raise UnsafeTargetError("Private, reserved, and local network targets are not allowed.")
    return parsed
