"""Passwords, API keys, CSRF and safe redirects. Standard library only."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from urllib.parse import urlparse

ITERATIONS = 600_000          # PBKDF2-HMAC-SHA256, the current OWASP recommendation
MIN_PASSWORD = 8


def hash_password(password: str, iterations: int = ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iters, salt, digest = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        test = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(test.hex(), digest)
    except (ValueError, TypeError):
        return False


def new_api_key() -> str:
    return "aik_" + secrets.token_urlsafe(24)


def new_csrf() -> str:
    return secrets.token_urlsafe(24)


def csrf_ok(expected: str, given: str) -> bool:
    return bool(expected) and bool(given) and hmac.compare_digest(expected, given)


def safe_next(target: str, default: str = "/") -> str:
    """Only allow redirects to a path on this site (stops open redirects)."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return default
    parsed = urlparse(target)
    return default if parsed.scheme or parsed.netloc else target
