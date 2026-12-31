"""Environment-configured analyst authentication and basic HTTP security (Day 4).

Uses Python stdlib only (hashlib PBKDF2-HMAC-SHA256, hmac, secrets, base64).
Passwords and session secrets are loaded from environment variables (never hardcoded).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

SESSION_COOKIE_NAME = "soc_session"
DEFAULT_SESSION_TTL_SECONDS = 8 * 3600  # 8 hours
PBKDF2_ITERATIONS = 200_000

PUBLIC_PATHS = {"/health", "/login", "/logout", "/favicon.ico"}

# Fallback ephemeral secret per process if SOC_SESSION_SECRET is missing (never a static secret)
_EPHEMERAL_SECRET: str | None = None
_SECRET_LOCK = threading.Lock()


@dataclass
class AuthSettings:
    enabled: bool
    username: str
    password_plain: str
    password_hash: str
    session_secret: str
    session_ttl_seconds: int
    cookie_secure: bool
    max_login_attempts: int
    lockout_window_seconds: int


def _get_ephemeral_secret() -> str:
    global _EPHEMERAL_SECRET
    with _SECRET_LOCK:
        if _EPHEMERAL_SECRET is None:
            _EPHEMERAL_SECRET = secrets.token_urlsafe(32)
        return _EPHEMERAL_SECRET


def load_auth_settings() -> AuthSettings:
    enabled_raw = os.environ.get("SOC_AUTH_ENABLED", "true").strip().lower()
    enabled = enabled_raw not in ("0", "false", "no", "off")
    username = os.environ.get("SOC_ANALYST_USERNAME", "analyst").strip() or "analyst"
    password_plain = os.environ.get("SOC_ANALYST_PASSWORD", "")
    password_hash = os.environ.get("SOC_ANALYST_PASSWORD_HASH", "").strip()
    env_secret = os.environ.get("SOC_SESSION_SECRET", "").strip()
    session_secret = env_secret if env_secret else _get_ephemeral_secret()
    ttl = max(300, int(os.environ.get("SOC_SESSION_TTL_SECONDS", DEFAULT_SESSION_TTL_SECONDS)))
    cookie_secure = os.environ.get("SOC_COOKIE_SECURE", "false").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    max_attempts = max(3, int(os.environ.get("SOC_MAX_LOGIN_ATTEMPTS", 10)))
    window = max(30, int(os.environ.get("SOC_LOGIN_WINDOW_SECONDS", 300)))
    return AuthSettings(
        enabled=enabled,
        username=username,
        password_plain=password_plain,
        password_hash=password_hash,
        session_secret=session_secret,
        session_ttl_seconds=ttl,
        cookie_secure=cookie_secure,
        max_login_attempts=max_attempts,
        lockout_window_seconds=window,
    )


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Create a salted PBKDF2-HMAC-SHA256 hash string."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${digest.hex()}"


def verify_password_hash(password: str, stored_hash: str) -> bool:
    """Verify a password against a pbkdf2_sha256$iter$salt$hex digest in constant time."""
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected_hex = parts[3]
    except ValueError:
        return False
    computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()
    return hmac.compare_digest(computed, expected_hex)


def verify_credentials(username: str, password: str, settings: AuthSettings | None = None) -> bool:
    """Verify analyst username and password against env-configured credentials."""
    cfg = settings or load_auth_settings()
    if not username or not password:
        return False
    user_ok = hmac.compare_digest(username.strip(), cfg.username)
    if cfg.password_hash:
        pw_ok = verify_password_hash(password, cfg.password_hash)
    elif cfg.password_plain:
        pw_ok = hmac.compare_digest(password, cfg.password_plain)
    else:
        # Fail closed when no password is configured in the environment
        return False
    return user_ok and pw_ok


def create_session_token(username: str, settings: AuthSettings | None = None) -> str:
    """Create an HMAC-SHA256 signed session cookie token."""
    cfg = settings or load_auth_settings()
    now = int(time.time())
    payload = {
        "u": username,
        "iat": now,
        "exp": now + cfg.session_ttl_seconds,
        "n": secrets.token_hex(8),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(cfg.session_secret.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_session_token(token: str | None, settings: AuthSettings | None = None) -> dict[str, Any] | None:
    """Validate token signature and expiration. Returns payload dict or None."""
    if not token or "." not in token:
        return None
    cfg = settings or load_auth_settings()
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    b64, sig = parts
    expected = hmac.new(cfg.session_secret.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None

    padded = b64 + "=" * (-len(b64) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None

    if not isinstance(payload, dict):
        return None
    if int(payload.get("exp", 0)) < int(time.time()):
        return None
    if not hmac.compare_digest(str(payload.get("u", "")), cfg.username):
        return None
    return payload


def sanitize_next_url(next_url: str | None) -> str:
    """Allow only safe local relative redirect paths to prevent open redirects."""
    if not next_url:
        return "/"
    candidate = next_url.strip()
    if not candidate.startswith("/") or candidate.startswith("//") or "\\" in candidate:
        return "/"
    return candidate


class LoginRateLimiter:
    """Simple in-memory sliding-window rate limiter for failed login attempts."""

    def __init__(self) -> None:
        self._failures: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def is_limited(self, client_key: str, max_attempts: int, window_seconds: int) -> bool:
        now = time.monotonic()
        with self._lock:
            recent = [t for t in self._failures[client_key] if now - t < window_seconds]
            self._failures[client_key] = recent
            return len(recent) >= max_attempts

    def record_failure(self, client_key: str, window_seconds: int) -> None:
        now = time.monotonic()
        with self._lock:
            recent = [t for t in self._failures[client_key] if now - t < window_seconds]
            recent.append(now)
            self._failures[client_key] = recent

    def reset(self, client_key: str | None = None) -> None:
        with self._lock:
            if client_key is None:
                self._failures.clear()
            else:
                self._failures.pop(client_key, None)


login_rate_limiter = LoginRateLimiter()


def main() -> None:
    if len(sys.argv) >= 2 and sys.argv[1] == "hash-password":
        import getpass

        pw = getpass.getpass("Enter analyst password to hash: ")
        if not pw:
            print("Password cannot be empty.", file=sys.stderr)
            sys.exit(1)
        print(hash_password(pw))
    else:
        print("Usage: python -m app.auth hash-password")


if __name__ == "__main__":
    main()
