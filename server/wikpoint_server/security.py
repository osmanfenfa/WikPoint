"""Credentials: admin login, admin sessions, device tokens, enrollment codes.

- Device tokens and enrollment codes are 256-bit / ~50-bit random values.
  Only their SHA-256 hashes are stored, so a stolen database can't be used
  to impersonate devices.
- The admin password is compared against an scrypt hash, in constant time.
- Failed logins and enrollments are throttled per client address.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import time

SESSION_TTL = 8 * 3600
_ENROLL_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I confusion


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_device_token() -> str:
    return "wpd_" + secrets.token_urlsafe(32)


def new_enrollment_code() -> str:
    raw = "".join(secrets.choice(_ENROLL_ALPHABET) for _ in range(12))
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


def normalise_code(code: str) -> str:
    return code.strip().upper().replace(" ", "")


# ---------------------------------------------------------------- admin auth

def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    if scheme != "scrypt":
        return False
    candidate = hash_password(password, bytes.fromhex(salt_hex)).split("$")[2]
    return hmac.compare_digest(candidate, digest_hex)


class SessionStore:
    """In-memory admin sessions. Restarting the server logs admins out."""

    def __init__(self) -> None:
        self._sessions: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def create(self, user: str) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[sha256(token)] = (user, time.time() + SESSION_TTL)
        return token

    def resolve(self, token: str) -> str | None:
        key = sha256(token)
        with self._lock:
            entry = self._sessions.get(key)
            if not entry:
                return None
            user, expires = entry
            if expires < time.time():
                del self._sessions[key]
                return None
            return user

    def revoke(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(sha256(token), None)


class Throttle:
    """Allows `limit` failures per `window` seconds per key, then blocks."""

    def __init__(self, limit: int = 5, window: float = 300) -> None:
        self.limit, self.window = limit, window
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def blocked(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            recent = [t for t in self._fails.get(key, []) if now - t < self.window]
            self._fails[key] = recent
            return len(recent) >= self.limit

    def fail(self, key: str) -> None:
        with self._lock:
            self._fails.setdefault(key, []).append(time.time())

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)
