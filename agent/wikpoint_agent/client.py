"""HTTPS client for the WikPoint server (stdlib only)."""
from __future__ import annotations

import hashlib
import json
import ssl
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from . import __version__

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"{status}: {message}")
        self.status = status


def check_server_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Not a valid server URL: {url}")
    if parsed.scheme == "http" and parsed.hostname not in LOCAL_HOSTS:
        raise ValueError("The server must use https:// (plain http is only allowed for localhost testing).")
    return url.rstrip("/")


def pem_fingerprint(pem: str) -> str:
    end = "-----END CERTIFICATE-----"
    first = pem[: pem.index(end) + len(end)]
    der = ssl.PEM_cert_to_DER_cert(first)
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())


def fetch_pinned_ca(server: str, expected_fingerprint: str, timeout: float = 20) -> str:
    """Download the server's private CA and accept it only if its SHA-256 matches the
    fingerprint the admin copied from the console. The download itself is unverified
    (we don't trust the CA yet); the fingerprint check is what makes it safe."""
    server = check_server_url(server)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(server + "/ca.crt", headers={"User-Agent": f"wikpoint-agent/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        pem = resp.read(64 * 1024).decode("ascii", errors="replace")
    want = expected_fingerprint.strip().upper().replace(" ", "")
    got = pem_fingerprint(pem)
    if got.replace(":", "") != want.replace(":", ""):
        raise ValueError("CA fingerprint does not match. Do not continue: you may not be talking "
                         f"to your WikPoint server.\n  expected {want}\n  received {got}")
    return pem


class Client:
    def __init__(self, server: str, token: str | None = None, ca_file: str | None = None,
                 timeout: float = 20) -> None:
        self.server = check_server_url(server)
        self.token = token
        self.timeout = timeout
        self.ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def post(self, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body or {}).encode()
        req = urllib.request.Request(self.server + path, data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("User-Agent", f"wikpoint-agent/{__version__}")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                detail = json.loads(e.read()).get("detail", e.reason)
            except (ValueError, AttributeError):
                detail = e.reason
            raise ApiError(e.code, str(detail)) from None
