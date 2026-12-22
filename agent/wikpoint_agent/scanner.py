"""On-demand scan (console "Run full scan"): leaked secrets in folders the device
owner chose to include via `scan_paths`. Nothing is scanned unless configured.
Secrets are redacted before they leave the device; only the file path and the
first/last characters are reported.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

MAX_FILES = 20_000
MAX_FILE_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".cache"}

SECRET_RULES = [
    ("WP-SEC-AWS", "HIGH", "AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("WP-SEC-GH", "HIGH", "GitHub token", re.compile(r"\b(ghp|gho|ghs|ghu)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,90}\b")),
    ("WP-SEC-SLACK", "HIGH", "Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,72}\b")),
    ("WP-SEC-STRIPE", "HIGH", "Stripe live secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{24,99}\b")),
    ("WP-SEC-PEM", "HIGH", "Private key file", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}{'*' * min(12, len(secret) - 8)}{secret[-4:]}"


def _is_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk


def scan_paths(paths: list[str]) -> list[dict[str, Any]]:
    findings: dict[str, dict[str, Any]] = {}
    seen = 0
    for root in paths:
        root_path = Path(root).expanduser()
        if not root_path.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                seen += 1
                if seen > MAX_FILES:
                    return list(findings.values())
                fp = Path(dirpath) / name
                try:
                    if fp.is_symlink() or fp.stat().st_size > MAX_FILE_BYTES:
                        continue
                    data = fp.read_bytes()
                except OSError:
                    continue
                if _is_binary(data[:4096]):
                    continue
                text = data.decode("utf-8", errors="replace")
                for rule_id, sev, title, rx in SECRET_RULES:
                    m = rx.search(text)
                    if not m:
                        continue
                    line = text.count("\n", 0, m.start()) + 1
                    key = f"{rule_id}:{fp}"
                    findings.setdefault(key, {
                        # One finding per secret type per file; stable ID so it resolves when removed.
                        "rule_id": f"{rule_id}-{hashlib.sha256(str(fp).encode()).hexdigest()[:10]}",
                        "severity": sev,
                        "title": f"{title} in file",
                        "detail": f"{fp} line {line}: {redact(m.group(0))}. Rotate the secret and remove it from disk.",
                    })
    return list(findings.values())
