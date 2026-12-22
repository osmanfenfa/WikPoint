"""Optional email notifications for alerts.

Configured entirely through environment variables so no secret is ever stored in
the database or code. If WIKPOINT_SMTP_HOST is unset, notifications are disabled
and every call is a no-op. Sending happens on a background thread and never
raises into the request path: a mail outage must not break monitoring.
"""
from __future__ import annotations

import os
import smtplib
import ssl
import threading
from email.message import EmailMessage

_lock = threading.Lock()


def enabled() -> bool:
    return bool(os.environ.get("WIKPOINT_SMTP_HOST") and os.environ.get("WIKPOINT_ALERT_TO"))


def _send(subject: str, body: str) -> None:
    host = os.environ.get("WIKPOINT_SMTP_HOST", "")
    port = int(os.environ.get("WIKPOINT_SMTP_PORT", "587"))
    user = os.environ.get("WIKPOINT_SMTP_USER", "")
    password = os.environ.get("WIKPOINT_SMTP_PASSWORD", "")
    sender = os.environ.get("WIKPOINT_ALERT_FROM") or user or "wikpoint@localhost"
    recipients = [a.strip() for a in os.environ.get("WIKPOINT_ALERT_TO", "").split(",") if a.strip()]
    if not host or not recipients:
        return

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)

    try:
        with _lock:  # most SMTP libraries are not safe to call concurrently
            if port == 465:
                with smtplib.SMTP_SSL(host, port, timeout=15, context=ssl.create_default_context()) as s:
                    if user:
                        s.login(user, password)
                    s.send_message(msg)
            else:
                with smtplib.SMTP(host, port, timeout=15) as s:
                    s.starttls(context=ssl.create_default_context())
                    if user:
                        s.login(user, password)
                    s.send_message(msg)
    except Exception:
        # Best effort: a mail failure must never affect the API.
        pass


def notify(subject: str, body: str) -> None:
    """Send an email in the background if notifications are configured."""
    if not enabled():
        return
    threading.Thread(target=_send, args=(subject, body), daemon=True).start()
