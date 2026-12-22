"""Alert creation: turns posture changes and missed heartbeats into alert rows.

An alert is a point-in-time event ("this device just became non-compliant"),
unlike a finding, which is the current open state. Alerts are what an operator
acknowledges and what triggers an email.
"""
from __future__ import annotations

import sqlite3
import time

from . import db, notify

# Only these severities raise an alert; LOW/INFO changes are visible in findings
# but not worth interrupting an operator.
ALERTING = {"CRITICAL", "HIGH"}


def _insert(conn: sqlite3.Connection, device_id: str, kind: str, severity: str,
            title: str, detail: str) -> None:
    conn.execute(
        "INSERT INTO alerts(device_id, kind, severity, title, detail, created_at) VALUES (?,?,?,?,?,?)",
        (device_id, kind, severity, title, detail, time.time()),
    )


def raise_finding_alerts(conn: sqlite3.Connection, device_id: str, hostname: str,
                         newly_open: list) -> None:
    """Create one alert per finding that just opened at CRITICAL/HIGH.

    `newly_open` is a list of rules.Finding objects that were not open before this
    report. Must be called inside an open transaction.
    """
    for f in newly_open:
        if f.severity not in ALERTING:
            continue
        _insert(conn, device_id, "finding", f.severity, f.title, f.detail)
        notify.notify(
            f"[WikPoint {f.severity}] {hostname}: {f.title}",
            f"Device: {hostname}\nSeverity: {f.severity}\n\n{f.title}\n{f.detail}\n",
        )


def raise_offline_alert(conn: sqlite3.Connection, device_id: str, hostname: str,
                        last_seen: float) -> None:
    """Device stopped reporting (possible tamper/uninstall or power-off)."""
    _insert(conn, device_id, "offline", "HIGH",
            f"{hostname} stopped reporting",
            "The agent has missed its check-in window. The device may be off, offline, "
            "or the agent may have been stopped or removed.")
    notify.notify(
        f"[WikPoint HIGH] {hostname} stopped reporting",
        f"Device: {hostname}\nLast seen: {time.ctime(last_seen) if last_seen else 'never'}\n\n"
        "The agent has missed its check-in window and may have been stopped or removed.\n",
    )


def raise_returned_alert(conn: sqlite3.Connection, device_id: str, hostname: str) -> None:
    """Device that had gone silent is reporting again."""
    _insert(conn, device_id, "returned", "INFO",
            f"{hostname} is reporting again", "The agent resumed check-ins.")
