"""HTTP API.

/api/agent/*  called by enrolled agents, authenticated with a per-device bearer token
/api/admin/*  called by the console, authenticated with an admin session token
/             the console (static files)
"""
from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import os
import sqlite3
import ssl
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Iterator, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, alerts, db, rules
from .security import (
    SessionStore, Throttle, new_device_token, new_enrollment_code,
    normalise_code, sha256, verify_password,
)

ONLINE_WINDOW = 180          # seconds since last heartbeat to count as online
HEARTBEAT_INTERVAL = 60      # what we tell agents to use
MAX_POSTURE_BYTES = 256 * 1024
POSTURE_HISTORY = 200        # posture reports kept per device
COMMAND_TYPES = ("scan_now", "refresh_posture")
# A device silent this long is treated as having stopped reporting (tamper/power-off).
OFFLINE_AFTER = int(os.environ.get("WIKPOINT_OFFLINE_AFTER", "300"))
STALE_CHECK_INTERVAL = 30    # how often the background task scans for silent devices


# ------------------------------------------------------------------ schemas

class LoginIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)


class EnrollmentTokenIn(BaseModel):
    label: str = Field(min_length=1, max_length=80)
    ttl_minutes: int = Field(default=60, ge=5, le=7 * 24 * 60)


class DeviceInfo(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    platform: Literal["windows", "macos", "linux", "android"]
    os_version: str = Field(max_length=200)
    agent_version: str = Field(max_length=40)


class EnrollIn(BaseModel):
    code: str = Field(min_length=12, max_length=20)
    consent: bool
    device: DeviceInfo


class PostureIn(BaseModel):
    collected_at: float
    data: dict[str, Any]


class CommandIn(BaseModel):
    type: Literal["scan_now", "refresh_posture"]


class CommandResultIn(BaseModel):
    ok: bool
    message: str = Field(default="", max_length=2000)


# ------------------------------------------------------------------ app

def create_app(db_path: str | None = None, admin_password_hash: str | None = None) -> FastAPI:
    db_file = db_path or db.db_path()
    pw_hash = admin_password_hash or os.environ.get("WIKPOINT_ADMIN_PASSWORD_HASH", "")
    if not pw_hash:
        raise RuntimeError(
            "WIKPOINT_ADMIN_PASSWORD_HASH is not set. Create one with:\n"
            "  python -m wikpoint_server hash-password"
        )
    parts = pw_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt" or not all(c in "0123456789abcdef" for c in parts[1] + parts[2]):
        raise RuntimeError(
            "WIKPOINT_ADMIN_PASSWORD_HASH doesn't look like a real hash (it should be the full "
            "'scrypt$<hex>$<hex>' line printed by: python -m wikpoint_server hash-password)"
        )
    db.init_db(db_file)

    # Private CA (from make-certs): served to agents, which pin it by fingerprint.
    ca_pem: bytes | None = None
    ca_fp: str | None = None
    ca_path = os.environ.get("WIKPOINT_CA_CERT")
    if ca_path:
        ca_pem = Path(ca_path).read_bytes()
        ca_fp = ca_fingerprint(ca_pem)

    @asynccontextmanager
    async def lifespan(_: FastAPI):  # type: ignore[no-untyped-def]
        task = asyncio.create_task(_stale_loop(db_file))
        try:
            yield
        finally:
            task.cancel()

    app = FastAPI(title="WikPoint", version=__version__, docs_url=None, redoc_url=None,
                  lifespan=lifespan)
    sessions = SessionStore()
    login_throttle = Throttle(limit=5, window=300)
    enroll_throttle = Throttle(limit=10, window=300)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # -------------------------------------------------------- dependencies

    def get_conn() -> Iterator[sqlite3.Connection]:
        conn = db.connect(db_file)
        try:
            yield conn
        finally:
            conn.close()

    def client_key(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def bearer(authorization: str | None) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Missing bearer token")
        return authorization[7:].strip()

    def require_admin(authorization: str | None = Header(default=None)) -> str:
        user = sessions.resolve(bearer(authorization))
        if not user:
            raise HTTPException(401, "Session expired or invalid")
        return user

    def require_device(
        authorization: str | None = Header(default=None),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> sqlite3.Row:
        row = conn.execute(
            "SELECT * FROM devices WHERE token_hash = ?", (sha256(bearer(authorization)),)
        ).fetchone()
        if not row or row["retired"]:
            raise HTTPException(401, "Unknown or retired device")
        return row

    # -------------------------------------------------------- admin

    @app.post("/api/admin/login")
    def login(body: LoginIn, request: Request, conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        key = client_key(request)
        if login_throttle.blocked(key):
            raise HTTPException(429, "Too many failed attempts. Try again in a few minutes.")
        if not verify_password(body.password, pw_hash):
            login_throttle.fail(key)
            db.audit(conn, f"ip:{key}", "login_failed", "admin")
            raise HTTPException(401, "Wrong password")
        login_throttle.reset(key)
        db.audit(conn, "admin", "login", "admin", f"from {key}")
        return {"token": sessions.create("admin")}

    @app.post("/api/admin/logout")
    def logout(authorization: str | None = Header(default=None)) -> dict:
        sessions.revoke(bearer(authorization))
        return {"ok": True}

    @app.post("/api/admin/enrollment-tokens")
    def create_enrollment_token(body: EnrollmentTokenIn, user: str = Depends(require_admin),
                                conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        code = new_enrollment_code()
        now = time.time()
        expires = now + body.ttl_minutes * 60
        with db.transaction(conn):
            conn.execute(
                "INSERT INTO enrollment_tokens(code_hash, label, created_at, expires_at) VALUES (?,?,?,?)",
                (sha256(normalise_code(code)), body.label, now, expires),
            )
            db.audit(conn, user, "create_enrollment_code", body.label, f"ttl={body.ttl_minutes}m")
        return {"code": code, "label": body.label, "expires_at": expires, "ca_fingerprint": ca_fp}

    @app.get("/api/admin/summary")
    def summary(_: str = Depends(require_admin), conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        cutoff = time.time() - ONLINE_WINDOW
        total = conn.execute("SELECT COUNT(*) FROM devices WHERE retired = 0").fetchone()[0]
        online = conn.execute(
            "SELECT COUNT(*) FROM devices WHERE retired = 0 AND last_seen >= ?", (cutoff,)
        ).fetchone()[0]
        by_sev = dict(conn.execute(
            "SELECT f.severity, COUNT(*) FROM findings f JOIN devices d ON d.id = f.device_id "
            "WHERE f.resolved_at IS NULL AND d.retired = 0 GROUP BY f.severity"
        ).fetchall())
        open_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE acked_at IS NULL").fetchone()[0]
        avg_row = conn.execute(
            "SELECT AVG(compliance) FROM devices WHERE retired = 0 AND last_seen IS NOT NULL"
        ).fetchone()[0]
        return {
            "devices": total, "online": online, "open_findings": by_sev,
            "open_alerts": open_alerts,
            "compliance": round(avg_row) if avg_row is not None else None,
        }

    @app.get("/api/admin/devices")
    def list_devices(_: str = Depends(require_admin), conn: sqlite3.Connection = Depends(get_conn)) -> list:
        rows = conn.execute(
            "SELECT d.*, (SELECT COUNT(*) FROM findings f WHERE f.device_id = d.id "
            "AND f.resolved_at IS NULL AND f.severity != 'INFO') AS open_findings "
            "FROM devices d WHERE d.retired = 0 ORDER BY d.risk_score DESC, d.hostname"
        ).fetchall()
        return [_device_out(r) for r in rows]

    @app.get("/api/admin/devices/{device_id}")
    def device_detail(device_id: str, _: str = Depends(require_admin),
                      conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        row = conn.execute("SELECT *, 0 AS open_findings FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not row:
            raise HTTPException(404, "No such device")
        posture = conn.execute(
            "SELECT received_at, data FROM posture WHERE device_id = ? ORDER BY received_at DESC LIMIT 1",
            (device_id,),
        ).fetchone()
        findings = conn.execute(
            "SELECT rule_id, severity, title, detail, first_seen, last_seen, resolved_at FROM findings "
            "WHERE device_id = ? ORDER BY resolved_at IS NOT NULL, "
            "CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 "
            "WHEN 'LOW' THEN 3 ELSE 4 END, last_seen DESC",
            (device_id,),
        ).fetchall()
        commands = conn.execute(
            "SELECT id, type, status, created_at, created_by, done_at, result FROM commands "
            "WHERE device_id = ? ORDER BY created_at DESC LIMIT 20",
            (device_id,),
        ).fetchall()
        out = _device_out(row)
        out["open_findings"] = sum(1 for f in findings if f["resolved_at"] is None and f["severity"] != "INFO")
        out["posture"] = (
            {"received_at": posture["received_at"], **json.loads(posture["data"])} if posture else None
        )
        out["findings"] = [dict(f) for f in findings]
        out["commands"] = [dict(c) for c in commands]
        return out

    @app.post("/api/admin/devices/{device_id}/commands")
    def queue_command(device_id: str, body: CommandIn, user: str = Depends(require_admin),
                      conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        if not conn.execute("SELECT 1 FROM devices WHERE id = ? AND retired = 0", (device_id,)).fetchone():
            raise HTTPException(404, "No such device")
        with db.transaction(conn):
            cur = conn.execute(
                "INSERT INTO commands(device_id, type, status, created_at, created_by) VALUES (?,?,?,?,?)",
                (device_id, body.type, "pending", time.time(), user),
            )
            db.audit(conn, user, "queue_command", device_id, body.type)
        return {"id": cur.lastrowid, "status": "pending"}

    @app.delete("/api/admin/devices/{device_id}")
    def retire_device(device_id: str, user: str = Depends(require_admin),
                      conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        with db.transaction(conn):
            cur = conn.execute("UPDATE devices SET retired = 1 WHERE id = ? AND retired = 0", (device_id,))
            if cur.rowcount == 0:
                raise HTTPException(404, "No such device")
            db.audit(conn, user, "retire_device", device_id)
        return {"ok": True}

    @app.get("/api/admin/audit")
    def audit_log(_: str = Depends(require_admin), conn: sqlite3.Connection = Depends(get_conn)) -> list:
        rows = conn.execute("SELECT at, actor, action, target, detail FROM audit_log ORDER BY id DESC LIMIT 200")
        return [dict(r) for r in rows]

    @app.get("/api/admin/alerts")
    def list_alerts(open_only: bool = True, _: str = Depends(require_admin),
                    conn: sqlite3.Connection = Depends(get_conn)) -> list:
        where = "WHERE a.acked_at IS NULL" if open_only else ""
        rows = conn.execute(
            f"SELECT a.id, a.device_id, a.kind, a.severity, a.title, a.detail, a.created_at, a.acked_at, "
            f"d.hostname FROM alerts a JOIN devices d ON d.id = a.device_id {where} "
            f"ORDER BY a.created_at DESC LIMIT 200"
        ).fetchall()
        return [dict(r) for r in rows]

    @app.post("/api/admin/alerts/{alert_id}/ack")
    def ack_alert(alert_id: int, user: str = Depends(require_admin),
                  conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        with db.transaction(conn):
            cur = conn.execute("UPDATE alerts SET acked_at = ? WHERE id = ? AND acked_at IS NULL",
                               (time.time(), alert_id))
            if cur.rowcount == 0:
                raise HTTPException(404, "No such open alert")
            db.audit(conn, user, "ack_alert", str(alert_id))
        return {"ok": True}

    @app.post("/api/admin/alerts/ack-all")
    def ack_all_alerts(user: str = Depends(require_admin),
                       conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        with db.transaction(conn):
            cur = conn.execute("UPDATE alerts SET acked_at = ? WHERE acked_at IS NULL", (time.time(),))
            db.audit(conn, user, "ack_all_alerts", "", f"count={cur.rowcount}")
        return {"ok": True, "acked": cur.rowcount}

    @app.get("/api/admin/devices/{device_id}/history")
    def device_history(device_id: str, _: str = Depends(require_admin),
                       conn: sqlite3.Connection = Depends(get_conn)) -> list:
        rows = conn.execute(
            "SELECT received_at, risk_score, compliance FROM posture "
            "WHERE device_id = ? ORDER BY received_at DESC LIMIT 100",
            (device_id,),
        ).fetchall()
        return [dict(r) for r in reversed(rows)]

    @app.get("/api/admin/report")
    def compliance_report(format: str = "json", _: str = Depends(require_admin),
                          conn: sqlite3.Connection = Depends(get_conn)):
        rows = conn.execute(
            "SELECT hostname, label, platform, os_version, risk_score, compliance, last_seen, "
            "(SELECT COUNT(*) FROM findings f WHERE f.device_id = d.id AND f.resolved_at IS NULL "
            "AND f.severity != 'INFO') AS open_findings "
            "FROM devices d WHERE retired = 0 ORDER BY compliance ASC, risk_score DESC"
        ).fetchall()
        generated = time.time()
        if format == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["hostname", "label", "platform", "os_version", "risk_score",
                        "compliance_percent", "open_findings", "last_seen_iso"])
            for r in rows:
                seen = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(r["last_seen"])) if r["last_seen"] else ""
                w.writerow([r["hostname"], r["label"], r["platform"], r["os_version"],
                            r["risk_score"], r["compliance"], r["open_findings"], seen])
            fname = time.strftime("wikpoint-compliance-%Y%m%d.csv", time.localtime(generated))
            return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                                     headers={"Content-Disposition": f'attachment; filename="{fname}"'})
        fleet_avg = round(sum(r["compliance"] for r in rows) / len(rows)) if rows else None
        return {
            "generated_at": generated,
            "fleet_compliance": fleet_avg,
            "device_count": len(rows),
            "devices": [dict(r) for r in rows],
        }

    # -------------------------------------------------------- agent

    @app.post("/api/agent/enroll")
    def enroll(body: EnrollIn, request: Request, conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        key = client_key(request)
        if enroll_throttle.blocked(key):
            raise HTTPException(429, "Too many failed enrollments. Try again later.")
        if not body.consent:
            raise HTTPException(400, "The device user must accept monitoring to enroll.")
        code_hash = sha256(normalise_code(body.code))
        now = time.time()
        with db.transaction(conn):
            tok = conn.execute("SELECT * FROM enrollment_tokens WHERE code_hash = ?", (code_hash,)).fetchone()
            if not tok or tok["used_at"] is not None or tok["expires_at"] < now:
                enroll_throttle.fail(key)
                db.audit(conn, f"ip:{key}", "enroll_failed", body.device.hostname)
                raise HTTPException(403, "Enrollment code is invalid, expired or already used.")
            device_id = str(uuid.uuid4())
            token = new_device_token()
            d = body.device
            conn.execute(
                "INSERT INTO devices(id, token_hash, label, hostname, platform, os_version, agent_version, "
                "enrolled_at, last_seen) VALUES (?,?,?,?,?,?,?,?,?)",
                (device_id, sha256(token), tok["label"], d.hostname, d.platform, d.os_version,
                 d.agent_version, now, now),
            )
            conn.execute("UPDATE enrollment_tokens SET used_at = ?, device_id = ? WHERE code_hash = ?",
                         (now, device_id, code_hash))
            db.audit(conn, f"device:{device_id}", "enrolled", d.hostname,
                     f"label={tok['label']} platform={d.platform} consent=yes from {key}")
        enroll_throttle.reset(key)
        return {"device_id": device_id, "device_token": token, "heartbeat_interval": HEARTBEAT_INTERVAL}

    @app.post("/api/agent/heartbeat")
    def heartbeat(device: sqlite3.Row = Depends(require_device),
                  conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        now = time.time()
        with db.transaction(conn):
            conn.execute("UPDATE devices SET last_seen = ?, offline_alerted = 0 WHERE id = ?",
                         (now, device["id"]))
            if device["offline_alerted"]:
                alerts.raise_returned_alert(conn, device["id"], device["hostname"])
            pending = conn.execute(
                "SELECT id, type FROM commands WHERE device_id = ? AND status = 'pending' ORDER BY id",
                (device["id"],),
            ).fetchall()
            if pending:
                conn.executemany("UPDATE commands SET status = 'sent', sent_at = ? WHERE id = ?",
                                 [(now, c["id"]) for c in pending])
        return {"commands": [dict(c) for c in pending], "heartbeat_interval": HEARTBEAT_INTERVAL}

    @app.post("/api/agent/posture")
    def submit_posture(body: PostureIn, device: sqlite3.Row = Depends(require_device),
                       conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        raw = json.dumps(body.data, separators=(",", ":"))
        if len(raw) > MAX_POSTURE_BYTES:
            raise HTTPException(413, "Posture report too large")
        findings = rules.evaluate(body.data)
        score = rules.risk_score(findings)
        compliance = rules.compliance_score(body.data)
        now = time.time()
        dev_id = device["id"]
        with db.transaction(conn):
            # Which findings were already open? Used to alert only on newly-raised risk.
            prev_open = {
                r["rule_id"]: r["severity"]
                for r in conn.execute(
                    "SELECT rule_id, severity FROM findings WHERE device_id = ? AND resolved_at IS NULL",
                    (dev_id,),
                )
            }
            newly_open = [
                f for f in findings
                if f.rule_id not in prev_open
                or (prev_open[f.rule_id] not in alerts.ALERTING and f.severity in alerts.ALERTING)
            ]
            conn.execute(
                "INSERT INTO posture(device_id, received_at, data, risk_score, compliance) VALUES (?,?,?,?,?)",
                (dev_id, now, raw, score, compliance),
            )
            conn.execute(
                "DELETE FROM posture WHERE device_id = ? AND id NOT IN "
                "(SELECT id FROM posture WHERE device_id = ? ORDER BY received_at DESC LIMIT ?)",
                (dev_id, dev_id, POSTURE_HISTORY),
            )
            for f in findings:
                conn.execute(
                    "INSERT INTO findings(device_id, rule_id, severity, title, detail, first_seen, last_seen) "
                    "VALUES (?,?,?,?,?,?,?) ON CONFLICT(device_id, rule_id) DO UPDATE SET "
                    "severity = excluded.severity, title = excluded.title, detail = excluded.detail, "
                    "last_seen = excluded.last_seen, "
                    "first_seen = CASE WHEN findings.resolved_at IS NULL THEN findings.first_seen "
                    "ELSE excluded.first_seen END, resolved_at = NULL",
                    (dev_id, f.rule_id, f.severity, f.title, f.detail, now, now),
                )
            current = [f.rule_id for f in findings]
            placeholders = ",".join("?" * len(current)) or "''"
            conn.execute(
                f"UPDATE findings SET resolved_at = ? WHERE device_id = ? AND resolved_at IS NULL "
                f"AND rule_id NOT IN ({placeholders})",
                (now, dev_id, *current),
            )
            conn.execute(
                "UPDATE devices SET risk_score = ?, compliance = ?, last_seen = ?, offline_alerted = 0 WHERE id = ?",
                (score, compliance, now, dev_id),
            )
            if device["offline_alerted"]:
                alerts.raise_returned_alert(conn, dev_id, device["hostname"])
            alerts.raise_finding_alerts(conn, dev_id, device["hostname"], newly_open)
        return {"risk_score": score, "compliance": compliance, "findings": len(findings)}

    @app.post("/api/agent/commands/{command_id}/result")
    def command_result(command_id: int, body: CommandResultIn, device: sqlite3.Row = Depends(require_device),
                       conn: sqlite3.Connection = Depends(get_conn)) -> dict:
        with db.transaction(conn):
            cur = conn.execute(
                "UPDATE commands SET status = ?, done_at = ?, result = ? WHERE id = ? AND device_id = ?",
                ("done" if body.ok else "failed", time.time(), body.message, command_id, device["id"]),
            )
            if cur.rowcount == 0:
                raise HTTPException(404, "No such command for this device")
        return {"ok": True}

    @app.get("/api/health")
    def health() -> dict:
        return {"ok": True, "version": __version__}

    @app.get("/ca.crt")
    def ca_certificate() -> Response:
        if not ca_pem:
            raise HTTPException(404, "This server has no private CA")
        return Response(ca_pem, media_type="application/x-pem-file",
                        headers={"Content-Disposition": 'attachment; filename="wikpoint-ca.crt"'})

    static_dir = Path(__file__).parent / "static"
    app.mount("/", StaticFiles(directory=static_dir, html=True), name="console")
    return app


async def _stale_loop(db_file: str) -> None:
    """Periodically flag devices that have gone silent (tamper detection)."""
    while True:
        await asyncio.sleep(STALE_CHECK_INTERVAL)
        try:
            await asyncio.to_thread(check_stale_devices, db_file)
        except Exception:
            pass  # never let the monitor crash the server


def check_stale_devices(db_file: str) -> int:
    """Raise one offline alert per device that reported before but has now gone
    silent past OFFLINE_AFTER. Returns how many alerts were raised. Idempotent:
    each silent stretch alerts once (offline_alerted flag)."""
    cutoff = time.time() - OFFLINE_AFTER
    conn = db.connect(db_file)
    try:
        rows = conn.execute(
            "SELECT id, hostname, last_seen FROM devices "
            "WHERE retired = 0 AND offline_alerted = 0 AND last_seen IS NOT NULL AND last_seen < ?",
            (cutoff,),
        ).fetchall()
        for r in rows:
            with db.transaction(conn):
                conn.execute("UPDATE devices SET offline_alerted = 1 WHERE id = ?", (r["id"],))
                alerts.raise_offline_alert(conn, r["id"], r["hostname"], r["last_seen"])
                db.audit(conn, "monitor", "device_offline", r["hostname"])
        return len(rows)
    finally:
        conn.close()


def ca_fingerprint(pem: bytes) -> str:
    """SHA-256 of the first certificate in a PEM file, as AA:BB:..."""
    text = pem.decode("ascii", errors="replace")
    end = "-----END CERTIFICATE-----"
    first = text[: text.index(end) + len(end)]
    der = ssl.PEM_cert_to_DER_cert(first)
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())


def _device_out(row: sqlite3.Row) -> dict:
    last_seen = row["last_seen"]
    return {
        "id": row["id"],
        "label": row["label"],
        "hostname": row["hostname"],
        "platform": row["platform"],
        "os_version": row["os_version"],
        "agent_version": row["agent_version"],
        "enrolled_at": row["enrolled_at"],
        "last_seen": last_seen,
        "online": bool(last_seen and time.time() - last_seen < ONLINE_WINDOW),
        "risk_score": row["risk_score"],
        "compliance": row["compliance"],
        "open_findings": row["open_findings"],
    }
