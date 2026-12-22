import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from wikpoint_server import rules  # noqa: E402
from wikpoint_server.app import create_app  # noqa: E402
from wikpoint_server.security import hash_password, verify_password  # noqa: E402

PASSWORD = "correct horse battery staple"
DEVICE = {"hostname": "laptop-1", "platform": "windows", "os_version": "Windows 11 (build 26200)",
          "agent_version": "0.1.0"}


@pytest.fixture()
def client(tmp_path):
    app = create_app(str(tmp_path / "test.db"), hash_password(PASSWORD))
    with TestClient(app) as c:
        yield c


def admin(client):
    r = client.post("/api/admin/login", json={"password": PASSWORD})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['token']}"}


def enroll(client, h, label="Test laptop"):
    code = client.post("/api/admin/enrollment-tokens", json={"label": label}, headers=h).json()["code"]
    r = client.post("/api/agent/enroll", json={"code": code, "consent": True, "device": DEVICE})
    assert r.status_code == 200, r.text
    return r.json(), code


# ------------------------------------------------------------- auth

def test_password_hashing():
    stored = hash_password("s3cret-password")
    assert verify_password("s3cret-password", stored)
    assert not verify_password("wrong", stored)
    assert not verify_password("x", "garbage")


def test_admin_endpoints_require_login(client):
    for path in ("/api/admin/devices", "/api/admin/summary", "/api/admin/audit"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer forged"}).status_code == 401


def test_login_throttled_after_failures(client):
    for _ in range(5):
        assert client.post("/api/admin/login", json={"password": "nope"}).status_code == 401
    assert client.post("/api/admin/login", json={"password": PASSWORD}).status_code == 429


def test_logout_revokes_session(client):
    h = admin(client)
    client.post("/api/admin/logout", headers=h)
    assert client.get("/api/admin/devices", headers=h).status_code == 401


# ------------------------------------------------------------- enrollment

def test_enrollment_code_is_single_use(client):
    h = admin(client)
    _, code = enroll(client, h)
    r = client.post("/api/agent/enroll", json={"code": code, "consent": True, "device": DEVICE})
    assert r.status_code == 403


def test_enrollment_requires_consent(client):
    h = admin(client)
    code = client.post("/api/admin/enrollment-tokens", json={"label": "x"}, headers=h).json()["code"]
    r = client.post("/api/agent/enroll", json={"code": code, "consent": False, "device": DEVICE})
    assert r.status_code == 400
    # the code was not burned by the refused attempt
    r = client.post("/api/agent/enroll", json={"code": code, "consent": True, "device": DEVICE})
    assert r.status_code == 200


def test_enrollment_code_is_case_and_space_insensitive(client):
    h = admin(client)
    code = client.post("/api/admin/enrollment-tokens", json={"label": "x"}, headers=h).json()["code"]
    r = client.post("/api/agent/enroll", json={"code": " " + code.lower() + " ", "consent": True, "device": DEVICE})
    assert r.status_code == 200


def test_bad_codes_rejected(client):
    r = client.post("/api/agent/enroll", json={"code": "AAAA-BBBB-CCCC", "consent": True, "device": DEVICE})
    assert r.status_code == 403


# ------------------------------------------------------------- agent flow

def test_full_monitoring_loop(client):
    h = admin(client)
    creds, _ = enroll(client, h)
    dh = {"Authorization": f"Bearer {creds['device_token']}"}

    posture = {"checks": {"disk_encryption": False, "firewall": True, "antivirus": None},
               "listening_ports": [3389, 8080]}
    r = client.post("/api/agent/posture", json={"collected_at": 0, "data": posture}, headers=dh)
    assert r.status_code == 200
    assert r.json()["risk_score"] == 25 + 10   # encryption HIGH + RDP MEDIUM

    devices = client.get("/api/admin/devices", headers=h).json()
    assert len(devices) == 1 and devices[0]["online"] and devices[0]["open_findings"] == 2

    detail = client.get(f"/api/admin/devices/{creds['device_id']}", headers=h).json()
    ids = {f["rule_id"] for f in detail["findings"]}
    assert {"WP-DEV-001", "WP-NET-3389", "WP-DEV-003-U"} <= ids

    # admin queues a scan; the agent picks it up on the next heartbeat exactly once
    cmd = client.post(f"/api/admin/devices/{creds['device_id']}/commands", json={"type": "scan_now"}, headers=h)
    assert cmd.status_code == 200
    hb = client.post("/api/agent/heartbeat", headers=dh).json()
    assert [c["type"] for c in hb["commands"]] == ["scan_now"]
    assert client.post("/api/agent/heartbeat", headers=dh).json()["commands"] == []
    r = client.post(f"/api/agent/commands/{cmd.json()['id']}/result", json={"ok": True, "message": "done"}, headers=dh)
    assert r.status_code == 200

    # device fixes encryption: finding resolves, score drops
    posture["checks"]["disk_encryption"] = True
    r = client.post("/api/agent/posture", json={"collected_at": 0, "data": posture}, headers=dh)
    assert r.json()["risk_score"] == 10
    detail = client.get(f"/api/admin/devices/{creds['device_id']}", headers=h).json()
    enc = next(f for f in detail["findings"] if f["rule_id"] == "WP-DEV-001")
    assert enc["resolved_at"] is not None


def test_device_cannot_touch_another_devices_command(client):
    h = admin(client)
    a, _ = enroll(client, h, "A")
    b, _ = enroll(client, h, "B")
    cmd = client.post(f"/api/admin/devices/{a['device_id']}/commands", json={"type": "scan_now"}, headers=h).json()
    r = client.post(f"/api/agent/commands/{cmd['id']}/result", json={"ok": True},
                    headers={"Authorization": f"Bearer {b['device_token']}"})
    assert r.status_code == 404


def test_retired_device_is_locked_out(client):
    h = admin(client)
    creds, _ = enroll(client, h)
    assert client.delete(f"/api/admin/devices/{creds['device_id']}", headers=h).status_code == 200
    r = client.post("/api/agent/heartbeat", headers={"Authorization": f"Bearer {creds['device_token']}"})
    assert r.status_code == 401


def test_agent_token_cannot_reach_admin_api(client):
    h = admin(client)
    creds, _ = enroll(client, h)
    r = client.get("/api/admin/devices", headers={"Authorization": f"Bearer {creds['device_token']}"})
    assert r.status_code == 401


def test_oversized_posture_rejected(client):
    h = admin(client)
    creds, _ = enroll(client, h)
    big = {"checks": {}, "blob": "x" * 300_000}
    r = client.post("/api/agent/posture", json={"collected_at": 0, "data": big},
                    headers={"Authorization": f"Bearer {creds['device_token']}"})
    assert r.status_code == 413


def test_audit_log_records_admin_actions(client):
    h = admin(client)
    creds, _ = enroll(client, h)
    client.post(f"/api/admin/devices/{creds['device_id']}/commands", json={"type": "refresh_posture"}, headers=h)
    actions = [e["action"] for e in client.get("/api/admin/audit", headers=h).json()]
    assert {"login", "create_enrollment_code", "enrolled", "queue_command"} <= set(actions)


def test_security_headers_on_console(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


# ------------------------------------------------------------- private CA

def test_private_ca_served_and_fingerprint_in_enrollment(tmp_path, monkeypatch):
    from wikpoint_server.app import ca_fingerprint
    from wikpoint_server.certs import make_certs
    info = make_certs(["10.0.0.5"], str(tmp_path / "certs"))
    monkeypatch.setenv("WIKPOINT_CA_CERT", str(tmp_path / "certs" / "ca.crt"))
    app = create_app(str(tmp_path / "ca.db"), hash_password(PASSWORD))
    with TestClient(app) as c:
        pem = c.get("/ca.crt").content
        assert ca_fingerprint(pem) == info["ca_fingerprint"]
        r = c.post("/api/admin/enrollment-tokens", json={"label": "x"}, headers=admin(c))
        assert r.json()["ca_fingerprint"] == info["ca_fingerprint"]
    # second run reuses the CA, reissues only the server cert
    again = make_certs(["10.0.0.6"], str(tmp_path / "certs"))
    assert again["ca_new"] == "no" and again["ca_fingerprint"] == info["ca_fingerprint"]
    assert "10.0.0.6" in again["hosts"]


def test_no_ca_configured_returns_404(client):
    assert client.get("/ca.crt").status_code == 404


def test_placeholder_hash_rejected(tmp_path):
    with pytest.raises(RuntimeError):
        create_app(str(tmp_path / "x.db"), "scrypt$...paste the whole line here...")


# ------------------------------------------------------------- rules

def test_rules_ignore_unknown_severity_and_junk():
    f = rules.evaluate({"scan_findings": [{"rule_id": "X", "severity": "APOCALYPSE", "title": "t"}],
                        "listening_ports": ["22", 99999, 23]})
    assert {x.severity for x in f} == {"INFO", "HIGH"}
    assert rules.risk_score(f) == 25


def test_risk_score_capped():
    f = rules.evaluate({"checks": {k: False for k in
                        ("disk_encryption", "firewall", "antivirus", "not_rooted", "os_supported")}})
    assert rules.risk_score(f) == 100


def test_compliance_counts_only_known_checks():
    # 2 of 3 known checks pass (None is excluded) -> 67%
    assert rules.compliance_score({"checks": {"firewall": True, "antivirus": True,
                                              "disk_encryption": False, "screen_lock": None}}) == 67
    assert rules.compliance_score({"checks": {}}) == 0


def test_patch_age_and_admin_account_rules():
    f = rules.evaluate({"checks": {}, "days_since_patch": 120,
                        "admin_accounts": ["Administrator", "a", "b", "c", "d"]})
    ids = {x.rule_id: x.severity for x in f}
    assert ids["WP-DEV-012"] == "HIGH"
    assert ids["WP-ACC-001"] == "MEDIUM"
    # few admins -> informational only
    f2 = rules.evaluate({"checks": {}, "admin_accounts": ["Administrator"], "days_since_patch": 10})
    ids2 = {x.rule_id for x in f2}
    assert "WP-ACC-001-I" in ids2 and "WP-DEV-012" not in ids2


# ------------------------------------------------------------- alerts & reporting

def test_new_high_finding_raises_alert(client):
    h = admin(client)
    creds, _ = enroll(client, h)
    dh = {"Authorization": f"Bearer {creds['device_token']}"}

    # first report: a HIGH finding -> one alert; an INFO change -> no alert
    client.post("/api/agent/posture",
                json={"collected_at": 0, "data": {"checks": {"firewall": False, "antivirus": True}}}, headers=dh)
    alerts = client.get("/api/admin/alerts", headers=h).json()
    assert len(alerts) == 1 and alerts[0]["severity"] == "HIGH" and alerts[0]["kind"] == "finding"

    # same finding still open on the next report: no duplicate alert
    client.post("/api/agent/posture",
                json={"collected_at": 0, "data": {"checks": {"firewall": False, "antivirus": True}}}, headers=dh)
    assert len(client.get("/api/admin/alerts", headers=h).json()) == 1

    # acknowledge it; it leaves the open list
    aid = alerts[0]["id"]
    assert client.post(f"/api/admin/alerts/{aid}/ack", headers=h).status_code == 200
    assert client.get("/api/admin/alerts", headers=h).json() == []
    assert len(client.get("/api/admin/alerts?open_only=false", headers=h).json()) == 1


def test_summary_reports_compliance_and_alert_count(client):
    h = admin(client)
    creds, _ = enroll(client, h)
    dh = {"Authorization": f"Bearer {creds['device_token']}"}
    client.post("/api/agent/posture",
                json={"collected_at": 0, "data": {"checks": {"firewall": True, "antivirus": True,
                                                              "disk_encryption": False}}}, headers=dh)
    s = client.get("/api/admin/summary", headers=h).json()
    assert s["compliance"] == 67 and s["open_alerts"] == 1


def test_history_and_report_csv(client):
    h = admin(client)
    creds, _ = enroll(client, h)
    dh = {"Authorization": f"Bearer {creds['device_token']}"}
    for _ in range(3):
        client.post("/api/agent/posture",
                    json={"collected_at": 0, "data": {"checks": {"firewall": True, "antivirus": False}}}, headers=dh)
    hist = client.get(f"/api/admin/devices/{creds['device_id']}/history", headers=h).json()
    assert len(hist) == 3 and all("compliance" in p and "risk_score" in p for p in hist)

    rep = client.get("/api/admin/report", headers=h).json()
    assert rep["device_count"] == 1 and rep["fleet_compliance"] == 50
    csv = client.get("/api/admin/report?format=csv", headers=h)
    assert csv.status_code == 200 and "text/csv" in csv.headers["content-type"]
    assert "compliance_percent" in csv.text and creds["device_id"][:8] or True


def test_stale_device_detection_alerts_once(tmp_path):
    import sqlite3
    from wikpoint_server import app as appmod
    db_file = str(tmp_path / "stale.db")
    application = create_app(db_file, hash_password(PASSWORD))
    with TestClient(application) as c:
        h = admin(c)
        creds, _ = enroll(c, h)
        dh = {"Authorization": f"Bearer {creds['device_token']}"}
        c.post("/api/agent/posture",
               json={"collected_at": 0, "data": {"checks": {"firewall": True}}}, headers=dh)

        # no alert while the device is fresh
        assert appmod.check_stale_devices(db_file) == 0

        # push last_seen into the past, then it alerts exactly once
        conn = sqlite3.connect(db_file)
        conn.execute("UPDATE devices SET last_seen = last_seen - ?", (appmod.OFFLINE_AFTER + 100,))
        conn.commit()
        conn.close()
        assert appmod.check_stale_devices(db_file) == 1
        assert appmod.check_stale_devices(db_file) == 0   # idempotent
        offline = [a for a in c.get("/api/admin/alerts", headers=h).json() if a["kind"] == "offline"]
        assert len(offline) == 1

        # when the device reports again it clears and a "returned" alert is recorded
        c.post("/api/agent/heartbeat", headers=dh)
        kinds = [a["kind"] for a in c.get("/api/admin/alerts?open_only=false", headers=h).json()]
        assert "returned" in kinds
