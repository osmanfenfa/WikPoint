import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from wikpoint_agent import collectors  # noqa: E402
from wikpoint_agent.client import check_server_url  # noqa: E402
from wikpoint_agent.config import AgentConfig  # noqa: E402
from wikpoint_agent.scanner import redact, scan_paths  # noqa: E402


def test_server_url_must_be_https_unless_local():
    assert check_server_url("https://wp.example.com/") == "https://wp.example.com"
    assert check_server_url("http://127.0.0.1:8443") == "http://127.0.0.1:8443"
    with pytest.raises(ValueError):
        check_server_url("http://wp.example.com")
    with pytest.raises(ValueError):
        check_server_url("ftp://wp.example.com")


def test_redact_never_returns_full_secret():
    s = "AKIAABCDEFGHIJKLMNOP"
    r = redact(s)
    assert r != s and r.startswith("AKIA") and r.endswith("MNOP") and "*" in r
    assert redact("short") == "*****"


def test_scan_finds_and_redacts_secrets(tmp_path):
    (tmp_path / "config.env").write_text("AWS_KEY=AKIAABCDEFGHIJKLMNOP\n")
    (tmp_path / "clean.txt").write_text("nothing here\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("AKIAZZZZZZZZZZZZZZZZ")
    findings = scan_paths([str(tmp_path)])
    assert len(findings) == 1
    assert "AKIAABCDEFGHIJKLMNOP" not in findings[0]["detail"]
    # stable ID across runs so the finding can resolve later
    assert findings[0]["rule_id"] == scan_paths([str(tmp_path)])[0]["rule_id"]


def test_config_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("WIKPOINT_AGENT_HOME", str(tmp_path))
    AgentConfig(server="https://x", device_id="d", device_token="t").save()
    loaded = AgentConfig.load()
    assert loaded and loaded.device_token == "t"
    assert AgentConfig.delete() and AgentConfig.load() is None


def test_collect_posture_shape():
    p = collectors.collect_posture()
    assert p["device"]["platform"] in ("windows", "macos", "linux")
    assert all(v in (True, False, None) for v in p["checks"].values())
    assert all(isinstance(x, int) for x in p["listening_ports"])
