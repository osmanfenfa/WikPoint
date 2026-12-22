"""wikpoint-agent  enroll | run | collect | status | unenroll"""
from __future__ import annotations

import argparse
import json
import logging
import logging.handlers
import sys
import time

from . import __version__
from pathlib import Path

from .client import ApiError, Client, fetch_pinned_ca
from .collectors import collect_posture, device_info
from .config import AgentConfig, state_dir
from .scanner import scan_paths

log = logging.getLogger("wikpoint-agent")

DISCLOSURE = """
  WikPoint security agent
  ───────────────────────
  This device will be enrolled in a WikPoint console run by your administrator.
  The agent sends, about every 15 minutes:

    • device name, OS and version
    • whether disk encryption, firewall, antivirus and automatic updates are on
    • which network ports are open to other machines
    • for an on-demand scan: leaked keys found in folders listed in scan_paths
      (path and a masked preview only; none are configured by default)

  It does NOT collect files, browsing, messages, keystrokes, screenshots,
  passwords or location. See exactly what is sent with:  wikpoint-agent collect
  You can stop monitoring at any time with:              wikpoint-agent unenroll
"""


def setup_logging(verbose: bool) -> None:
    d = state_dir()
    d.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    file_h = logging.handlers.RotatingFileHandler(d / "agent.log", maxBytes=1_000_000, backupCount=3,
                                                  encoding="utf-8")
    file_h.setFormatter(fmt)
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    log.addHandler(file_h)
    log.addHandler(console)
    log.setLevel(logging.DEBUG if verbose else logging.INFO)


# ------------------------------------------------------------------ commands

def cmd_enroll(args: argparse.Namespace) -> int:
    if AgentConfig.load() and not args.force:
        print("Already enrolled. Run `unenroll` first, or pass --force.")
        return 2
    print(DISCLOSURE)
    if args.accept:
        print("  Consent given by --accept (managed deployment).\n")
    else:
        answer = input("  Do you agree to enroll this device? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("  Not enrolled.")
            return 1
    ca_file = str(Path(args.ca_file).resolve()) if args.ca_file else None
    try:
        if args.ca_fingerprint and not ca_file:
            pem = fetch_pinned_ca(args.server, args.ca_fingerprint)
            state_dir().mkdir(parents=True, exist_ok=True)
            ca_path = state_dir() / "ca.crt"
            ca_path.write_text(pem, encoding="ascii")
            ca_file = str(ca_path)
            print("  Server CA verified against the fingerprint and saved.")
        client = Client(args.server, ca_file=ca_file)
        resp = client.post("/api/agent/enroll", {"code": args.code, "consent": True, "device": device_info()})
    except (ApiError, ValueError, OSError) as e:
        print(f"  Enrollment failed: {e}")
        if "CERTIFICATE_VERIFY_FAILED" in str(e):
            print("  The server uses a private certificate. Copy the full command from the console "
                  "(it includes --ca-fingerprint), or pass --ca-file.")
        return 1
    scan = [str(Path(p).expanduser().resolve()) for p in args.scan_path]
    cfg = AgentConfig(server=client.server, device_id=resp["device_id"], device_token=resp["device_token"],
                      ca_file=ca_file, heartbeat_interval=int(resp.get("heartbeat_interval", 60)),
                      scan_paths=scan)
    cfg.save()
    if scan:
        print(f"  Full scans will check for leaked keys in: {', '.join(scan)}")
    print(f"  Enrolled. Device ID {cfg.device_id}")
    print(f"  Credentials saved to {cfg.path}")
    print("  Start reporting with:  wikpoint-agent run")
    return 0


def cmd_collect(_: argparse.Namespace) -> int:
    print(json.dumps(collect_posture(), indent=2))
    return 0


def cmd_status(_: argparse.Namespace) -> int:
    cfg = AgentConfig.load()
    if not cfg:
        print("Not enrolled.")
        return 1
    print(f"Enrolled with {cfg.server}\nDevice ID {cfg.device_id}\nState dir {state_dir()}")
    try:
        Client(cfg.server, cfg.device_token, cfg.ca_file).post("/api/agent/heartbeat")
        print("Server reachable, credentials valid.")
        return 0
    except (ApiError, OSError, ValueError) as e:
        print(f"Server check failed: {e}")
        return 1


def cmd_unenroll(_: argparse.Namespace) -> int:
    if AgentConfig.delete():
        print("Local credentials removed. This device no longer reports. "
              "Ask your administrator to retire it in the console.")
    else:
        print("Not enrolled.")
    return 0


def send_posture(client: Client, cfg: AgentConfig, full_scan: bool = False) -> None:
    extra = scan_paths(cfg.scan_paths) if (full_scan and cfg.scan_paths) else []
    posture = collect_posture(extra)
    resp = client.post("/api/agent/posture", {"collected_at": posture["collected_at"], "data": posture})
    log.info("Posture sent (risk %s, %s findings%s)", resp.get("risk_score"), resp.get("findings"),
             ", full scan" if full_scan else "")


def cmd_run(args: argparse.Namespace) -> int:
    cfg = AgentConfig.load()
    if not cfg:
        print("Not enrolled. Run `wikpoint-agent enroll` first.")
        return 1
    setup_logging(args.verbose)
    log.info("WikPoint agent %s started; reporting to %s (device %s)", __version__, cfg.server, cfg.device_id)
    client = Client(cfg.server, cfg.device_token, cfg.ca_file)

    next_posture = 0.0
    backoff = 0
    while True:
        try:
            now = time.time()
            if now >= next_posture:
                send_posture(client, cfg)
                next_posture = now + cfg.posture_interval

            hb = client.post("/api/agent/heartbeat")
            interval = int(hb.get("heartbeat_interval", cfg.heartbeat_interval))
            for c in hb.get("commands", []):
                log.info("Command from console: %s", c["type"])
                ok, msg = True, "completed"
                try:
                    send_posture(client, cfg, full_scan=(c["type"] == "scan_now"))
                    next_posture = time.time() + cfg.posture_interval
                except ApiError:
                    raise
                except Exception as e:  # a failing collector must not kill the agent
                    ok, msg = False, f"{type(e).__name__}: {e}"[:500]
                    log.exception("Command failed")
                client.post(f"/api/agent/commands/{c['id']}/result", {"ok": ok, "message": msg})
            backoff = 0
        except ApiError as e:
            if e.status == 401:
                log.error("Server rejected this device (retired or token revoked). Stopping.")
                return 3
            backoff = min(300, max(15, backoff * 2))
            log.warning("Server error %s; retrying in %ss", e, backoff)
            time.sleep(backoff)
            continue
        except OSError as e:
            backoff = min(300, max(15, backoff * 2))
            log.warning("Cannot reach server (%s); retrying in %ss", e, backoff)
            time.sleep(backoff)
            continue
        if args.once:
            return 0
        time.sleep(interval)


def main() -> int:
    # Windows consoles and redirected output default to a legacy code page.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(prog="wikpoint-agent", description="WikPoint security posture agent")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("enroll", help="enroll this device with a one-time code from the console")
    e.add_argument("--server", required=True, help="e.g. https://wikpoint.example.com:8443")
    e.add_argument("--code", required=True, help="enrollment code from the console")
    e.add_argument("--ca-file", help="CA certificate to trust (for a server with a private certificate)")
    e.add_argument("--ca-fingerprint", help="SHA-256 fingerprint of the server's private CA, shown in the console")
    e.add_argument("--scan-path", action="append", default=[],
                   help="folder that 'Run full scan' checks for leaked keys (repeatable)")
    e.add_argument("--accept", action="store_true", help="accept the disclosure non-interactively (managed installs)")
    e.add_argument("--force", action="store_true", help="re-enroll even if already enrolled")

    r = sub.add_parser("run", help="report to the server (runs until stopped)")
    r.add_argument("--once", action="store_true", help="send one report and exit")
    r.add_argument("-v", "--verbose", action="store_true")

    sub.add_parser("collect", help="print the posture report locally without sending it")
    sub.add_parser("status", help="show enrollment and check the server connection")
    sub.add_parser("unenroll", help="remove local credentials and stop reporting")

    args = p.parse_args()
    handler = {"enroll": cmd_enroll, "run": cmd_run, "collect": cmd_collect,
               "status": cmd_status, "unenroll": cmd_unenroll}[args.cmd]
    try:
        return handler(args)
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
