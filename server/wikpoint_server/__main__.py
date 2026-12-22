"""python -m wikpoint_server  [serve | make-certs | hash-password]"""
from __future__ import annotations

import argparse
import getpass
import os
import shutil
import socket
import sys
from pathlib import Path

ANDROID_CA = Path(__file__).resolve().parents[2] / "android" / "app" / "src" / "main" / "res" / "raw" / "wikpoint_ca.crt"


def lan_ip() -> str | None:
    """This machine's address on the local network (no packet is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))   # TEST-NET address; connect() on UDP only picks a route
            return s.getsockname()[0]
    except OSError:
        return None


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(prog="wikpoint_server")
    sub = parser.add_subparsers(dest="cmd", required=True)

    serve = sub.add_parser("serve", help="run the server")
    serve.add_argument("--host", default="127.0.0.1",
                       help="address to listen on (0.0.0.0 = all networks). Default: this PC only")
    serve.add_argument("--port", type=int, default=8443)
    serve.add_argument("--certs", metavar="DIR",
                       help="folder from make-certs: uses server.crt/server.key and serves ca.crt to agents")
    serve.add_argument("--ssl-certfile", help="TLS certificate chain (PEM)")
    serve.add_argument("--ssl-keyfile", help="TLS private key (PEM)")

    mc = sub.add_parser("make-certs", help="create a private CA and server certificate for a local network")
    mc.add_argument("--host", action="append", default=[],
                    help="IP or hostname devices will use to reach the server (repeatable). Default: this PC's LAN IP")
    mc.add_argument("--out", default="certs", help="output folder (default: ./certs)")
    mc.add_argument("--no-android", action="store_true",
                    help="don't copy ca.crt into the Android project")

    sub.add_parser("hash-password", help="hash an admin password for WIKPOINT_ADMIN_PASSWORD_HASH")
    args = parser.parse_args()

    if args.cmd == "hash-password":
        from .security import hash_password
        pw = getpass.getpass("Admin password: ")
        if len(pw) < 12:
            print("Use at least 12 characters.", file=sys.stderr)
            return 2
        if pw != getpass.getpass("Repeat: "):
            print("Passwords don't match.", file=sys.stderr)
            return 2
        print(hash_password(pw))
        return 0

    if args.cmd == "make-certs":
        from .certs import make_certs
        hosts = args.host or [ip for ip in [lan_ip()] if ip]
        if not hosts:
            print("Couldn't detect this PC's network address; pass --host <IP>.", file=sys.stderr)
            return 2
        info = make_certs(hosts, args.out)
        print(f"Certificates written to {info['dir']}")
        print(f"  {'Created a new CA' if info['ca_new'] == 'yes' else 'Reused the existing CA'}")
        print(f"  Server certificate valid for: {info['hosts']}")
        print(f"  CA fingerprint (SHA-256): {info['ca_fingerprint']}")
        print("  Keep ca.key secret. Never copy it to devices.")
        if not args.no_android and ANDROID_CA.parent.parent.exists():
            ANDROID_CA.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(Path(args.out) / "ca.crt", ANDROID_CA)
            print(f"  Copied ca.crt into the Android app ({ANDROID_CA}). Rebuild the APK if the CA is new.")
        return 0

    certfile, keyfile = args.ssl_certfile, args.ssl_keyfile
    if args.certs:
        d = Path(args.certs)
        certfile, keyfile = str(d / "server.crt"), str(d / "server.key")
        for f in (certfile, keyfile, d / "ca.crt"):
            if not Path(f).exists():
                print(f"Missing {f}. Run: python -m wikpoint_server make-certs", file=sys.stderr)
                return 2
        os.environ["WIKPOINT_CA_CERT"] = str(d / "ca.crt")

    local = args.host in ("127.0.0.1", "localhost", "::1")
    if not local and not (certfile and keyfile):
        print("Refusing to listen on a network address without TLS. "
              "Run make-certs, then pass --certs certs.", file=sys.stderr)
        return 2

    import uvicorn
    from .app import create_app
    app = create_app()
    scheme = "https" if certfile else "http"
    shown = (lan_ip() or args.host) if args.host in ("0.0.0.0", "::") else args.host
    print(f"WikPoint console: {scheme}://{shown}:{args.port}")
    uvicorn.run(app, host=args.host, port=args.port, ssl_certfile=certfile, ssl_keyfile=keyfile,
                proxy_headers=False, server_header=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
