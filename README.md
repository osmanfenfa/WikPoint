# WikPoint

Security posture monitoring for devices you own or manage. Install a small agent on
each phone or computer. It reports the device's security settings to your server,
and you watch the whole fleet from a web console.

```
 Agents (Android APK, Windows, macOS, Linux) ──HTTPS──► Server (FastAPI + SQLite) ◄──HTTPS── Console (browser)
   collect security settings                             enrollment, rules, alerts           fleet, findings, commands
```

**What the agent reports:** disk encryption, firewall, antivirus, screen lock, OS
support and patch level, root or developer mode, automatic updates, network ports open
to other machines and, on request, leaked keys in folders you choose.

**What it never collects:** messages, files, photos, contacts, browsing,
keystrokes, screenshots, passwords or location.

**Consent is built in.** Every enrollment shows the device user what is collected
and needs them to agree. A notification or log shows that monitoring is active, and
the user can stop it at any time. Only enroll devices you own or manage, with the
user's knowledge.

---

## 1. Run the server

PowerShell, from the project folder:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r server/requirements.txt

cd server
..\.venv\Scripts\python -m wikpoint_server hash-password     # choose an admin password (12+ chars)
$env:WIKPOINT_ADMIN_PASSWORD_HASH = 'scrypt$...'             # the full line it printed, in single quotes
..\.venv\Scripts\python -m wikpoint_server serve --port 8443
```

Open **http://127.0.0.1:8443** and sign in. This mode is for this PC only.
(macOS/Linux: `export WIKPOINT_ADMIN_PASSWORD_HASH='scrypt$...'`)

### Let phones and other PCs connect (HTTPS on your network)

Devices on the same Wi-Fi/hotspot reach the server at this PC's network address.
The server refuses to listen on the network without HTTPS, so create a private
certificate authority (CA) first. You only do this once:

```powershell
cd server
..\.venv\Scripts\python -m wikpoint_server make-certs     # detects this PC's IP; or --host 192.168.1.20
```

This writes `server/certs/` (keep `ca.key` secret) and copies `ca.crt` into the
Android project, so the APK trusts your server. If the PC's IP changes later, run
`make-certs` again: it keeps the same CA and only reissues the server certificate, so
enrolled devices keep working without rebuilding or re-enrolling.

Allow other devices on your local network through the Windows Firewall (PowerShell **as administrator**, once):

```powershell
New-NetFirewallRule -DisplayName "WikPoint server" -Direction Inbound -Protocol TCP -LocalPort 8443 -RemoteAddress LocalSubnet -Action Allow
```

Start the server on the network:

```powershell
..\.venv\Scripts\python -m wikpoint_server serve --host 0.0.0.0 --certs certs
```

It prints the console address, e.g. `https://10.91.132.183:8443`. Your browser warns
about the private certificate the first time; that's expected. To remove the warning,
double-click `certs\ca.crt` → Install Certificate → Current User → "Trusted Root
Certification Authorities".

Data is stored in `wikpoint.db` (set `WIKPOINT_DB` to change the location). For a public
server with a real domain, use a Let's Encrypt certificate with `--ssl-certfile` / `--ssl-keyfile` instead.

### Connect devices over the internet (Cloudflare Tunnel)

To monitor devices on **any** network (mobile data, another office, home Wi-Fi) without
port-forwarding or a public IP, put the server behind a Cloudflare Tunnel. Cloudflare
provides the public HTTPS address and a real certificate, so devices need no private CA.

Two terminals:

```powershell
# Terminal 1 — server on localhost only; the tunnel adds HTTPS in front of it
cd server
..\.venv\Scripts\python -m wikpoint_server serve --host 127.0.0.1 --port 8443

# Terminal 2 — the tunnel (downloads cloudflared on first run)
cd server
.\tunnel.ps1
```

`tunnel.ps1` prints a public URL like `https://brave-sky-1234.trycloudflare.com`. Open it
for the console, and use it as the `--server` value when enrolling. **Do not** pass
`--ca-fingerprint` with a tunnel — devices validate Cloudflare's real certificate with
their built-in trust store, so this also works on a phone with no extra setup.

The quick-tunnel URL changes each run. For a permanent address, create a *named* tunnel on
a free Cloudflare account pointed at a domain you control (`cloudflared tunnel create` →
route a hostname → `cloudflared tunnel run`); see Cloudflare's docs.

### Alerts by email (optional)

The server raises alerts when a device turns critical or stops reporting (see
[Monitor](#4-monitor)). To also receive them by email, set these before starting the
server (leave them unset to keep alerts in-console only):

```powershell
$env:WIKPOINT_SMTP_HOST = "smtp.gmail.com"      # 587 (STARTTLS) by default, or 465 for SSL
$env:WIKPOINT_SMTP_PORT = "587"
$env:WIKPOINT_SMTP_USER = "you@example.com"
$env:WIKPOINT_SMTP_PASSWORD = "an app password"  # never your main password
$env:WIKPOINT_ALERT_TO = "you@example.com"        # comma-separate several recipients
```

A device that misses its check-in for `WIKPOINT_OFFLINE_AFTER` seconds (default 300) is
flagged as "stopped reporting". Lower it (e.g. `$env:WIKPOINT_OFFLINE_AFTER = "120"`) to
demonstrate tamper detection quickly.

## 2. Enroll a computer (Windows, macOS, Linux)

In the console, click **Enroll a device**, give it a label and copy the one-time code.
Then, on the computer (Python 3.10+, no extra packages needed):

**Windows (installs and starts at every logon):**
```powershell
cd agent
.\packaging\install-windows.ps1 -Server https://YOUR-SERVER:8443 -Code ABCD-EFGH-JKLM
```

**Any OS, manually:** copy the `agent` folder to the computer (USB stick, share), then
paste the command the console shows. It looks like:
```bash
cd agent
python -m wikpoint_agent enroll --server https://10.91.132.183:8443 --code ABCD-EFGH-JKLM --ca-fingerprint 3D:2E:...
python -m wikpoint_agent run            # keep running; see packaging/ for a Linux systemd unit
```
`--ca-fingerprint` lets the agent download your server's CA and accept it only if it
matches exactly. Add `--scan-path C:\Users\me\Projects` (repeatable) to choose folders
that **Run full scan** checks for leaked keys.

Other agent commands: `collect` (prints exactly what would be sent, without sending it),
`status`, `unenroll`. Run it as administrator to include BitLocker status.

## 3. Build and install the Android APK

The Android agent is in [android/](android/). First run `make-certs` (section 1) so the
app trusts your server's CA; it copies `ca.crt` into the app.

**From VS Code (or any PowerShell), no Android Studio needed:**

```powershell
cd android
.\setup-build-tools.ps1      # once: JDK 21, Android SDK, Gradle into %LOCALAPPDATA%\WikPointBuild
.\build-apk.ps1              # debug APK -> app\build\outputs\apk\debug\app-debug.apk
.\build-apk.ps1 -Install     # build and install on a USB-connected phone (USB debugging on)
.\build-apk.ps1 -Release     # release APK (signed when the WIKPOINT_KEY* variables are set)
```

The first build downloads about 300 MB of dependencies; later builds are offline and fast.
If you rerun `make-certs` with a new IP, the CA stays the same, so the APK does not need
rebuilding.

**Or with Android Studio:**

1. Android Studio → **Open** → select the `android` folder. Let it sync (if asked, let
   it create the Gradle wrapper and update plugin versions).
2. **Build → Build App Bundle(s) / APK(s) → Build APK(s)**. The debug APK is in
   `android/app/build/outputs/apk/debug/app-debug.apk`.
3. For a release APK, create a keystore once (**Build → Generate Signed Bundle / APK**),
   then build with the environment variables `WIKPOINT_KEYSTORE`,
   `WIKPOINT_KEYSTORE_PASSWORD`, `WIKPOINT_KEY_ALIAS`, `WIKPOINT_KEY_PASSWORD` set. Keep the
   keystore out of the repo: every update must be signed with the same key.

**Install on a phone**, pick one:

- **USB:** enable USB debugging on the phone, then `adb install app-debug.apk`.
- **Download (sideload):** put the APK on your server or a file share, open the link on the
  phone, allow "Install unknown apps" for the browser when asked, and install. Turn that
  setting off afterwards.
- **Company phones:** upload the signed APK to your MDM (Microsoft Intune, Google
  Workspace, etc.) as a managed app, or publish it to a private Google Play track.

Open **WikPoint Agent**, enter the server URL and code, tick the consent box, and tap
**Enroll**. The phone shows up in the console within a minute and reports every 15 minutes.
On the Android emulator, the server on your PC is `http://10.0.2.2:8443`.

## 4. Monitor

The console shows:

- **Fleet:** every device, online/offline, a **compliance score** (percent of security
  checks passing), a risk score from 0 to 100 and the number of open findings. It refreshes
  every 10 seconds. The tiles across the top show fleet size, how many are online, average
  fleet compliance, open alerts, and total critical/high findings.
- **Device details:** posture checks, a **compliance trend** over recent reports, open and
  resolved findings, open ports, and buttons for **Run full scan**, **Refresh posture** and
  **Retire**. Computers run commands within about a minute; phones at their next 15-minute report.
- **Alerts:** point-in-time events that need attention — a device that just turned
  critical/high, or one that stopped reporting. Acknowledge them individually or all at once.
- **Audit log:** every sign-in, enrollment, command and acknowledgement, with who did it.
- **Export report:** downloads a CSV of every device's compliance, risk and open-finding
  count — a snapshot you can attach to a report or map to CIS / ISO 27001 controls.

A finding resolves on its own once the device reports the problem fixed. A retired
device's token stops working right away.

**What's monitored, beyond the on/off security checks:**

- **Patch age** — days since the last OS/security update (warns at 30 days, high at 90).
- **Local administrator accounts** — lists them and flags when there are more than three,
  a common lateral-movement risk.
- **Risky listening ports** — services reachable from the network (RDP, SMB, databases, …).
- **Tamper / outage detection** — an alert when an enrolled agent goes silent, which covers
  the agent being stopped, removed, or the device going offline.

These read device security *settings and state* only. WikPoint does not, and will not,
capture keystrokes, screen contents, messages, or browsing — it is a posture monitor, not
surveillance, and enrollment requires the device user's consent.

## Security design

- One-time enrollment codes (single use, expiring, throttled). Each device gets its own
  random 256-bit token, and the server stores only hashes of codes and tokens.
- The admin password is hashed with scrypt. Repeated failed sign-ins are blocked for a while.
  Every admin action is in the audit log.
- Agents only connect over HTTPS (TLS 1.2+); plain HTTP is allowed only for localhost testing.
- The console sends a strict Content-Security-Policy and frame/sniffing protections, and
  device-supplied text is never rendered as HTML.
- Agents run fixed commands with no shell, and secrets found by scans are masked before
  they leave the device.
- Alerts can be emailed over authenticated STARTTLS/SSL; SMTP credentials live only in
  environment variables, never in the database, and a mail failure never affects monitoring.
- Over a Cloudflare Tunnel the server listens only on localhost; Cloudflare terminates a
  real TLS certificate, so no device needs the private CA.

## Tests

```bash
pip install pytest httpx
python -m pytest server/tests agent/tests
```

## Project layout

```
server/   FastAPI server, posture rules, web console (server/wikpoint_server/static)
agent/    Desktop agent (pure Python standard library) + install scripts
android/  Android agent (Kotlin, WorkManager)
WikPoint.py   the original standalone terminal scanner (URL, password, code, ports, files)
docs/DESIGN.md  design notes for the scanner engine
```

## Roadmap

- Mutual TLS (client certificates per device) on top of the token
- Postgres and a message queue for large fleets
- Email, Slack or webhook alerts when a device crosses a risk threshold
- Signed Windows MSI and macOS PKG installers
- Android Enterprise (device owner) mode for company-owned phones
