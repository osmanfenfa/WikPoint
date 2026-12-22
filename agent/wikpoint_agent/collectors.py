"""Security posture collectors for Windows, macOS and Linux.

Each check returns True (secure), False (insecure) or None (couldn't tell).
A check that doesn't apply to a platform is left out entirely.
Commands run without a shell, with fixed arguments and a timeout.
"""
from __future__ import annotations

import platform
import re
import socket
import subprocess
import sys
import time
from typing import Any

from . import __version__

# Oldest builds that still get security updates. Review every release cycle.
MIN_WINDOWS_BUILD = 26100      # Windows 11 24H2
MIN_MACOS_MAJOR = 15           # macOS Sequoia

_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0   # CREATE_NO_WINDOW


def run(args: list[str], timeout: float = 20) -> str | None:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                              shell=False, creationflags=_NO_WINDOW, errors="replace")
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else (proc.stdout or None)


def powershell(command: str) -> str | None:
    return run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command])


def platform_name() -> str:
    return {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")


def os_version() -> str:
    if sys.platform == "win32":
        v = sys.getwindowsversion()  # type: ignore[attr-defined]
        name = "Windows 11" if v.build >= 22000 else f"Windows {platform.release()}"
        return f"{name} (build {v.build})"
    if sys.platform == "darwin":
        return f"macOS {platform.mac_ver()[0]}"
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return f"Linux {platform.release()}"


def device_info() -> dict[str, str]:
    return {
        "hostname": socket.gethostname()[:255] or "unknown",
        "platform": platform_name(),
        "os_version": os_version()[:200],
        "agent_version": __version__,
    }


# ------------------------------------------------------------------ Windows

def _win_firewall() -> bool | None:
    out = run(["netsh", "advfirewall", "show", "allprofiles", "state"])
    if not out:
        return None
    states = re.findall(r"^State\s+(ON|OFF)", out, re.M | re.I)
    if not states:
        return None
    return all(s.upper() == "ON" for s in states)


def _win_antivirus() -> bool | None:
    out = powershell("(Get-MpComputerStatus).RealTimeProtectionEnabled")
    if out is None:
        return None
    out = out.strip().lower()
    return True if out == "true" else False if out == "false" else None


def _win_disk_encryption() -> bool | None:
    out = run(["manage-bde", "-status", "C:"])
    if out and "Protection Status" in out:
        return "Protection On" in out
    # Works without admin rights: shell property for the system drive.
    out = powershell("(New-Object -ComObject Shell.Application).NameSpace('C:').Self"
                     ".ExtendedProperty('System.Volume.BitLockerProtection')")
    value = (out or "").strip()
    if value in ("1", "3", "5"):
        return True
    if value == "2":
        return False
    return None


def _win_auto_updates() -> bool | None:
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                             r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU")
        value, _ = winreg.QueryValueEx(key, "NoAutoUpdate")
        return value != 1
    except FileNotFoundError:
        return True     # no policy override: Windows Update runs automatically
    except OSError:
        return None


def _win_guest_off() -> bool | None:
    out = run(["net", "user", "guest"])
    if not out:
        return None
    m = re.search(r"Account active\s+(Yes|No)", out, re.I)
    return None if not m else m.group(1).lower() == "no"


def _win_admin_accounts() -> list[str] | None:
    """Local Administrators group members (lateral-movement surface)."""
    out = powershell(
        "Get-LocalGroupMember -Group Administrators | "
        "ForEach-Object { $_.Name } | Out-String"
    )
    if out is None:
        out = run(["net", "localgroup", "administrators"])
        if not out:
            return None
        names = []
        started = False
        for line in out.splitlines():
            if line.startswith("---"):
                started = True
                continue
            s = line.strip()
            if not started or not s or s.lower().startswith("the command completed"):
                continue
            names.append(s)
        return names or None
    names = [line.strip().split("\\")[-1] for line in out.splitlines() if line.strip()]
    return names or None


def _win_days_since_patch() -> int | None:
    out = powershell(
        "(Get-HotFix | Sort-Object InstalledOn -Descending | "
        "Select-Object -First 1).InstalledOn.ToString('yyyy-MM-dd')"
    )
    return _days_since(out)


def _days_since(date_str: str | None) -> int | None:
    s = (date_str or "").strip()[:10]
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", s)
    if not m:
        return None
    try:
        then = time.mktime((int(m.group(1)), int(m.group(2)), int(m.group(3)), 12, 0, 0, 0, 0, -1))
    except (ValueError, OverflowError):
        return None
    return max(0, int((time.time() - then) / 86400))


def windows_checks() -> dict[str, bool | None]:
    build = sys.getwindowsversion().build  # type: ignore[attr-defined]
    return {
        "disk_encryption": _win_disk_encryption(),
        "firewall": _win_firewall(),
        "antivirus": _win_antivirus(),
        "os_supported": build >= MIN_WINDOWS_BUILD,
        "auto_updates": _win_auto_updates(),
        "guest_account_off": _win_guest_off(),
    }


# ------------------------------------------------------------------ macOS

def _macos_admin_accounts() -> list[str] | None:
    out = run(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"])
    if not out:
        return None
    names = out.replace("GroupMembership:", "").split()
    return [n for n in names if n != "root"] or None


def _unix_admin_accounts() -> list[str] | None:
    names: list[str] = []
    for group in ("sudo", "wheel"):
        out = run(["getent", "group", group])
        if out and ":" in out:
            members = out.rstrip().rsplit(":", 1)[-1]
            names += [m for m in members.split(",") if m]
    return sorted(set(names)) or None


def macos_checks() -> dict[str, bool | None]:
    fv = run(["fdesetup", "status"])
    fw = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    gk = run(["spctl", "--status"])
    au = run(["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate",
              "AutomaticallyInstallMacOSUpdates"])
    try:
        major = int(platform.mac_ver()[0].split(".")[0])
    except ValueError:
        major = 0
    return {
        "disk_encryption": None if fv is None else "FileVault is On" in fv,
        "firewall": None if fw is None else "enabled" in fw.lower(),
        "unknown_sources_off": None if gk is None else "enabled" in gk.lower(),
        "os_supported": major >= MIN_MACOS_MAJOR if major else None,
        "auto_updates": None if au is None else au.strip() == "1",
    }


# ------------------------------------------------------------------ Linux

def _linux_firewall() -> bool | None:
    ufw = run(["ufw", "status"])
    if ufw and "Status:" in ufw:
        return "Status: active" in ufw
    fwd = run(["firewall-cmd", "--state"])
    if fwd is not None:
        return fwd.strip() == "running"
    return None


def linux_checks() -> dict[str, bool | None]:
    lsblk = run(["lsblk", "-rno", "TYPE"])
    checks: dict[str, bool | None] = {
        "disk_encryption": None if lsblk is None else "crypt" in lsblk.split(),
        "firewall": _linux_firewall(),
    }
    try:
        with open("/etc/apt/apt.conf.d/20auto-upgrades", encoding="utf-8") as f:
            checks["auto_updates"] = bool(re.search(r'Unattended-Upgrade\s+"1"', f.read()))
    except OSError:
        pass
    return checks


# ------------------------------------------------------------------ network

def listening_ports() -> list[int]:
    """TCP ports listening on a non-loopback address (reachable from the network)."""
    if sys.platform == "win32":
        out = run(["netstat", "-an", "-p", "TCP"])
        marker = "LISTENING"
    elif sys.platform == "darwin":
        out = run(["netstat", "-an", "-p", "tcp"])
        marker = "LISTEN"
    else:
        out = run(["ss", "-ltnH"]) or run(["netstat", "-ltn"])
        marker = "LISTEN"
    if not out:
        return []
    ports: set[int] = set()
    for line in out.splitlines():
        if marker not in line:
            continue
        parts = line.split()
        local = next((p for p in parts if re.search(r"[:.]\d{1,5}$", p)), None)
        if not local:
            continue
        addr, _, port = local.rpartition(":") if ":" in local else local.rpartition(".")
        addr = addr.strip("[]")
        if addr.startswith("127.") or addr in ("::1", "localhost") or addr.endswith("%lo0"):
            continue
        if port.isdigit():
            ports.add(int(port))
    return sorted(ports)


# ------------------------------------------------------------------ main

def collect_posture(extra_findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    admin_accounts: list[str] | None = None
    days_since_patch: int | None = None
    if sys.platform == "win32":
        checks = windows_checks()
        admin_accounts = _win_admin_accounts()
        days_since_patch = _win_days_since_patch()
    elif sys.platform == "darwin":
        checks = macos_checks()
        admin_accounts = _macos_admin_accounts()
    else:
        checks = linux_checks()
        admin_accounts = _unix_admin_accounts()
    posture: dict[str, Any] = {
        "device": device_info(),
        "checks": checks,
        "listening_ports": listening_ports(),
        "scan_findings": extra_findings or [],
        "collected_at": time.time(),
    }
    if admin_accounts is not None:
        posture["admin_accounts"] = admin_accounts
    if days_since_patch is not None:
        posture["days_since_patch"] = days_since_patch
    return posture
