"""Server-side posture rules: turn a device's posture report into findings and a risk score.

A check value of True means "secure", False means "insecure", None means the
agent couldn't determine it (for example, it lacked permission). Unknown is
reported as INFO so it's visible without raising false alarms.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITY_WEIGHT = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10, "LOW": 3, "INFO": 0}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    detail: str


@dataclass(frozen=True)
class CheckRule:
    rule_id: str
    check: str          # key in posture["checks"]
    severity: str       # severity when the check is False
    title: str
    remediation: str


CHECK_RULES = [
    CheckRule("WP-DEV-001", "disk_encryption", "HIGH", "Disk encryption is off",
              "Turn on BitLocker / FileVault / LUKS (Android: device encryption)."),
    CheckRule("WP-DEV-002", "firewall", "HIGH", "Firewall is off",
              "Enable the OS firewall for all network profiles."),
    CheckRule("WP-DEV-003", "antivirus", "HIGH", "Antivirus / real-time protection is off",
              "Enable Microsoft Defender real-time protection or your AV product."),
    CheckRule("WP-DEV-004", "screen_lock", "MEDIUM", "No screen lock configured",
              "Set a PIN, password or biometric lock."),
    CheckRule("WP-DEV-005", "os_supported", "HIGH", "Operating system is out of support",
              "Upgrade to a supported OS version that still receives security patches."),
    CheckRule("WP-DEV-006", "not_rooted", "CRITICAL", "Device is rooted / jailbroken",
              "Restore stock firmware; rooted devices bypass the OS security model."),
    CheckRule("WP-DEV-007", "unknown_sources_off", "MEDIUM", "Installs from unknown sources allowed",
              "Disable 'Install unknown apps' for all apps that don't need it."),
    CheckRule("WP-DEV-008", "developer_mode_off", "LOW", "Developer options / USB debugging enabled",
              "Turn off developer options and USB debugging when not in use."),
    CheckRule("WP-DEV-009", "auto_updates", "MEDIUM", "Automatic updates are off",
              "Enable automatic OS updates."),
    CheckRule("WP-DEV-010", "guest_account_off", "LOW", "Guest account is enabled",
              "Disable the guest account."),
    CheckRule("WP-DEV-011", "patch_recent", "MEDIUM", "Security patch level is older than 90 days",
              "Install the latest system / security update."),
]

# Threat signals derived from richer posture fields (not simple true/false checks).
PATCH_AGE_WARN = 30     # days since last OS/security update before we warn
PATCH_AGE_HIGH = 90
ADMIN_ACCOUNT_WARN = 3  # more local administrators than this is worth reviewing

RISKY_PORTS = {
    21: ("FTP", "HIGH"), 23: ("Telnet", "HIGH"), 445: ("SMB", "MEDIUM"),
    3389: ("RDP", "MEDIUM"), 5900: ("VNC", "HIGH"), 6379: ("Redis", "HIGH"),
    9200: ("Elasticsearch", "HIGH"), 11211: ("Memcached", "HIGH"),
    27017: ("MongoDB", "HIGH"), 2375: ("Docker API (unauthenticated)", "CRITICAL"),
}


def evaluate(posture: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    checks: dict[str, Any] = posture.get("checks", {}) or {}

    for rule in CHECK_RULES:
        if rule.check not in checks:
            continue  # not applicable to this platform
        value = checks[rule.check]
        if value is False:
            findings.append(Finding(rule.rule_id, rule.severity, rule.title, rule.remediation))
        elif value is None:
            findings.append(Finding(
                rule.rule_id + "-U", "INFO", f"Could not determine: {rule.check.replace('_', ' ')}",
                "The agent lacked permission or the OS didn't report it. Run the agent elevated to check.",
            ))

    for port in posture.get("listening_ports", []) or []:
        if not isinstance(port, int) or port not in RISKY_PORTS:
            continue
        service, severity = RISKY_PORTS[port]
        findings.append(Finding(
            f"WP-NET-{port}", severity, f"Risky service listening: {service} (port {port})",
            "Stop the service, bind it to localhost only, or firewall it off.",
        ))

    # Threat signal: how long since the OS was last patched.
    days = posture.get("days_since_patch")
    if isinstance(days, (int, float)) and days >= 0:
        days = int(days)
        if days >= PATCH_AGE_HIGH:
            findings.append(Finding(
                "WP-DEV-012", "HIGH", f"No OS updates in {days} days",
                "Install pending system / security updates; this device is missing recent patches."))
        elif days >= PATCH_AGE_WARN:
            findings.append(Finding(
                "WP-DEV-012", "MEDIUM", f"No OS updates in {days} days",
                "Install pending system / security updates."))

    # Threat signal: local administrator accounts (lateral-movement surface).
    admins = posture.get("admin_accounts")
    if isinstance(admins, list) and admins:
        names = ", ".join(str(a) for a in admins[:20])
        if len(admins) > ADMIN_ACCOUNT_WARN:
            findings.append(Finding(
                "WP-ACC-001", "MEDIUM", f"{len(admins)} local administrator accounts",
                f"Review and remove unneeded admins. Members: {names}."))
        else:
            findings.append(Finding(
                "WP-ACC-001-I", "INFO", f"{len(admins)} local administrator account(s)",
                f"Members: {names}."))

    for issue in posture.get("scan_findings", []) or []:
        # Findings from the on-device WikPoint scan engine, already classified by the agent.
        sev = str(issue.get("severity", "INFO")).upper()
        if sev not in SEVERITY_WEIGHT:
            sev = "INFO"
        rule_id = str(issue.get("rule_id", "WP-SCAN"))[:40]
        findings.append(Finding(rule_id, sev, str(issue.get("title", ""))[:200],
                                str(issue.get("detail", ""))[:500]))
    return findings


def risk_score(findings: list[Finding]) -> int:
    return min(100, sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings))


def compliance_score(posture: dict[str, Any]) -> int:
    """Percent of applicable security checks that pass (0–100).

    Only true/false checks count; checks the agent couldn't determine (None) and
    checks that don't apply to the platform are excluded, so the score reflects
    what is actually known. This maps cleanly to a CIS/ISO 27001 control pass rate.
    """
    checks: dict[str, Any] = posture.get("checks", {}) or {}
    known = [v for v in checks.values() if isinstance(v, bool)]
    if not known:
        return 0
    return round(100 * sum(1 for v in known if v) / len(known))
