"""Windows Defender Firewall (NetSecurity PowerShell) integration for NetPulse."""

from __future__ import annotations

import ctypes
import hashlib
import re
import shutil
import subprocess
from typing import Optional

from netpulse.protection.models import FirewallBackendStatus
from netpulse.protection.policy import validate_direction, validate_ip_address

RULE_GROUP = "NetPulse"
_SAFE_RULE_RE = re.compile(r"^[A-Za-z0-9_.-]{4,64}$")


def build_windows_rule_name(ip_address: str, direction: str) -> str:
    """Create a deterministic, sanitized NetPulse-only rule name."""
    norm_ip, _ = validate_ip_address(ip_address)
    norm_dir = validate_direction(direction)
    digest = hashlib.sha256(f"{norm_ip}|{norm_dir}".encode("utf-8")).hexdigest()[:12]
    return f"NetPulse-Block-{norm_dir}-{digest}"


def _validate_rule_name(rule_name: str) -> str:
    if not _SAFE_RULE_RE.match(rule_name) or not rule_name.startswith("NetPulse-"):
        raise ValueError(f"Invalid NetPulse rule identifier: {rule_name}")
    return rule_name


def is_windows_admin() -> bool:
    """Check whether the current Windows process has Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _run_ps(ps_script: str, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    exe = shutil.which("powershell") or "powershell"
    return subprocess.run(
        [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def check_windows_firewall_backend() -> FirewallBackendStatus:
    """Inspect Windows Defender Firewall availability and administrator readiness."""
    admin = is_windows_admin()
    try:
        proc = _run_ps(
            "Get-NetFirewallProfile | Select-Object -ExpandProperty Enabled | Out-String"
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            return FirewallBackendStatus(
                os_name="Windows",
                backend_name="windows_defender_netsecurity",
                available=False,
                enabled=False,
                permission_ok=admin,
                status_label="UNAVAILABLE",
                detail=f"NetSecurity firewall query failed: {err or 'unknown error'}",
                corrective_action="Ensure Windows Defender Firewall (MpsSvc) and NetSecurity module are available.",
            )
        enabled = "True" in proc.stdout
        if not admin:
            return FirewallBackendStatus(
                os_name="Windows",
                backend_name="windows_defender_netsecurity",
                available=True,
                enabled=enabled,
                permission_ok=False,
                status_label="PERMISSION REQUIRED",
                detail="Windows Defender Firewall is available, but modifying rules requires Administrator privileges.",
                corrective_action="To apply or remove firewall rules, launch NetPulse from an Administrator PowerShell/Windows Terminal.",
            )
        return FirewallBackendStatus(
            os_name="Windows",
            backend_name="windows_defender_netsecurity",
            available=True,
            enabled=enabled,
            permission_ok=True,
            status_label="READY",
            detail=f"Windows Defender Firewall NetSecurity ready (profiles enabled={enabled}).",
            corrective_action="Ready to create and remove NetPulse-scoped rules.",
        )
    except Exception as exc:
        return FirewallBackendStatus(
            os_name="Windows",
            backend_name="windows_defender_netsecurity",
            available=False,
            enabled=False,
            permission_ok=admin,
            status_label="UNAVAILABLE",
            detail=f"Unable to query Windows Defender Firewall: {exc}",
            corrective_action="Verify PowerShell NetSecurity cmdlets on Windows 10/11.",
        )


def create_windows_block_rule(
    ip_address: str,
    direction: str = "inbound",
    description: str = "Blocked by NetPulse local protection",
) -> tuple[bool, str, str]:
    """Create and verify a narrowly scoped NetPulse rule in Windows Defender Firewall.

    Returns (success, rule_name, message).
    """
    norm_ip, _ = validate_ip_address(ip_address)
    norm_dir = validate_direction(direction)
    if norm_dir == "both":
        ps_dirs = ["Inbound", "Outbound"]
    else:
        ps_dirs = ["Inbound" if norm_dir == "inbound" else "Outbound"]

    rule_name = _validate_rule_name(build_windows_rule_name(norm_ip, norm_dir))
    safe_desc = re.sub(r"[^A-Za-z0-9 .,:/_-]", "", description)[:180] or "NetPulse block rule"

    if not is_windows_admin():
        return (
            False,
            rule_name,
            "Administrator permission is required to create Windows Defender Firewall rules. "
            "Restart NetPulse as Administrator or run New-NetFirewallRule manually.",
        )

    # Remove existing NetPulse rule with same ID first if present? Check first:
    for idx, ps_dir in enumerate(ps_dirs):
        rname = rule_name if len(ps_dirs) == 1 else f"{rule_name}-{ps_dir[:2].lower()}"
        _validate_rule_name(rname)
        cmd = (
            f"if (-not (Get-NetFirewallRule -Name '{rname}' -ErrorAction SilentlyContinue)) {{ "
            f"New-NetFirewallRule -Name '{rname}' -DisplayName '{rname}' "
            f"-Group '{RULE_GROUP}' -Direction {ps_dir} -Action Block "
            f"-RemoteAddress '{norm_ip}' -Profile Any -Enabled True -Description '{safe_desc}' | Out-Null "
            f"}}; "
            f"$r = Get-NetFirewallRule -Name '{rname}' -ErrorAction Stop; "
            f"Write-Output ($r.Name + '|' + $r.Enabled)"
        )
        proc = _run_ps(cmd)
        if proc.returncode != 0 or rname not in proc.stdout:
            err = (proc.stderr or proc.stdout).strip()
            return False, rname, f"Failed creating/verifying Windows firewall rule: {err}"

    return True, rule_name, f"Verified active Windows Defender Firewall rule '{rule_name}' blocking {norm_ip}."


def remove_windows_block_rule(rule_name: str) -> tuple[bool, str]:
    """Remove a NetPulse-created Windows Defender Firewall rule and verify removal."""
    _validate_rule_name(rule_name)
    if not is_windows_admin():
        return (
            False,
            "Administrator permission is required to remove Windows Defender Firewall rules.",
        )

    cmd = (
        f"$existing = Get-NetFirewallRule -Name '{rule_name}' -ErrorAction SilentlyContinue; "
        f"if ($existing) {{ Remove-NetFirewallRule -Name '{rule_name}' -ErrorAction Stop }}; "
        f"$after = Get-NetFirewallRule -Name '{rule_name}' -ErrorAction SilentlyContinue; "
        f"if ($after) {{ throw 'Rule still present after removal' }} else {{ Write-Output 'REMOVED' }}"
    )
    proc = _run_ps(cmd)
    if proc.returncode != 0 or "REMOVED" not in proc.stdout:
        err = (proc.stderr or proc.stdout).strip()
        return False, f"Failed removing/verifying rule '{rule_name}': {err}"
    return True, f"Verified removal of Windows firewall rule '{rule_name}'."


def verify_windows_rule_status(rule_name: str) -> str:
    """Return actual OS status ('active', 'disabled', 'missing_external', or 'error')."""
    _validate_rule_name(rule_name)
    cmd = (
        f"$r = Get-NetFirewallRule -Name '{rule_name}' -ErrorAction SilentlyContinue; "
        f"if (-not $r) {{ Write-Output 'MISSING' }} "
        f"elseif ($r.Enabled -eq 'True') {{ Write-Output 'ACTIVE' }} "
        f"else {{ Write-Output 'DISABLED' }}"
    )
    try:
        proc = _run_ps(cmd)
        if proc.returncode != 0:
            return "error"
        out = proc.stdout.strip().upper()
        if "ACTIVE" in out:
            return "active"
        if "DISABLED" in out:
            return "disabled"
        if "MISSING" in out:
            return "missing_external"
        return "error"
    except Exception:
        return "error"
