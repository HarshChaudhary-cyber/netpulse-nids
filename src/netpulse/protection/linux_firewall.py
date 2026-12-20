"""Ubuntu/Linux UFW firewall integration for NetPulse (never enables or resets UFW)."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess

from netpulse.protection.models import FirewallBackendStatus
from netpulse.protection.policy import validate_direction, validate_ip_address

_SAFE_RULE_RE = re.compile(r"^[A-Za-z0-9_.-]{4,64}$")


def build_linux_rule_name(ip_address: str, direction: str) -> str:
    norm_ip, _ = validate_ip_address(ip_address)
    norm_dir = validate_direction(direction)
    digest = hashlib.sha256(f"{norm_ip}|{norm_dir}".encode("utf-8")).hexdigest()[:12]
    return f"NetPulse-{norm_dir}-{digest}"


def _validate_rule_name(rule_name: str) -> str:
    if not _SAFE_RULE_RE.match(rule_name) or not rule_name.startswith("NetPulse-"):
        raise ValueError(f"Invalid NetPulse rule identifier: {rule_name}")
    return rule_name


def _is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid() == 0) if callable(geteuid) else False


def _run_ufw(args: list[str], timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
    ufw_bin = shutil.which("ufw")
    if not ufw_bin:
        raise FileNotFoundError("ufw executable not found")
    return subprocess.run([ufw_bin, *args], capture_output=True, text=True, timeout=timeout)


def check_linux_firewall_backend() -> FirewallBackendStatus:
    """Detect whether Ubuntu UFW is installed, active, and modifiable."""
    if not shutil.which("ufw"):
        return FirewallBackendStatus(
            os_name="Linux",
            backend_name="ubuntu_ufw",
            available=False,
            enabled=False,
            permission_ok=_is_root(),
            status_label="UNAVAILABLE",
            detail="UFW is not installed on this system.",
            corrective_action="Install and enable UFW ('sudo apt install ufw && sudo ufw enable') to manage blocks from NetPulse.",
        )

    if not _is_root():
        return FirewallBackendStatus(
            os_name="Linux",
            backend_name="ubuntu_ufw",
            available=True,
            enabled=False,
            permission_ok=False,
            status_label="PERMISSION REQUIRED",
            detail="UFW is installed, but querying/modifying firewall rules requires root (sudo) privileges.",
            corrective_action="Run NetPulse with sudo when applying or checking UFW firewall blocks.",
        )

    try:
        proc = _run_ufw(["status"])
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        low = out.lower()
        if "status: active" in low:
            return FirewallBackendStatus(
                os_name="Linux",
                backend_name="ubuntu_ufw",
                available=True,
                enabled=True,
                permission_ok=True,
                status_label="READY",
                detail="UFW is active and ready for NetPulse-scoped rules.",
                corrective_action="Ready to create and remove NetPulse UFW rules.",
            )
        if "status: inactive" in low:
            return FirewallBackendStatus(
                os_name="Linux",
                backend_name="ubuntu_ufw",
                available=True,
                enabled=False,
                permission_ok=True,
                status_label="UNAVAILABLE",
                detail="UFW is installed but currently inactive. NetPulse will not silently enable or alter your firewall state.",
                corrective_action="Enable UFW manually ('sudo ufw enable') before using NetPulse firewall blocking.",
            )
        return FirewallBackendStatus(
            os_name="Linux",
            backend_name="ubuntu_ufw",
            available=False,
            enabled=False,
            permission_ok=True,
            status_label="UNAVAILABLE",
            detail=f"Unexpected UFW status output: {out.strip()}",
            corrective_action="Check 'sudo ufw status' in a terminal.",
        )
    except Exception as exc:
        return FirewallBackendStatus(
            os_name="Linux",
            backend_name="ubuntu_ufw",
            available=False,
            enabled=False,
            permission_ok=_is_root(),
            status_label="UNAVAILABLE",
            detail=f"UFW check failed: {exc}",
            corrective_action="Verify UFW installation.",
        )


def create_linux_block_rule(ip_address: str, direction: str = "inbound") -> tuple[bool, str, str]:
    """Insert a NetPulse-commented UFW deny rule and verify it in `ufw status numbered`."""
    norm_ip, _ = validate_ip_address(ip_address)
    norm_dir = validate_direction(direction)
    rule_name = _validate_rule_name(build_linux_rule_name(norm_ip, norm_dir))

    status = check_linux_firewall_backend()
    if not status.permission_ok:
        return False, rule_name, status.detail
    if not status.available or not status.enabled:
        return False, rule_name, status.detail

    if norm_dir == "outbound":
        cmd_args = ["insert", "1", "deny", "out", "to", norm_ip, "comment", rule_name]
    else:
        cmd_args = ["insert", "1", "deny", "from", norm_ip, "to", "any", "comment", rule_name]

    proc = _run_ufw(cmd_args)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        return False, rule_name, f"UFW rule creation failed: {err}"

    if verify_linux_rule_status(rule_name) != "active":
        return False, rule_name, f"UFW command ran, but rule '{rule_name}' could not be verified in 'ufw status numbered'."

    return True, rule_name, f"Verified active UFW rule '{rule_name}' blocking {norm_ip}."


def remove_linux_block_rule(rule_name: str) -> tuple[bool, str]:
    """Remove only UFW rules tagged with NetPulse's rule_name comment and verify removal."""
    _validate_rule_name(rule_name)
    if not _is_root():
        return False, "Root (sudo) permission is required to remove UFW rules."

    proc = _run_ufw(["status", "numbered"])
    if proc.returncode != 0:
        return False, f"Failed listing UFW rules: {(proc.stderr or proc.stdout).strip()}"

    rule_nums: list[int] = []
    for line in proc.stdout.splitlines():
        if rule_name in line:
            m = re.match(r"^\[\s*(\d+)\s*\]", line.strip())
            if m:
                rule_nums.append(int(m.group(1)))

    if not rule_nums:
        return True, f"Rule '{rule_name}' was not present in UFW."

    # Delete highest index first so lower numbers do not shift.
    for num in sorted(rule_nums, reverse=True):
        del_proc = _run_ufw(["--force", "delete", str(num)])
        if del_proc.returncode != 0:
            return False, f"Failed deleting UFW rule #{num}: {(del_proc.stderr or del_proc.stdout).strip()}"

    if verify_linux_rule_status(rule_name) != "missing_external":
        return False, f"Rule '{rule_name}' still appears in UFW after deletion."
    return True, f"Verified removal of UFW rule '{rule_name}'."


def verify_linux_rule_status(rule_name: str) -> str:
    """Verify whether a NetPulse-commented UFW rule is currently active."""
    _validate_rule_name(rule_name)
    try:
        proc = _run_ufw(["status", "numbered"])
        if proc.returncode != 0:
            return "error"
        return "active" if rule_name in proc.stdout else "missing_external"
    except Exception:
        return "error"
