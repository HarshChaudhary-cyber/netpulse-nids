"""Central protection manager coordinating policy checks, OS firewalls, and audit logs."""

from __future__ import annotations

from datetime import datetime, timezone
import platform
from typing import Optional
import uuid

from netpulse.explanations.engine import AlertExplanation
from netpulse.models import Alert
from netpulse.protection import linux_firewall, windows_firewall
from netpulse.protection.audit import ProtectionStore
from netpulse.protection.models import (
    BlockedRuleRecord,
    FirewallBackendStatus,
    PolicyDecision,
    ProtectionAuditEntry,
    ProtectionMode,
    ProtectionPolicyConfig,
    TrustedDeviceRecord,
)
from netpulse.protection.policy import (
    evaluate_auto_block_policy,
    evaluate_manual_block_policy,
    validate_ip_address,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ProtectionManager:
    """Safely manages NetPulse firewall blocks, allowlists, and audit history."""

    def __init__(
        self,
        store: Optional[ProtectionStore] = None,
        policy_cfg: Optional[ProtectionPolicyConfig] = None,
    ) -> None:
        self.store = store or ProtectionStore()
        self.policy_cfg = policy_cfg or ProtectionPolicyConfig()

    def set_mode(self, mode: ProtectionMode) -> None:
        if mode not in {"monitor_only", "ask_before_blocking", "automatic"}:
            raise ValueError(f"Invalid protection mode: {mode}")
        self.policy_cfg.mode = mode

    def check_backend(self) -> FirewallBackendStatus:
        os_name = platform.system()
        if os_name == "Windows":
            return windows_firewall.check_windows_firewall_backend()
        if os_name == "Linux":
            return linux_firewall.check_linux_firewall_backend()
        return FirewallBackendStatus(
            os_name=os_name,
            backend_name="unsupported",
            available=False,
            enabled=False,
            permission_ok=False,
            status_label="UNAVAILABLE",
            detail=f"Automatic firewall management is not supported on {os_name}.",
            corrective_action="Use your operating system firewall manually.",
        )

    def trusted_ips(self) -> set[str]:
        return {d.ip_address for d in self.store.list_trusted_devices()}

    def add_trusted_device(self, ip_address: str, label: str = "Trusted device", note: str = "") -> TrustedDeviceRecord:
        norm_ip, _ = validate_ip_address(ip_address)
        rec = TrustedDeviceRecord(
            ip_address=norm_ip,
            label=label.strip() or "Trusted device",
            added_at=_now_iso(),
            note=note.strip(),
        )
        self.store.upsert_trusted_device(rec)
        self.store.record_audit(
            ProtectionAuditEntry(
                audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                timestamp=_now_iso(),
                action="trust_add",
                ip_address=norm_ip,
                alert_id="",
                user_confirmed=True,
                backend="allowlist",
                rule_name="",
                result="success",
                error_detail=rec.label,
            )
        )
        return rec

    def remove_trusted_device(self, ip_address: str) -> None:
        norm_ip, _ = validate_ip_address(ip_address)
        self.store.remove_trusted_device(norm_ip)
        self.store.record_audit(
            ProtectionAuditEntry(
                audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                timestamp=_now_iso(),
                action="trust_remove",
                ip_address=norm_ip,
                alert_id="",
                user_confirmed=True,
                backend="allowlist",
                rule_name="",
                result="success",
            )
        )

    def preview_manual_block(
        self,
        ip_address: str,
        direction: str = "inbound",
        category: str = "manual",
        is_historical: bool = False,
        traffic_direction: str = "incoming",
    ) -> PolicyDecision:
        return evaluate_manual_block_policy(
            ip_str=ip_address,
            direction=direction,
            category=category,
            is_historical=is_historical,
            traffic_direction=traffic_direction,
            trusted_ips=self.trusted_ips(),
        )

    def block_ip(
        self,
        ip_address: str,
        alert_id: str = "",
        category: str = "manual",
        reason: str = "User-confirmed firewall block",
        direction: str = "inbound",
        is_historical: bool = False,
        traffic_direction: str = "incoming",
        user_confirmed: bool = False,
        is_auto: bool = False,
    ) -> tuple[bool, str, Optional[BlockedRuleRecord]]:
        """Apply a local firewall block after policy validation and confirmation checks."""
        backend_status = self.check_backend()
        action_name = "auto_block" if is_auto else "block"

        if not is_auto and not user_confirmed:
            msg = "Blocking requires explicit user confirmation."
            self.store.record_audit(
                ProtectionAuditEntry(
                    audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                    timestamp=_now_iso(),
                    action=action_name,
                    ip_address=ip_address,
                    alert_id=alert_id,
                    user_confirmed=False,
                    backend=backend_status.backend_name,
                    rule_name="",
                    result="blocked_by_policy",
                    error_detail=msg,
                )
            )
            return False, msg, None

        decision = evaluate_manual_block_policy(
            ip_str=ip_address,
            direction=direction,
            category=category,
            is_historical=is_historical,
            traffic_direction=traffic_direction,
            trusted_ips=self.trusted_ips(),
        )
        if not decision.allowed or decision.classification is None:
            self.store.record_audit(
                ProtectionAuditEntry(
                    audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                    timestamp=_now_iso(),
                    action=action_name,
                    ip_address=ip_address,
                    alert_id=alert_id,
                    user_confirmed=user_confirmed,
                    backend=backend_status.backend_name,
                    rule_name="",
                    result="blocked_by_policy",
                    error_detail=decision.reason,
                )
            )
            return False, decision.reason, None

        norm_ip = decision.classification.ip_address
        ip_ver = decision.classification.ip_version

        if not backend_status.available or (backend_status.os_name == "Linux" and not backend_status.enabled):
            self.store.record_audit(
                ProtectionAuditEntry(
                    audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                    timestamp=_now_iso(),
                    action=action_name,
                    ip_address=norm_ip,
                    alert_id=alert_id,
                    user_confirmed=user_confirmed,
                    backend=backend_status.backend_name,
                    rule_name="",
                    result="unavailable",
                    error_detail=backend_status.detail,
                )
            )
            return False, f"{backend_status.detail} {backend_status.corrective_action}", None

        if not backend_status.permission_ok:
            self.store.record_audit(
                ProtectionAuditEntry(
                    audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                    timestamp=_now_iso(),
                    action=action_name,
                    ip_address=norm_ip,
                    alert_id=alert_id,
                    user_confirmed=user_confirmed,
                    backend=backend_status.backend_name,
                    rule_name="",
                    result="denied",
                    error_detail=backend_status.detail,
                )
            )
            return False, f"{backend_status.detail} {backend_status.corrective_action}", None

        if backend_status.os_name == "Windows":
            ok, rule_name, msg = windows_firewall.create_windows_block_rule(
                norm_ip, direction=direction, description=reason
            )
        elif backend_status.os_name == "Linux":
            ok, rule_name, msg = linux_firewall.create_linux_block_rule(
                norm_ip, direction=direction
            )
        else:
            ok, rule_name, msg = False, "", f"Unsupported OS firewall: {backend_status.os_name}"

        if not ok:
            self.store.record_audit(
                ProtectionAuditEntry(
                    audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                    timestamp=_now_iso(),
                    action=action_name,
                    ip_address=norm_ip,
                    alert_id=alert_id,
                    user_confirmed=user_confirmed,
                    backend=backend_status.backend_name,
                    rule_name=rule_name,
                    result="failed",
                    error_detail=msg,
                )
            )
            return False, msg, None

        rule = BlockedRuleRecord(
            rule_id=f"nprule-{uuid.uuid4().hex[:10]}",
            rule_name=rule_name,
            ip_address=norm_ip,
            ip_version=ip_ver,
            direction=direction,
            scope="local_host_only",
            category=category,
            reason=reason,
            alert_id=alert_id,
            backend=backend_status.backend_name,
            created_at=_now_iso(),
            status="active",
            expires_at=None,
        )
        self.store.upsert_blocked_rule(rule)
        self.store.record_audit(
            ProtectionAuditEntry(
                audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                timestamp=rule.created_at,
                action=action_name,
                ip_address=norm_ip,
                alert_id=alert_id,
                user_confirmed=user_confirmed,
                backend=backend_status.backend_name,
                rule_name=rule_name,
                result="success",
            )
        )
        return True, msg, rule

    def unblock_rule(self, rule_id: str) -> tuple[bool, str]:
        """Remove a NetPulse-managed firewall rule and verify its removal."""
        rule = self.store.get_blocked_rule(rule_id)
        if rule is None:
            return False, f"Blocked rule '{rule_id}' not found."

        os_name = platform.system()
        if rule.backend == "windows_defender_netsecurity" or os_name == "Windows":
            ok, msg = windows_firewall.remove_windows_block_rule(rule.rule_name)
        elif rule.backend == "ubuntu_ufw" or os_name == "Linux":
            ok, msg = linux_firewall.remove_linux_block_rule(rule.rule_name)
        else:
            ok, msg = False, f"Unsupported firewall backend '{rule.backend}'."

        now = _now_iso()
        if ok:
            rule.status = "unblocked"
            rule.unblocked_at = now
            self.store.upsert_blocked_rule(rule)
            self.store.record_audit(
                ProtectionAuditEntry(
                    audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                    timestamp=now,
                    action="unblock",
                    ip_address=rule.ip_address,
                    alert_id=rule.alert_id,
                    user_confirmed=True,
                    backend=rule.backend,
                    rule_name=rule.rule_name,
                    result="success",
                    unblock_timestamp=now,
                )
            )
        else:
            self.store.record_audit(
                ProtectionAuditEntry(
                    audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                    timestamp=now,
                    action="unblock",
                    ip_address=rule.ip_address,
                    alert_id=rule.alert_id,
                    user_confirmed=True,
                    backend=rule.backend,
                    rule_name=rule.rule_name,
                    result="failed",
                    error_detail=msg,
                )
            )
        return ok, msg

    def refresh_rules_status(self) -> list[BlockedRuleRecord]:
        """Verify actual OS firewall state for all recorded NetPulse rules."""
        os_name = platform.system()
        rules = self.store.list_blocked_rules()
        for rule in rules:
            if rule.status in {"unblocked"}:
                continue
            if rule.backend == "windows_defender_netsecurity" and os_name == "Windows":
                real_status = windows_firewall.verify_windows_rule_status(rule.rule_name)
            elif rule.backend == "ubuntu_ufw" and os_name == "Linux":
                real_status = linux_firewall.verify_linux_rule_status(rule.rule_name)
            else:
                continue
            if real_status != "error" and real_status != rule.status:
                rule.status = real_status
                self.store.upsert_blocked_rule(rule)
        return self.store.list_blocked_rules()

    def process_alert_for_auto_protection(
        self,
        alert: Alert,
        explanation: AlertExplanation,
    ) -> tuple[bool, str, Optional[BlockedRuleRecord]]:
        """Evaluate and optionally apply automatic protection under strict safeguards."""
        if self.policy_cfg.mode != "automatic":
            return False, f"Mode is {self.policy_cfg.mode}", None

        decision = evaluate_auto_block_policy(
            alert=alert,
            explanation=explanation,
            policy_cfg=self.policy_cfg,
            trusted_ips=self.trusted_ips(),
        )
        if not decision.allowed:
            self.store.record_audit(
                ProtectionAuditEntry(
                    audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                    timestamp=_now_iso(),
                    action="auto_skip",
                    ip_address=alert.src_ip,
                    alert_id=alert.alert_id,
                    user_confirmed=False,
                    backend="policy",
                    rule_name="",
                    result="blocked_by_policy",
                    error_detail=decision.reason,
                )
            )
            return False, decision.reason, None

        return self.block_ip(
            ip_address=alert.src_ip,
            alert_id=alert.alert_id,
            category=alert.category,
            reason=f"Auto-protection: {explanation.friendly_category}",
            direction="inbound",
            is_historical=explanation.is_historical,
            traffic_direction=explanation.traffic_direction,
            user_confirmed=False,
            is_auto=True,
        )
