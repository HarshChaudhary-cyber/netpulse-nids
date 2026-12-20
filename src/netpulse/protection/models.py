"""Typed data models for firewall protection, policies, allowlists, and audits."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Optional

ProtectionMode = Literal["monitor_only", "ask_before_blocking", "automatic"]


@dataclass(slots=True)
class FirewallBackendStatus:
    """Actual operating-system firewall backend readiness and permission state."""

    os_name: str
    backend_name: str
    available: bool
    enabled: bool
    permission_ok: bool
    status_label: str  # READY, PERMISSION REQUIRED, UNAVAILABLE
    detail: str
    corrective_action: str


@dataclass(slots=True)
class AddressClassification:
    """Classification of an IP address for local network protection safety."""

    ip_address: str
    ip_version: int
    category: str  # loopback, local_host, gateway, dns_infrastructure, broadcast, multicast, unspecified, link_local, private_lan, public
    is_protected: bool
    is_private_lan: bool
    reason: str


@dataclass(slots=True)
class PolicyDecision:
    """Result of checking whether a manual or automatic block is permitted."""

    allowed: bool
    requires_confirmation: bool
    reason: str
    warnings: list[str] = field(default_factory=list)
    classification: Optional[AddressClassification] = None


@dataclass(slots=True)
class ProtectionPolicyConfig:
    """Safety policy controlling manual and automatic protection behavior."""

    mode: ProtectionMode = "monitor_only"
    allow_private_lan_auto_block: bool = False


@dataclass(slots=True)
class BlockedRuleRecord:
    """Persisted record of a firewall block rule created and managed by NetPulse."""

    rule_id: str
    rule_name: str
    ip_address: str
    ip_version: int
    direction: str
    scope: str
    category: str
    reason: str
    alert_id: str
    backend: str
    created_at: str
    status: str  # active, unblocked, missing_external, disabled
    expires_at: Optional[str] = None
    unblocked_at: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class TrustedDeviceRecord:
    """User-managed allowlist entry preventing automatic blocking."""

    ip_address: str
    label: str
    added_at: str
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ProtectionAuditEntry:
    """Audit log entry recording every protection decision and firewall action."""

    audit_id: str
    timestamp: str
    action: str  # block, unblock, auto_block, auto_skip, verify, trust_add, trust_remove
    ip_address: str
    alert_id: str
    user_confirmed: bool
    backend: str
    rule_name: str
    result: str  # success, denied, unavailable, blocked_by_policy, failed
    error_detail: str = ""
    unblock_timestamp: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
