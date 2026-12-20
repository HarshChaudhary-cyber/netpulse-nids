"""Controlled local firewall protection, policy, and audit package for NetPulse."""

from netpulse.protection.manager import ProtectionManager
from netpulse.protection.models import (
    AddressClassification,
    BlockedRuleRecord,
    FirewallBackendStatus,
    PolicyDecision,
    ProtectionAuditEntry,
    ProtectionMode,
    ProtectionPolicyConfig,
    TrustedDeviceRecord,
)

__all__ = [
    "AddressClassification",
    "BlockedRuleRecord",
    "FirewallBackendStatus",
    "PolicyDecision",
    "ProtectionAuditEntry",
    "ProtectionManager",
    "ProtectionMode",
    "ProtectionPolicyConfig",
    "TrustedDeviceRecord",
]
