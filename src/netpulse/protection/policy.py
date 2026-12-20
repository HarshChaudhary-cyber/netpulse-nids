"""Strict IP validation, local address discovery, and blocking safety policies."""

from __future__ import annotations

import ipaddress
import os
import platform
import socket
import subprocess
from typing import Iterable, Optional

from netpulse.explanations.engine import AlertExplanation
from netpulse.models import Alert
from netpulse.protection.models import (
    AddressClassification,
    PolicyDecision,
    ProtectionPolicyConfig,
)

VALID_DIRECTIONS = {"inbound", "outbound", "both"}


def validate_ip_address(ip_str: str) -> tuple[str, int]:
    """Validate and normalize an IPv4 or IPv6 address string."""
    cleaned = (ip_str or "").strip()
    if not cleaned:
        raise ValueError("IP address cannot be empty.")
    addr = ipaddress.ip_address(cleaned)
    return str(addr), addr.version


def validate_direction(direction: str) -> str:
    """Validate rule direction."""
    cleaned = (direction or "").strip().lower()
    if cleaned not in VALID_DIRECTIONS:
        raise ValueError(f"Unsupported direction '{direction}'. Must be one of {sorted(VALID_DIRECTIONS)}.")
    return cleaned


def get_local_host_ips() -> set[str]:
    """Discover local machine IPv4/IPv6 addresses without external network calls."""
    ips: set[str] = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            raw_ip = str(info[4][0]).split("%")[0]
            try:
                ips.add(str(ipaddress.ip_address(raw_ip)))
            except ValueError:
                continue
    except Exception:
        pass
    try:
        from scapy.all import conf  # type: ignore[attr-defined]

        for route in getattr(conf.route, "routes", []):
            if len(route) >= 5 and route[4]:
                try:
                    ips.add(str(ipaddress.ip_address(str(route[4]))))
                except ValueError:
                    continue
    except Exception:
        pass
    return ips


def get_default_gateway_ips() -> set[str]:
    """Read local routing table gateway IP addresses safely offline."""
    gateways: set[str] = set()
    try:
        from scapy.all import conf  # type: ignore[attr-defined]

        for route in getattr(conf.route, "routes", []):
            if len(route) >= 3 and route[2] and route[2] != "0.0.0.0":
                try:
                    addr = ipaddress.ip_address(str(route[2]))
                    if not addr.is_unspecified:
                        gateways.add(str(addr))
                except ValueError:
                    continue
    except Exception:
        pass
    return gateways


def get_dns_server_ips() -> set[str]:
    """Read configured DNS resolver IP addresses from the local OS."""
    dns_ips: set[str] = set()
    try:
        from scapy.all import read_nameservers  # type: ignore[attr-defined]

        for ns in read_nameservers():
            try:
                dns_ips.add(str(ipaddress.ip_address(str(ns).split("%")[0])))
            except ValueError:
                continue
    except Exception:
        pass

    if platform.system() != "Windows" and os.path.exists("/etc/resolv.conf"):
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.strip().split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        try:
                            dns_ips.add(str(ipaddress.ip_address(parts[1])))
                        except ValueError:
                            continue
        except Exception:
            pass
    return dns_ips


def classify_ip_address(
    ip_str: str,
    local_ips: Optional[Iterable[str]] = None,
    gateway_ips: Optional[Iterable[str]] = None,
    dns_ips: Optional[Iterable[str]] = None,
) -> AddressClassification:
    """Classify an IP address and mark system/infrastructure addresses as protected."""
    norm_ip, version = validate_ip_address(ip_str)
    addr = ipaddress.ip_address(norm_ip)

    local_set = set(local_ips) if local_ips is not None else get_local_host_ips()
    gw_set = set(gateway_ips) if gateway_ips is not None else get_default_gateway_ips()
    dns_set = set(dns_ips) if dns_ips is not None else get_dns_server_ips()

    if addr.is_loopback:
        return AddressClassification(norm_ip, version, "loopback", True, False, "Loopback address is protected.")
    if addr.is_unspecified:
        return AddressClassification(norm_ip, version, "unspecified", True, False, "Unspecified address (0.0.0.0 / ::) cannot be blocked.")
    if addr.is_multicast:
        return AddressClassification(norm_ip, version, "multicast", True, False, "Multicast address is protected.")
    if norm_ip == "255.255.255.255" or (version == 4 and norm_ip.endswith(".255")):
        return AddressClassification(norm_ip, version, "broadcast", True, True, "Broadcast address is protected.")
    if norm_ip in local_set:
        return AddressClassification(norm_ip, version, "local_host", True, addr.is_private, "This computer's own IP address is protected.")
    if norm_ip in gw_set:
        return AddressClassification(norm_ip, version, "gateway", True, addr.is_private, "Default gateway / router address is protected.")
    if norm_ip in dns_set:
        return AddressClassification(norm_ip, version, "dns_infrastructure", True, addr.is_private, "Configured DNS server address is protected.")
    if addr.is_link_local:
        return AddressClassification(norm_ip, version, "link_local", True, True, "Link-local address is protected.")
    if addr.is_private:
        return AddressClassification(norm_ip, version, "private_lan", False, True, "Private local-network (LAN) address.")
    return AddressClassification(norm_ip, version, "public", False, False, "Public internet IP address.")


def evaluate_manual_block_policy(
    ip_str: str,
    direction: str = "inbound",
    category: str = "manual",
    is_historical: bool = False,
    traffic_direction: str = "incoming",
    trusted_ips: Optional[Iterable[str]] = None,
    local_ips: Optional[Iterable[str]] = None,
    gateway_ips: Optional[Iterable[str]] = None,
    dns_ips: Optional[Iterable[str]] = None,
) -> PolicyDecision:
    """Validate whether a user-confirmed manual firewall block is safe and sensible."""
    try:
        norm_ip, _ = validate_ip_address(ip_str)
        norm_dir = validate_direction(direction)
    except ValueError as exc:
        return PolicyDecision(allowed=False, requires_confirmation=True, reason=str(exc))

    classification = classify_ip_address(
        norm_ip,
        local_ips=local_ips,
        gateway_ips=gateway_ips,
        dns_ips=dns_ips,
    )
    trusted_set = set(trusted_ips or [])

    if norm_ip in trusted_set:
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason=f"{norm_ip} is in your Trusted Devices allowlist. Remove it from Trusted Devices first if you really want to block it.",
            classification=classification,
        )

    if classification.is_protected:
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason=f"Protected address ({classification.category}): {classification.reason}",
            classification=classification,
        )

    if category == "arp_spoofing_indicator":
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason=(
                "IP-based firewall blocking is not appropriate for an ARP identity change. "
                "Investigate your local router, switch, or Wi-Fi network instead."
            ),
            classification=classification,
        )

    if traffic_direction == "outgoing" and norm_dir == "inbound":
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason=(
                "This alert describes outgoing traffic from this computer. "
                "An inbound IP block will not stop a local program from sending traffic."
            ),
            classification=classification,
        )

    warnings: list[str] = []
    if is_historical:
        warnings.append(
            "This alert comes from a historical PCAP recording; the device using this IP earlier may no longer be active."
        )
    if classification.is_private_lan:
        warnings.append(
            "This is a private local-network (LAN) IP. Blocking it only protects this computer and may interrupt local file sharing or device communication."
        )
    if traffic_direction == "unknown":
        warnings.append(
            "Traffic direction could not be fully confirmed; verify this is a remote device before confirming."
        )

    return PolicyDecision(
        allowed=True,
        requires_confirmation=True,
        reason="Manual block permitted after user confirmation.",
        warnings=warnings,
        classification=classification,
    )


def evaluate_auto_block_policy(
    alert: Alert,
    explanation: AlertExplanation,
    policy_cfg: ProtectionPolicyConfig,
    trusted_ips: Optional[Iterable[str]] = None,
    local_ips: Optional[Iterable[str]] = None,
    gateway_ips: Optional[Iterable[str]] = None,
    dns_ips: Optional[Iterable[str]] = None,
) -> PolicyDecision:
    """Strictly gate automatic blocking so unsafe or ambiguous events are never auto-blocked."""
    if policy_cfg.mode != "automatic":
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason=f"Protection mode is '{policy_cfg.mode}', not 'automatic'.",
        )

    if explanation.is_historical:
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason="Historical PCAP events are never automatically blocked.",
        )

    if alert.category not in {"port_scan", "syn_flood"}:
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason=f"Category '{alert.category}' is excluded from automatic blocking.",
        )

    if explanation.confidence_level != "HIGH CONFIDENCE":
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason=f"Confidence is '{explanation.confidence_level}'; automatic blocking requires HIGH CONFIDENCE.",
        )

    if explanation.traffic_direction != "incoming":
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason=f"Traffic direction is '{explanation.traffic_direction}'; automatic blocking requires verified incoming traffic.",
        )

    try:
        norm_ip, _ = validate_ip_address(alert.src_ip)
    except ValueError as exc:
        return PolicyDecision(allowed=False, requires_confirmation=True, reason=f"Unverified source IP: {exc}")

    classification = classify_ip_address(
        norm_ip,
        local_ips=local_ips,
        gateway_ips=gateway_ips,
        dns_ips=dns_ips,
    )
    if norm_ip in set(trusted_ips or []):
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason=f"{norm_ip} is in Trusted Devices.",
            classification=classification,
        )
    if classification.is_protected:
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason=f"Protected address ({classification.category}) cannot be auto-blocked.",
            classification=classification,
        )
    if classification.is_private_lan and not policy_cfg.allow_private_lan_auto_block:
        return PolicyDecision(
            allowed=False,
            requires_confirmation=True,
            reason="Private LAN addresses require manual review unless explicitly opted in.",
            classification=classification,
        )

    return PolicyDecision(
        allowed=True,
        requires_confirmation=False,
        reason="High-confidence incoming attack-specific event passed all automatic protection checks.",
        classification=classification,
    )
