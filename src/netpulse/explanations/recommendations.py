"""Clear, ordered action recommendations and blocking eligibility per alert type."""

from __future__ import annotations

from dataclasses import dataclass

from netpulse.models import Alert


@dataclass(slots=True)
class ActionGuidance:
    """Ordered user recommendations and whether IP blocking is appropriate."""

    recommendations: list[str]
    block_eligible: bool
    block_guidance: str


def build_recommendations(
    alert: Alert,
    is_historical: bool = False,
    direction: str = "unknown",
) -> ActionGuidance:
    """Produce ordered, plain-language next steps tailored to alert type and context."""
    cat = alert.category

    if cat == "port_scan":
        recs = [
            f"Check whether you recognize the device at {alert.src_ip} (for example, a security scanner, printer, or router on your network).",
            "If you do not recognize it and traffic is incoming to this computer, consider temporarily blocking future incoming connections from it.",
            "Keep your operating system and listening apps updated, and close services you do not need.",
        ]
        if is_historical:
            recs.insert(
                0,
                "Note: This alert came from a saved PCAP recording. Confirm the IP is still relevant before blocking it now.",
            )
        return ActionGuidance(
            recommendations=recs,
            block_eligible=(direction != "outgoing"),
            block_guidance=(
                "Review the source device. If you do not recognize it and the traffic is coming from another device, "
                "consider temporarily blocking it from connecting to this computer."
            ),
        )

    if cat == "syn_flood":
        recs = [
            f"Check whether a local service (such as a web or SSH server) is experiencing slowness while {alert.src_ip} is active.",
            "If the traffic is incoming from a single unrecognized remote device, you can block future incoming traffic from that IP on this computer.",
            "Be aware that if an attack uses many distributed devices or forged (spoofed) addresses, blocking a single IP will not stop the flood on its own.",
        ]
        if is_historical:
            recs.insert(
                0,
                "Note: This alert came from a saved PCAP recording rather than live traffic.",
            )
        return ActionGuidance(
            recommendations=recs,
            block_eligible=(direction != "outgoing"),
            block_guidance=(
                "Blocking one IP helps only if the requests come from that single real address; "
                "it will not stop a distributed or address-spoofed flood."
            ),
        )

    if cat == "arp_spoofing_indicator":
        return ActionGuidance(
            recommendations=[
                "Do NOT rely on an ordinary IP firewall block for an ARP identity change — ARP happens below IP on your local Wi-Fi or Ethernet link.",
                "Check whether a router, gateway, virtual machine, or network adapter was recently replaced or restarted.",
                "Inspect your router/switch status or ARP table (`arp -a`) to verify the gateway's real hardware (MAC) address.",
                "If on an untrusted public network, disconnect or switch to a trusted network/VPN.",
            ],
            block_eligible=False,
            block_guidance=(
                "IP-based firewall blocking is not recommended for ARP mapping changes and will not resolve local MAC conflicts."
            ),
        )

    if cat == "statistical_anomaly":
        return ActionGuidance(
            recommendations=[
                "Check whether you were downloading files, running updates, or opening multiple connections at that time.",
                "If this was normal activity, retrain your baseline with clean traffic or adjust the Z-score threshold in Settings.",
                "Only block an address manually if you verify the traffic is unwanted; generic anomalies are never auto-blocked.",
            ],
            block_eligible=False,
            block_guidance=(
                "Generic statistical anomalies are unusual patterns, not confirmed attacks, so automatic or one-click blocking is disabled."
            ),
        )

    return ActionGuidance(
        recommendations=["Inspect the technical details and verify whether the source device is known."],
        block_eligible=False,
        block_guidance="Review details before taking any firewall action.",
    )
