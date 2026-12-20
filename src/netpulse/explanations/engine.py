"""Main offline explanation engine turning NetPulse Alerts into beginner-friendly explanations."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from netpulse.explanations.recommendations import build_recommendations
from netpulse.explanations.risk import assess_risk_and_confidence
from netpulse.explanations.templates import build_template
from netpulse.models import Alert


@dataclass(slots=True)
class AlertExplanation:
    """Complete plain-language and technical explanation for one NetPulse Alert."""

    alert_id: str
    friendly_category: str
    friendly_title: str
    risk_level: str
    confidence_level: str
    risk_and_confidence_reason: str
    what_happened: str
    why_flagged: str
    could_harm: str
    origin_summary: dict[str, str]
    recommendations: list[str]
    block_eligible: bool
    block_guidance: str
    is_historical: bool
    traffic_direction: str
    technical_details: list[str] = field(default_factory=list)


def explain_alert(alert: Alert, context: Optional[dict[str, Any]] = None) -> AlertExplanation:
    """Convert a technical Alert into an offline, plain-language AlertExplanation."""
    meta = dict(alert.metadata or {})
    if context:
        meta.update(context)

    is_historical = bool(meta.get("is_historical", False))
    capture_loc = str(meta.get("capture_location") or meta.get("source") or "")
    if not is_historical and capture_loc and not capture_loc.startswith("live:"):
        # If source looks like a PCAP path, mark historical honestly.
        if capture_loc.lower().endswith((".pcap", ".pcapng")):
            is_historical = True

    direction = str(meta.get("traffic_direction") or "unknown")
    template = build_template(alert)
    risk = assess_risk_and_confidence(alert)
    guidance = build_recommendations(alert, is_historical=is_historical, direction=direction)

    dst_ips = meta.get("dst_ips_sample") or []
    dst_ports = meta.get("dst_ports_sample") or []
    protocols = meta.get("protocols") or []

    dst_ip_str = ", ".join(str(x) for x in dst_ips[:5]) if dst_ips else "Unknown"
    if dst_ports:
        ports_preview = ", ".join(str(p) for p in dst_ports[:8])
        if len(dst_ports) > 8:
            ports_preview += f" (+{len(dst_ports) - 8} more)"
        dst_ports_str = ports_preview
    else:
        dst_ports_str = "Unknown"

    if protocols:
        proto_str = ", ".join(str(p) for p in protocols)
    elif alert.category in {"port_scan", "syn_flood"}:
        proto_str = "TCP"
    elif alert.category == "arp_spoofing_indicator":
        proto_str = "ARP"
    else:
        proto_str = "Unknown"

    src_mac = str(meta.get("source_mac") or "Unknown")
    iface = str(meta.get("interface") or "Unknown")
    capture_kind = (
        f"Saved PCAP file ({capture_loc or 'offline'}) — HISTORICAL RECORDING"
        if is_historical
        else (f"Live network capture ({capture_loc})" if capture_loc else "Unknown")
    )
    ts_str = datetime.fromtimestamp(alert.timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    origin_summary = {
        "Source IP address": alert.src_ip or "Unknown",
        "Source MAC address": src_mac,
        "Destination IP address": dst_ip_str,
        "Destination port(s)": dst_ports_str,
        "Network protocol": proto_str,
        "Network interface": iface,
        "Event timestamp": ts_str,
        "Capture source": capture_kind,
        "Traffic direction": direction,
    }

    tech_details = [
        f"Alert ID: {alert.alert_id}",
        f"Detector category: {alert.category} (raw severity={alert.severity})",
        f"Window: [{alert.window_start:.3f}, {alert.window_end:.3f}]",
        f"Detector note: {alert.confidence_note}",
    ]
    for r in alert.reasons:
        tech_details.append(f"Reason: {r}")
    for s in alert.feature_scores:
        if s.get("status") == "anomalous":
            tech_details.append(
                f"Feature {s.get('feature')}: observed={s.get('observed')}, "
                f"baseline_mean={s.get('baseline_mean')}, std={s.get('baseline_std')}, "
                f"z={s.get('z_score')}, mad_z={s.get('mad_z_score')}"
            )

    what_happened = template.what_happened
    if is_historical:
        what_happened = "[Historical PCAP Recording] " + what_happened

    return AlertExplanation(
        alert_id=alert.alert_id,
        friendly_category=template.friendly_category,
        friendly_title=template.friendly_title,
        risk_level=risk.risk_level,
        confidence_level=risk.confidence_level,
        risk_and_confidence_reason=risk.reason,
        what_happened=what_happened,
        why_flagged=template.why_flagged,
        could_harm=template.could_harm,
        origin_summary=origin_summary,
        recommendations=guidance.recommendations,
        block_eligible=guidance.block_eligible,
        block_guidance=guidance.block_guidance,
        is_historical=is_historical,
        traffic_direction=direction,
        technical_details=tech_details,
    )
