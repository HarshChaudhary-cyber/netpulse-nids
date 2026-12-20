"""Deterministic risk and confidence assessment for NetPulse alerts."""

from __future__ import annotations

from dataclasses import dataclass

from netpulse.models import Alert


@dataclass(slots=True)
class RiskAssessment:
    """Separate risk and confidence ratings with plain-language justification."""

    risk_level: str  # LOW, MODERATE, HIGH, CRITICAL
    confidence_level: str  # LOW CONFIDENCE, MEDIUM CONFIDENCE, HIGH CONFIDENCE
    reason: str


def assess_risk_and_confidence(alert: Alert) -> RiskAssessment:
    """Evaluate risk and confidence independently without equating Z-scores to proof."""
    cat = alert.category
    sev = alert.severity.lower()
    meta = alert.metadata or {}

    if cat == "port_scan":
        ports = int(meta.get("unique_dst_ports", 0) or 0)
        ratio = float(meta.get("tcp_completion_ratio", 1.0))
        syns = int(meta.get("tcp_syn_count", 0) or 0)
        if ports >= 30 and ratio <= 0.15 and syns >= 25:
            return RiskAssessment(
                risk_level="HIGH",
                confidence_level="HIGH CONFIDENCE",
                reason=(
                    f"Risk is HIGH and confidence is HIGH because one device probed {ports} unique ports "
                    f"with {syns} connection starts and only {ratio * 100:.0f}% completed connections. "
                    "This strongly matches port-scanning behaviour, though it does not prove access was gained."
                ),
            )
        return RiskAssessment(
            risk_level="MODERATE" if sev != "high" else "HIGH",
            confidence_level="MEDIUM CONFIDENCE",
            reason=(
                f"Risk is {'HIGH' if sev == 'high' else 'MODERATE'} with MEDIUM confidence: "
                f"{ports} unique ports were contacted with low completion ({ratio * 100:.0f}%). "
                "Legitimate service discovery tools or misconfigured apps can sometimes look similar."
            ),
        )

    if cat == "syn_flood":
        syn_rate = float(meta.get("syn_per_sec", 0.0) or 0.0)
        incomplete = int(meta.get("tcp_incomplete_handshakes", 0) or 0)
        ratio = float(meta.get("tcp_completion_ratio", 1.0))
        if syn_rate >= 100.0 and ratio <= 0.05:
            risk = "CRITICAL"
        elif syn_rate >= 20.0 or sev == "high":
            risk = "HIGH"
        else:
            risk = "MODERATE"
        conf = "HIGH CONFIDENCE" if (incomplete >= 50 and ratio <= 0.15) else "MEDIUM CONFIDENCE"
        return RiskAssessment(
            risk_level=risk,
            confidence_level=conf,
            reason=(
                f"Risk is {risk} ({syn_rate:.1f} connection requests/sec) and confidence is {conf} "
                f"because {incomplete} connection handshakes stayed incomplete (completion {ratio * 100:.0f}%). "
                "Sustained floods can slow services, though this alert alone does not confirm downtime."
            ),
        )

    if cat == "arp_spoofing_indicator":
        return RiskAssessment(
            risk_level="MODERATE",
            confidence_level="MEDIUM CONFIDENCE",
            reason=(
                "Risk is MODERATE and confidence is MEDIUM because a local IP-to-MAC identity change was seen. "
                "While this can indicate ARP spoofing, hardware replacement, failover, or DHCP changes can also cause it."
            ),
        )

    if cat == "statistical_anomaly":
        max_z = float(meta.get("max_z_score", 0.0) or 0.0)
        return RiskAssessment(
            risk_level="MODERATE" if max_z >= 5.0 else "LOW",
            confidence_level="LOW CONFIDENCE",
            reason=(
                f"Risk is {'MODERATE' if max_z >= 5.0 else 'LOW'} with LOW confidence: "
                f"traffic metrics differed from the baseline (max Z-score {max_z:.2f}). "
                "A high statistical score highlights unusual volume or timing, not proof of an attack."
            ),
        )

    return RiskAssessment(
        risk_level="LOW",
        confidence_level="LOW CONFIDENCE",
        reason="Insufficient category detail; treat as an informational deviation requiring review.",
    )
