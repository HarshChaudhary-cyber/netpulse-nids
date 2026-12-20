"""Plain-language offline explanation templates for every NetPulse alert category."""

from __future__ import annotations

from dataclasses import dataclass

from netpulse.models import Alert


@dataclass(slots=True)
class CategoryTemplate:
    """User-friendly text sections for an alert category."""

    friendly_category: str
    friendly_title: str
    what_happened: str
    why_flagged: str
    could_harm: str


def build_template(alert: Alert) -> CategoryTemplate:
    """Generate deterministic plain-language explanation from real alert metrics."""
    cat = alert.category
    meta = alert.metadata or {}
    win_sec = float(meta.get("window_seconds", max(0.0, alert.window_end - alert.window_start)) or 10.0)
    win_label = f"{win_sec:.0f} seconds" if win_sec >= 1.0 else f"{win_sec:.2f} seconds"

    if cat == "port_scan":
        ports = int(meta.get("unique_dst_ports", 0) or 0)
        syns = int(meta.get("tcp_syn_count", meta.get("tcp_conn_attempts", 0)) or 0)
        completed = int(meta.get("tcp_completed_handshakes", 0) or 0)
        ratio = float(meta.get("tcp_completion_ratio", 0.0) or 0.0)
        thresh = meta.get("min_unique_dst_ports", 15)
        return CategoryTemplate(
            friendly_category="Possible Port Scan",
            friendly_title="Someone may be checking your computer for open connections.",
            what_happened=(
                f"A device at {alert.src_ip} tried contacting {ports} different network ports "
                f"in approximately {win_label}. Most attempts did not turn into normal conversations."
            ),
            why_flagged=(
                f"Measured evidence: {ports} unique destination ports contacted (threshold >= {thresh}), "
                f"{syns} TCP SYN attempts, {completed} completed handshakes "
                f"(completion ratio {ratio * 100:.1f}%)."
            ),
            could_harm=(
                "Port scanning is often used to discover which services or apps are listening on a device, "
                "which may be preparation for a later attack. However, a port scan alone does not prove "
                "anyone broke in, accessed files, or caused damage."
            ),
        )

    if cat == "syn_flood":
        syns = int(meta.get("tcp_syn_count", 0) or 0)
        syn_rate = float(meta.get("syn_per_sec", 0.0) or 0.0)
        incomplete = int(meta.get("tcp_incomplete_handshakes", 0) or 0)
        ratio = float(meta.get("tcp_completion_ratio", 0.0) or 0.0)
        return CategoryTemplate(
            friendly_category="Possible SYN Flood",
            friendly_title="A device is sending an unusually large number of connection requests.",
            what_happened=(
                f"A device at {alert.src_ip} sent {syns} connection-start (SYN) requests "
                f"over {win_label} ({syn_rate:.1f} per second), leaving {incomplete} unfinished."
            ),
            why_flagged=(
                f"Measured evidence: {syns} TCP SYN packets ({syn_rate:.1f} SYN/s), "
                f"{incomplete} incomplete handshakes (completion ratio {ratio * 100:.1f}%)."
            ),
            could_harm=(
                "Sending many half-open connection requests can tie up network or service memory, "
                "potentially making a listening program slow or temporarily unreachable. "
                "This alert shows high request volume, not proof that any service actually crashed."
            ),
        )

    if cat == "arp_spoofing_indicator":
        ip = str(meta.get("ip", alert.src_ip))
        obs_mac = str(meta.get("observed_mac", "Unknown"))
        history = meta.get("observed_mac_history") or []
        hist_str = ", ".join(str(m) for m in history) if history else obs_mac
        return CategoryTemplate(
            friendly_category="Possible ARP Spoofing",
            friendly_title="A device's network identity appears to have changed unexpectedly.",
            what_happened=(
                f"On the local network, address {ip} was previously linked to one hardware (MAC) address "
                f"and was later seen claiming a different hardware address ({obs_mac})."
            ),
            why_flagged=(
                f"Measured evidence: observed MAC addresses for {ip}: [{hist_str}]. "
                + ("; ".join(alert.reasons) if alert.reasons else "Conflicting ARP identity observed.")
            ),
            could_harm=(
                "On a shared local network, an unexpected identity change can mean a device is trying "
                "to intercept or redirect local traffic (ARP spoofing). However, swapping a network adapter, "
                "router failover, or normal network reconfiguration can also cause this. NetPulse cannot confirm intent."
            ),
        )

    if cat == "statistical_anomaly":
        anomalous = [s for s in alert.feature_scores if s.get("status") == "anomalous"]
        changes = _summarize_feature_changes(anomalous)
        return CategoryTemplate(
            friendly_category="Unusual Network Behaviour",
            friendly_title="Network activity is different from its normal pattern.",
            what_happened=(
                f"Traffic involving {alert.src_ip} looked noticeably different from the learned normal baseline "
                f"during a {win_label} window ({changes})."
            ),
            why_flagged=(
                "; ".join(alert.reasons[:4])
                if alert.reasons
                else "One or more measured traffic features exceeded the statistical threshold."
            ),
            could_harm=(
                "Unusual volume or timing can happen during legitimate tasks (such as software updates, "
                "file downloads, or busy web browsing) as well as suspicious activity. "
                "An unusual statistical score alone is not proof of harm or intrusion."
            ),
        )

    return CategoryTemplate(
        friendly_category="Suspicious Network Activity",
        friendly_title="Unusual network activity was detected.",
        what_happened=f"NetPulse flagged activity from {alert.src_ip} under category '{cat}'.",
        why_flagged="; ".join(alert.reasons) if alert.reasons else "Behavioral rule triggered.",
        could_harm="Review the details below to confirm whether this traffic was expected.",
    )


def _summarize_feature_changes(anomalous_scores: list[dict]) -> str:
    if not anomalous_scores:
        return "unusual traffic metrics"
    labels = {
        "packet_count": "more packets than usual",
        "total_bytes": "more data bytes than usual",
        "packets_per_sec": "faster packet rate than usual",
        "bytes_per_sec": "higher data rate than usual",
        "unique_dst_ips": "more destination addresses than usual",
        "unique_dst_ports": "more destination ports than usual",
        "tcp_syn_count": "more connection attempts than usual",
        "tcp_syn_ack_count": "more connection replies than usual",
        "tcp_rst_count": "more connection resets than usual",
        "tcp_conn_attempts": "more tracked TCP connections than usual",
        "iat_mean": "unusual packet timing",
        "iat_std": "unusual packet timing variation",
    }
    phrases: list[str] = []
    for s in anomalous_scores:
        feat = str(s.get("feature", ""))
        phrase = labels.get(feat, feat)
        if phrase not in phrases:
            phrases.append(phrase)
    return ", ".join(phrases[:3])
