"""Tests for the offline beginner-friendly Alert Explanation Engine."""

from __future__ import annotations

from netpulse.explanations import explain_alert
from netpulse.models import Alert


def test_port_scan_explanation_and_missing_fields() -> None:
    alert = Alert(
        alert_id="np-ps1",
        timestamp=1700002020.0,
        window_start=1700002010.0,
        window_end=1700002020.0,
        src_ip="192.168.56.50",
        category="port_scan",
        severity="high",
        reasons=["High destination port diversity: 45 unique ports"],
        confidence_note="Port-scan indicator",
        metadata={
            "unique_dst_ports": 45,
            "tcp_syn_count": 45,
            "tcp_completed_handshakes": 0,
            "tcp_completion_ratio": 0.0,
            "min_unique_dst_ports": 15,
            "window_seconds": 10.0,
            "capture_location": "data/sample_pcaps/exp_02_port_scan_syn.pcap",
        },
    )
    exp = explain_alert(alert)
    assert exp.friendly_category == "Possible Port Scan"
    assert exp.friendly_title == "Someone may be checking your computer for open connections."
    assert exp.risk_level == "HIGH"
    assert exp.confidence_level == "HIGH CONFIDENCE"
    assert "45 different network ports" in exp.what_happened
    assert "45 unique destination ports" in exp.why_flagged
    assert "does not prove" in exp.could_harm.lower()
    assert exp.is_historical is True
    assert "[Historical PCAP Recording]" in exp.what_happened
    # Missing MAC/interface/destination must report Unknown, never invented
    assert exp.origin_summary["Source MAC address"] == "Unknown"
    assert exp.origin_summary["Destination IP address"] == "Unknown"
    assert exp.origin_summary["Network interface"] == "Unknown"
    assert exp.block_eligible is True


def test_syn_flood_explanation() -> None:
    alert = Alert(
        alert_id="np-sf1",
        timestamp=1700004020.0,
        window_start=1700004010.0,
        window_end=1700004020.0,
        src_ip="203.0.113.45",
        category="syn_flood",
        severity="high",
        reasons=["Elevated SYN rate: 22.00 SYN/s"],
        confidence_note="SYN-flood indicator",
        metadata={
            "syn_per_sec": 22.0,
            "tcp_syn_count": 220,
            "tcp_incomplete_handshakes": 220,
            "tcp_completion_ratio": 0.0,
            "window_seconds": 10.0,
            "capture_location": "live:enp0s8",
            "traffic_direction": "incoming",
            "interface": "enp0s8",
            "source_mac": "08:00:27:00:00:60",
            "dst_ips_sample": ["192.168.56.20"],
        },
    )
    exp = explain_alert(alert)
    assert exp.friendly_category == "Possible SYN Flood"
    assert exp.friendly_title == "A device is sending an unusually large number of connection requests."
    assert exp.risk_level == "HIGH"
    assert exp.confidence_level == "HIGH CONFIDENCE"
    assert exp.is_historical is False
    assert exp.origin_summary["Source MAC address"] == "08:00:27:00:00:60"
    assert exp.origin_summary["Network interface"] == "enp0s8"
    assert any("spoofed" in r.lower() or "distributed" in r.lower() for r in exp.recommendations)


def test_arp_spoofing_and_statistical_anomaly_explanations() -> None:
    arp_alert = Alert(
        alert_id="np-arp1",
        timestamp=1700005012.0,
        window_start=1700005012.0,
        window_end=1700005012.0,
        src_ip="192.168.56.1",
        category="arp_spoofing_indicator",
        severity="medium",
        reasons=["ARP IP-to-MAC mapping changed for 192.168.56.1: 08:00:27:00:00:01 -> de:ad:be:ef:00:99"],
        confidence_note="Suspicious ARP indicator",
        metadata={
            "ip": "192.168.56.1",
            "observed_mac": "de:ad:be:ef:00:99",
            "observed_mac_history": ["08:00:27:00:00:01", "de:ad:be:ef:00:99"],
        },
    )
    arp_exp = explain_alert(arp_alert)
    assert arp_exp.friendly_category == "Possible ARP Spoofing"
    assert arp_exp.friendly_title == "A device's network identity appears to have changed unexpectedly."
    assert arp_exp.risk_level == "MODERATE"
    assert arp_exp.confidence_level == "MEDIUM CONFIDENCE"
    assert arp_exp.block_eligible is False
    assert "do not rely on an ordinary ip firewall block" in arp_exp.recommendations[0].lower()

    stat_alert = Alert(
        alert_id="np-st1",
        timestamp=1700001060.0,
        window_start=1700001050.0,
        window_end=1700001060.0,
        src_ip="192.168.56.10",
        category="statistical_anomaly",
        severity="high",
        reasons=["packet_count=80 deviated (z=7.2)"],
        confidence_note="Statistical deviation",
        feature_scores=[{"feature": "packet_count", "status": "anomalous", "observed": 80, "baseline_mean": 10, "baseline_std": 5, "z_score": 7.2, "mad_z_score": 4.5}],
        metadata={"max_z_score": 7.2},
    )
    stat_exp = explain_alert(stat_alert)
    assert stat_exp.friendly_category == "Unusual Network Behaviour"
    assert stat_exp.friendly_title == "Network activity is different from its normal pattern."
    # High Z-score must NOT equate to HIGH CONFIDENCE proof of attack
    assert stat_exp.confidence_level == "LOW CONFIDENCE"
    assert "not proof of an attack" in stat_exp.risk_and_confidence_reason.lower()
    assert stat_exp.block_eligible is False
