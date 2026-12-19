"""Tests for port scan, SYN flood, ARP spoofing detectors, and alert persistence."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3

from netpulse.alerts import AlertStore
from netpulse.anomaly import ZScoreDetector
from netpulse.baseline import fit_baseline
from netpulse.config import DetectorsConfig
from netpulse.detectors import ArpSpoofingMonitor, DetectionEngine
from netpulse.models import ParsedPacket, WindowFeatures


def _benign_baseline():
    benign = [
        WindowFeatures(
            window_index=i,
            window_start=i * 10.0,
            window_end=(i + 1) * 10.0,
            src_ip="192.168.56.10",
            packet_count=15 + (i % 3),
            total_bytes=1500 + i * 50,
            packets_per_sec=1.5,
            bytes_per_sec=150.0,
            unique_dst_ips=1,
            unique_dst_ports=2,
            tcp_syn_count=2 + (i % 2),
            tcp_syn_ack_count=0,
            tcp_rst_count=0,
            tcp_conn_attempts=2,
            tcp_completed_handshakes=2,
            tcp_incomplete_handshakes=0,
            tcp_completion_ratio=1.0,
            iat_mean=0.5,
            iat_std=0.1,
        )
        for i in range(6)
    ]
    return fit_baseline(benign, window_seconds=10.0)


def test_port_scan_and_syn_flood_detection(tmp_path: Path) -> None:
    baseline = _benign_baseline()
    z_det = ZScoreDetector(baseline, z_threshold=3.0, min_windows=5)
    engine = DetectionEngine(z_det, DetectorsConfig(), window_seconds=10.0)

    port_scan_win = WindowFeatures(
        window_index=10,
        window_start=100.0,
        window_end=110.0,
        src_ip="192.168.56.50",
        packet_count=40,
        total_bytes=2400,
        packets_per_sec=4.0,
        bytes_per_sec=240.0,
        unique_dst_ips=1,
        unique_dst_ports=35,
        tcp_syn_count=35,
        tcp_syn_ack_count=0,
        tcp_rst_count=0,
        tcp_conn_attempts=35,
        tcp_completed_handshakes=1,
        tcp_incomplete_handshakes=34,
        tcp_completion_ratio=1 / 35,
        iat_mean=0.05,
        iat_std=0.01,
        dst_ports_sample=[21, 22, 23, 80, 443],
        dst_ips_sample=["192.168.56.20"],
    )

    syn_flood_win = WindowFeatures(
        window_index=11,
        window_start=110.0,
        window_end=120.0,
        src_ip="192.168.56.60",
        packet_count=300,
        total_bytes=18000,
        packets_per_sec=30.0,
        bytes_per_sec=1800.0,
        unique_dst_ips=1,
        unique_dst_ports=1,
        tcp_syn_count=300,
        tcp_syn_ack_count=0,
        tcp_rst_count=0,
        tcp_conn_attempts=300,
        tcp_completed_handshakes=0,
        tcp_incomplete_handshakes=300,
        tcp_completion_ratio=0.0,
        iat_mean=0.03,
        iat_std=0.005,
        dst_ports_sample=[80],
        dst_ips_sample=["192.168.56.20"],
    )

    alerts, _ = engine.analyze([port_scan_win, syn_flood_win])
    categories = {a.category for a in alerts}
    assert "port_scan" in categories
    assert "syn_flood" in categories

    store = AlertStore(
        jsonl_path=tmp_path / "alerts.jsonl",
        sqlite_path=tmp_path / "netpulse.db",
    )
    store.persist(alerts, run_label="unit_test")
    lines = (tmp_path / "alerts.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == len(alerts)
    assert json.loads(lines[0])["reasons"]

    with sqlite3.connect(tmp_path / "netpulse.db") as conn:
        count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        assert count == len(alerts)


def test_arp_spoofing_indicator() -> None:
    monitor = ArpSpoofingMonitor()
    pkts = [
        ParsedPacket(
            timestamp=1.0,
            length=42,
            protocol="ARP",
            src_mac="aa:aa:aa:aa:aa:01",
            arp_op=2,
            arp_psrc="192.168.56.1",
            arp_hwsrc="aa:aa:aa:aa:aa:01",
        ),
        # Legitimate repeat -> no alert
        ParsedPacket(
            timestamp=2.0,
            length=42,
            protocol="ARP",
            src_mac="aa:aa:aa:aa:aa:01",
            arp_op=2,
            arp_psrc="192.168.56.1",
            arp_hwsrc="aa:aa:aa:aa:aa:01",
        ),
        # Mapping change -> suspicious indicator alert
        ParsedPacket(
            timestamp=3.0,
            length=42,
            protocol="ARP",
            src_mac="bb:bb:bb:bb:bb:99",
            arp_op=2,
            arp_psrc="192.168.56.1",
            arp_hwsrc="bb:bb:bb:bb:bb:99",
        ),
    ]
    alerts = monitor.process_packets(pkts)
    assert len(alerts) == 1
    assert alerts[0].category == "arp_spoofing_indicator"
    assert "mapping changed" in alerts[0].reasons[0].lower()

    # 0.0.0.0 RFC 5227 probe should be ignored
    probe_alerts = monitor.process_packets(
        [
            ParsedPacket(
                timestamp=4.0,
                length=42,
                protocol="ARP",
                src_mac="cc:cc:cc:cc:cc:cc",
                arp_op=1,
                arp_psrc="0.0.0.0",
                arp_hwsrc="cc:cc:cc:cc:cc:cc",
            )
        ]
    )
    assert probe_alerts == []


def test_completed_high_syn_traffic_does_not_trigger_syn_flood() -> None:
    baseline = _benign_baseline()
    z_det = ZScoreDetector(baseline, z_threshold=3.0, min_windows=5)
    engine = DetectionEngine(z_det, DetectorsConfig(), window_seconds=10.0)

    legit_busy_win = WindowFeatures(
        window_index=12,
        window_start=120.0,
        window_end=130.0,
        src_ip="192.168.56.10",
        packet_count=600,
        total_bytes=48000,
        packets_per_sec=60.0,
        bytes_per_sec=4800.0,
        unique_dst_ips=1,
        unique_dst_ports=1,
        tcp_syn_count=200,
        tcp_syn_ack_count=0,
        tcp_rst_count=0,
        tcp_conn_attempts=200,
        tcp_completed_handshakes=200,
        tcp_incomplete_handshakes=0,
        tcp_completion_ratio=1.0,
        iat_mean=0.05,
        iat_std=0.01,
    )
    alerts, _ = engine.analyze([legit_busy_win])
    categories = {a.category for a in alerts}
    assert "syn_flood" not in categories
    assert "port_scan" not in categories
    assert "statistical_anomaly" in categories
