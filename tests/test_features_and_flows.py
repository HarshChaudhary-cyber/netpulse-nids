"""Tests for windowed feature extraction and bidirectional TCP handshake tracking."""

from __future__ import annotations

import math

from netpulse.features import extract_window_features
from netpulse.models import ParsedPacket


def _tcp_pkt(
    ts: float,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: str,
    seq: int = 0,
    ack: int = 0,
    length: int = 64,
) -> ParsedPacket:
    return ParsedPacket(
        timestamp=ts,
        length=length,
        protocol="TCP",
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=sport,
        dst_port=dport,
        tcp_flags=flags,
        tcp_seq=seq,
        tcp_ack=ack,
        is_syn=("S" in flags and "A" not in flags),
        is_syn_ack=("S" in flags and "A" in flags),
        is_ack=("A" in flags),
        is_rst=("R" in flags),
        is_fin=("F" in flags),
    )


def test_bidirectional_handshake_does_not_conflate_unrelated_syn_ack() -> None:
    pkts = [
        # Genuine connection 1: 10.0.0.1:40001 -> 10.0.0.2:80
        _tcp_pkt(10.0, "10.0.0.1", "10.0.0.2", 40001, 80, "S", seq=100),
        _tcp_pkt(10.1, "10.0.0.2", "10.0.0.1", 80, 40001, "SA", seq=500, ack=101),
        _tcp_pkt(10.2, "10.0.0.1", "10.0.0.2", 40001, 80, "A", seq=101, ack=501),
        # Unrelated SYN from 10.0.0.1:40002 -> 10.0.0.2:8080 (no reply from 8080!)
        _tcp_pkt(11.0, "10.0.0.1", "10.0.0.2", 40002, 8080, "S", seq=200),
        # Unrelated stray SYN-ACK from a different IP/port (must NOT match 40002->8080)
        _tcp_pkt(11.1, "10.0.0.99", "10.0.0.1", 443, 40002, "SA", seq=900, ack=201),
        _tcp_pkt(11.2, "10.0.0.1", "10.0.0.2", 40002, 8080, "A", seq=201, ack=901),
    ]

    windows = extract_window_features(pkts, window_seconds=10.0, origin_timestamp=10.0)
    by_ip = {w.src_ip: w for w in windows}

    client = by_ip["10.0.0.1"]
    assert client.tcp_syn_count == 2
    assert client.tcp_conn_attempts == 2
    assert client.tcp_completed_handshakes == 1
    assert client.tcp_incomplete_handshakes == 1
    assert math.isclose(client.tcp_completion_ratio, 0.5, rel_tol=1e-6)


def test_window_aggregation_and_iat_calculations() -> None:
    pkts = [
        _tcp_pkt(100.0, "192.168.56.10", "192.168.56.20", 1111, 22, "S", length=60),
        _tcp_pkt(101.0, "192.168.56.10", "192.168.56.20", 1112, 80, "S", length=100),
        _tcp_pkt(103.0, "192.168.56.10", "192.168.56.21", 1113, 443, "S", length=140),
        # Next 10s window
        _tcp_pkt(112.0, "192.168.56.10", "192.168.56.20", 1114, 22, "R", length=54),
    ]
    windows = extract_window_features(pkts, window_seconds=10.0, origin_timestamp=100.0)
    assert len(windows) == 2

    w0 = windows[0]
    assert w0.window_index == 0
    assert w0.packet_count == 3
    assert w0.total_bytes == 300
    assert math.isclose(w0.packets_per_sec, 0.3)
    assert math.isclose(w0.bytes_per_sec, 30.0)
    assert w0.unique_dst_ips == 2
    assert w0.unique_dst_ports == 3
    # IATs are [1.0, 2.0] -> mean=1.5, std=0.5
    assert math.isclose(w0.iat_mean, 1.5)
    assert math.isclose(w0.iat_std, 0.5)

    w1 = windows[1]
    assert w1.window_index == 1
    assert w1.packet_count == 1
    assert w1.tcp_rst_count == 1
    assert w1.iat_mean == 0.0
    assert w1.iat_std == 0.0


def test_retransmitted_syn_and_duplicate_ack_do_not_corrupt_handshake_ratio() -> None:
    pkts = [
        # Initial SYN + retransmitted SYN (same 4-tuple and seq=1000)
        _tcp_pkt(10.0, "10.0.0.1", "10.0.0.2", 51000, 443, "S", seq=1000),
        _tcp_pkt(10.3, "10.0.0.1", "10.0.0.2", 51000, 443, "S", seq=1000),
        # Server SYN-ACK + duplicate SYN-ACK
        _tcp_pkt(10.4, "10.0.0.2", "10.0.0.1", 443, 51000, "SA", seq=2000, ack=1001),
        _tcp_pkt(10.45, "10.0.0.2", "10.0.0.1", 443, 51000, "SA", seq=2000, ack=1001),
        # Client ACK + duplicate ACK
        _tcp_pkt(10.5, "10.0.0.1", "10.0.0.2", 51000, 443, "A", seq=1001, ack=2001),
        _tcp_pkt(10.6, "10.0.0.1", "10.0.0.2", 51000, 443, "A", seq=1001, ack=2001),
    ]
    windows = extract_window_features(pkts, window_seconds=10.0, origin_timestamp=10.0)
    client = next(w for w in windows if w.src_ip == "10.0.0.1")

    # Wire SYN count reflects 2 SYNs observed, but connection tracker treats it as 1 attempt.
    assert client.tcp_syn_count == 2
    assert client.tcp_conn_attempts == 1
    assert client.tcp_completed_handshakes == 1
    assert client.tcp_incomplete_handshakes == 0
    assert math.isclose(client.tcp_completion_ratio, 1.0)
