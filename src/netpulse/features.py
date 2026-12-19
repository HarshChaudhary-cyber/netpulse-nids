"""Flow tracking and windowed statistical feature extraction."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, Optional

import numpy as np

from netpulse.models import ParsedPacket, WindowFeatures


@dataclass(slots=True)
class _TcpHandshakeState:
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    window_index: int
    syn_timestamp: float
    syn_seq: Optional[int]
    syn_ack_seen: bool = False
    completed: bool = False
    rst_seen: bool = False


class TcpConnectionTracker:
    """Bidirectional TCP handshake tracker keyed by exact 4-tuple endpoints.

    Tracks client-initiated SYN -> server SYN-ACK -> client ACK handshakes
    without conflating unrelated SYN and SYN-ACK packets.
    """

    def __init__(self) -> None:
        self._active: dict[tuple[str, int, str, int], _TcpHandshakeState] = {}
        self.attempts: list[_TcpHandshakeState] = []

    def observe(self, pkt: ParsedPacket, window_index: int) -> None:
        if pkt.protocol != "TCP" or not pkt.src_ip or not pkt.dst_ip:
            return
        if pkt.src_port is None or pkt.dst_port is None:
            return

        if pkt.is_syn:
            key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
            existing = self._active.get(key)
            # Treat identical in-flight SYN (same 4-tuple and seq) as a retransmission,
            # not a separate failed connection attempt.
            if (
                existing is not None
                and not existing.completed
                and not existing.rst_seen
                and existing.syn_seq == pkt.tcp_seq
            ):
                return
            state = _TcpHandshakeState(
                client_ip=pkt.src_ip,
                client_port=pkt.src_port,
                server_ip=pkt.dst_ip,
                server_port=pkt.dst_port,
                window_index=window_index,
                syn_timestamp=pkt.timestamp,
                syn_seq=pkt.tcp_seq,
            )
            self._active[key] = state
            self.attempts.append(state)
            return

        if pkt.is_syn_ack:
            # Must match the exact reverse 4-tuple of an initiated SYN.
            rev_key = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)
            state = self._active.get(rev_key)
            if state is None or state.syn_ack_seen:
                return
            if state.syn_seq is not None and pkt.tcp_ack is not None:
                if state.syn_seq != 0 or pkt.tcp_ack != 0:
                    expected_ack = (state.syn_seq + 1) & 0xFFFFFFFF
                    if pkt.tcp_ack != expected_ack:
                        return
            state.syn_ack_seen = True
            return

        if pkt.is_rst:
            fwd_key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
            rev_key = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)
            if fwd_key in self._active:
                self._active[fwd_key].rst_seen = True
            elif rev_key in self._active:
                self._active[rev_key].rst_seen = True
            return

        if pkt.is_ack:
            fwd_key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
            state = self._active.get(fwd_key)
            if state is not None and state.syn_ack_seen and not state.completed:
                state.completed = True


def extract_window_features(
    packets: Iterable[ParsedPacket],
    window_seconds: float = 10.0,
    origin_timestamp: Optional[float] = None,
) -> list[WindowFeatures]:
    """Aggregate packets into fixed-length time windows grouped by source IP."""
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")

    sorted_packets = sorted(
        (p for p in packets if p.src_ip is not None),
        key=lambda p: p.timestamp,
    )
    if not sorted_packets:
        return []

    origin = origin_timestamp if origin_timestamp is not None else sorted_packets[0].timestamp

    buckets: dict[tuple[int, str], list[ParsedPacket]] = defaultdict(list)
    tracker = TcpConnectionTracker()

    for pkt in sorted_packets:
        win_idx = max(0, int((pkt.timestamp - origin) // window_seconds))
        assert pkt.src_ip is not None
        buckets[(win_idx, pkt.src_ip)].append(pkt)
        tracker.observe(pkt, window_index=win_idx)

    # Index bidirectional handshake outcomes by (window_index, client_ip).
    attempt_counts: dict[tuple[int, str], int] = defaultdict(int)
    completed_counts: dict[tuple[int, str], int] = defaultdict(int)
    for attempt in tracker.attempts:
        k = (attempt.window_index, attempt.client_ip)
        attempt_counts[k] += 1
        if attempt.completed:
            completed_counts[k] += 1

    results: list[WindowFeatures] = []
    for (win_idx, src_ip) in sorted(buckets.keys()):
        win_pkts = buckets[(win_idx, src_ip)]
        win_start = origin + win_idx * window_seconds
        win_end = win_start + window_seconds

        packet_count = len(win_pkts)
        total_bytes = sum(p.length for p in win_pkts)
        dst_ips = sorted({p.dst_ip for p in win_pkts if p.dst_ip})
        dst_ports = sorted({p.dst_port for p in win_pkts if p.dst_port is not None})

        tcp_syn_count = sum(1 for p in win_pkts if p.is_syn)
        tcp_syn_ack_count = sum(1 for p in win_pkts if p.is_syn_ack)
        tcp_rst_count = sum(1 for p in win_pkts if p.is_rst)

        attempts = attempt_counts.get((win_idx, src_ip), 0)
        completed = completed_counts.get((win_idx, src_ip), 0)
        incomplete = max(0, attempts - completed)
        completion_ratio = (completed / attempts) if attempts > 0 else 1.0

        if packet_count >= 2:
            timestamps = np.array([p.timestamp for p in win_pkts], dtype=np.float64)
            iats = np.diff(timestamps)
            iat_mean = float(np.mean(iats))
            iat_std = float(np.std(iats, ddof=0))
        else:
            iat_mean = 0.0
            iat_std = 0.0

        results.append(
            WindowFeatures(
                window_index=win_idx,
                window_start=round(win_start, 6),
                window_end=round(win_end, 6),
                src_ip=src_ip,
                packet_count=packet_count,
                total_bytes=total_bytes,
                packets_per_sec=packet_count / window_seconds,
                bytes_per_sec=total_bytes / window_seconds,
                unique_dst_ips=len(dst_ips),
                unique_dst_ports=len(dst_ports),
                tcp_syn_count=tcp_syn_count,
                tcp_syn_ack_count=tcp_syn_ack_count,
                tcp_rst_count=tcp_rst_count,
                tcp_conn_attempts=attempts,
                tcp_completed_handshakes=completed,
                tcp_incomplete_handshakes=incomplete,
                tcp_completion_ratio=completion_ratio,
                iat_mean=iat_mean,
                iat_std=iat_std,
                dst_ports_sample=dst_ports[:25],
                dst_ips_sample=dst_ips[:25],
            )
        )

    return results
