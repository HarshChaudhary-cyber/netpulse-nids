"""Core data models for NetPulse pipeline stages."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional


@dataclass(slots=True)
class ParsedPacket:
    """Normalized packet representation extracted from Scapy/PCAP layers."""

    timestamp: float
    length: int
    protocol: str
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    eth_type: Optional[int] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[str] = None
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None
    is_syn: bool = False
    is_syn_ack: bool = False
    is_ack: bool = False
    is_rst: bool = False
    is_fin: bool = False
    arp_op: Optional[int] = None
    arp_psrc: Optional[str] = None
    arp_hwsrc: Optional[str] = None
    arp_pdst: Optional[str] = None
    arp_hwdst: Optional[str] = None


@dataclass(slots=True)
class CaptureStats:
    """Telemetry describing capture and processing performance."""

    source: str
    packets_captured: int = 0
    packets_processed: int = 0
    packets_dropped: Optional[int] = None
    parse_errors: int = 0
    elapsed_seconds: float = 0.0
    interrupted: bool = False

    @property
    def throughput_pps(self) -> float:
        if self.elapsed_seconds <= 0:
            return 0.0
        return self.packets_processed / self.elapsed_seconds

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["throughput_pps"] = round(self.throughput_pps, 2)
        return data


@dataclass(slots=True)
class WindowFeatures:
    """Aggregated traffic features for one (source IP, time window) slice."""

    window_index: int
    window_start: float
    window_end: float
    src_ip: str
    packet_count: int
    total_bytes: int
    packets_per_sec: float
    bytes_per_sec: float
    unique_dst_ips: int
    unique_dst_ports: int
    tcp_syn_count: int
    tcp_syn_ack_count: int
    tcp_rst_count: int
    tcp_conn_attempts: int
    tcp_completed_handshakes: int
    tcp_incomplete_handshakes: int
    tcp_completion_ratio: float
    iat_mean: float
    iat_std: float
    dst_ports_sample: list[int] = field(default_factory=list)
    dst_ips_sample: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class FeatureScore:
    """Explainable per-feature anomaly score against a learned normal baseline."""

    feature: str
    observed: float
    baseline_mean: Optional[float]
    baseline_std: Optional[float]
    z_score: Optional[float]
    abs_z_score: Optional[float]
    mad_z_score: Optional[float]
    status: str
    note: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Alert:
    """Explainable security alert produced by statistical or behavioral detectors."""

    alert_id: str
    timestamp: float
    window_start: float
    window_end: float
    src_ip: str
    category: str
    severity: str
    reasons: list[str]
    confidence_note: str
    feature_scores: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
