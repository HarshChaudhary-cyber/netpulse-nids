"""Configuration loading and validation for NetPulse."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

DEFAULT_MONITORED_FEATURES = [
    "packet_count",
    "total_bytes",
    "packets_per_sec",
    "bytes_per_sec",
    "unique_dst_ips",
    "unique_dst_ports",
    "tcp_syn_count",
    "tcp_syn_ack_count",
    "tcp_rst_count",
    "tcp_conn_attempts",
    "iat_mean",
    "iat_std",
]


@dataclass
class CaptureConfig:
    interface: Optional[str] = None
    bpf_filter: str = ""
    promisc: bool = True
    timeout_seconds: Optional[float] = None
    packet_limit: Optional[int] = None


@dataclass
class WindowingConfig:
    window_seconds: float = 10.0


@dataclass
class BaselineConfig:
    path: str = "data/baselines/normal_baseline.json"
    min_windows: int = 5
    zero_std_epsilon: float = 1e-6
    fallback_std: float = 1.0


@dataclass
class AnomalyConfig:
    z_threshold: float = 3.0
    enable_mad_comparison: bool = True
    mad_threshold: float = 3.5
    monitored_features: list[str] = field(default_factory=lambda: list(DEFAULT_MONITORED_FEATURES))


@dataclass
class PortScanConfig:
    enabled: bool = True
    min_unique_dst_ports: int = 15
    min_syn_count: int = 10
    min_z_score: float = 3.0
    max_completion_ratio: float = 0.35


@dataclass
class SynFloodConfig:
    enabled: bool = True
    min_syn_per_sec: float = 15.0
    min_syn_count: int = 50
    min_z_score: float = 3.0
    max_completion_ratio: float = 0.20


@dataclass
class ArpSpoofingConfig:
    enabled: bool = True
    alert_on_mac_change: bool = True
    alert_on_gratuitous_conflict: bool = True


@dataclass
class DetectorsConfig:
    port_scan: PortScanConfig = field(default_factory=PortScanConfig)
    syn_flood: SynFloodConfig = field(default_factory=SynFloodConfig)
    arp_spoofing: ArpSpoofingConfig = field(default_factory=ArpSpoofingConfig)


@dataclass
class StorageConfig:
    alerts_jsonl_path: str = "outputs/alerts.jsonl"
    sqlite_db_path: str = "outputs/netpulse.db"


@dataclass
class EvaluationConfig:
    thresholds: list[float] = field(default_factory=lambda: [1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 5.0, 6.0])
    results_dir: str = "outputs/evaluation"


@dataclass
class NetPulseConfig:
    capture: CaptureConfig = field(default_factory=CaptureConfig)
    windowing: WindowingConfig = field(default_factory=WindowingConfig)
    baseline: BaselineConfig = field(default_factory=BaselineConfig)
    anomaly: AnomalyConfig = field(default_factory=AnomalyConfig)
    detectors: DetectorsConfig = field(default_factory=DetectorsConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    evaluation: EvaluationConfig = field(default_factory=EvaluationConfig)


def _merge_dataclass(cls: type[Any], raw: Optional[dict[str, Any]]) -> Any:
    if not raw:
        return cls()
    valid_keys = {f for f in cls.__dataclass_fields__}
    filtered = {k: v for k, v in raw.items() if k in valid_keys}
    return cls(**filtered)


def load_config(path: Optional[str | Path] = None) -> NetPulseConfig:
    """Load configuration from YAML file, falling back to defaults."""
    if path is None:
        return NetPulseConfig()

    cfg_path = Path(path)
    if not cfg_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {cfg_path}")

    with cfg_path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    detectors_raw = raw.get("detectors") or {}
    detectors = DetectorsConfig(
        port_scan=_merge_dataclass(PortScanConfig, detectors_raw.get("port_scan")),
        syn_flood=_merge_dataclass(SynFloodConfig, detectors_raw.get("syn_flood")),
        arp_spoofing=_merge_dataclass(ArpSpoofingConfig, detectors_raw.get("arp_spoofing")),
    )

    cfg = NetPulseConfig(
        capture=_merge_dataclass(CaptureConfig, raw.get("capture")),
        windowing=_merge_dataclass(WindowingConfig, raw.get("windowing")),
        baseline=_merge_dataclass(BaselineConfig, raw.get("baseline")),
        anomaly=_merge_dataclass(AnomalyConfig, raw.get("anomaly")),
        detectors=detectors,
        storage=_merge_dataclass(StorageConfig, raw.get("storage")),
        evaluation=_merge_dataclass(EvaluationConfig, raw.get("evaluation")),
    )

    if cfg.windowing.window_seconds <= 0:
        raise ValueError("windowing.window_seconds must be positive")
    if cfg.anomaly.z_threshold <= 0:
        raise ValueError("anomaly.z_threshold must be positive")
    return cfg
