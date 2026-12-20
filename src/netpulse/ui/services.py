"""Clean integration layer connecting NetPulse TUI to existing NIDS modules."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Callable, Optional

from netpulse.alerts import AlertStore
from netpulse.anomaly import AnomalyEvaluation, ZScoreDetector
from netpulse.baseline import TrafficBaseline, fit_baseline
from netpulse.capture import (
    CaptureBackendDiagnostic,
    LiveCaptureBackendStatus,
    capture_live,
    diagnose_capture_backend,
    list_interfaces,
    read_pcap,
)
from netpulse.config import NetPulseConfig, load_config
from netpulse.detectors import DetectionEngine
from netpulse.evaluation import (
    LabeledCaptureSpec,
    evaluate_labeled_windows,
    run_capture_experiments,
    save_evaluation_artifacts,
)
from netpulse.features import extract_window_features
from netpulse.models import Alert, CaptureStats, ParsedPacket, WindowFeatures
from netpulse.protection import ProtectionManager, ProtectionPolicyConfig
from netpulse.protection.audit import ProtectionStore
from netpulse.protection.policy import get_local_host_ips


@dataclass
class PcapAnalysisResult:
    """Structured result returned to the UI from offline or live analysis."""

    source: str
    stats: CaptureStats
    windows: list[WindowFeatures]
    alerts: list[Alert]
    evaluations: list[AnomalyEvaluation]
    persisted_paths: Optional[dict[str, Optional[str]]] = None


@dataclass
class AppState:
    """Mutable session state shared across NetPulse TUI screens."""

    config_path: Optional[str] = None
    config: NetPulseConfig = field(default_factory=NetPulseConfig)
    baseline: Optional[TrafficBaseline] = None
    baseline_path: Optional[str] = None
    alerts: list[Alert] = field(default_factory=list)
    total_packets_processed: int = 0
    last_analysis_source: Optional[str] = None
    last_analysis_status: str = "Idle (no run yet)"
    last_capture_stats: Optional[CaptureStats] = None
    last_windows: list[WindowFeatures] = field(default_factory=list)
    active_capture: bool = False
    evaluation_summary: Optional[dict[str, Any]] = None
    debug: bool = False
    reviewed_alert_ids: set[str] = field(default_factory=set)
    protection: ProtectionManager = field(default_factory=ProtectionManager)


def initialize_app_state(
    config_path: Optional[str] = None,
    debug: bool = False,
) -> tuple[AppState, list[str]]:
    """Initialize UI state using existing config, baseline, alerts, and evaluation artifacts."""
    notices: list[str] = []

    resolved_cfg_path = config_path
    if resolved_cfg_path is None:
        default_cfg = Path("configs/netpulse.example.yaml")
        if default_cfg.exists():
            resolved_cfg_path = str(default_cfg)

    try:
        cfg = load_config(resolved_cfg_path)
    except Exception as exc:
        cfg = NetPulseConfig()
        notices.append(f"Config load warning ({resolved_cfg_path}): {exc}. Using defaults.")

    state = AppState(
        config_path=resolved_cfg_path,
        config=cfg,
        debug=debug,
        protection=ProtectionManager(
            store=ProtectionStore(
                sqlite_path=cfg.storage.sqlite_db_path,
                audit_jsonl_path="outputs/protection_audit.jsonl",
            ),
            policy_cfg=ProtectionPolicyConfig(mode="monitor_only"),
        ),
    )

    # Load existing baseline if present on disk (non-fatal if absent)
    b_path = Path(cfg.baseline.path)
    if b_path.exists():
        try:
            state.baseline = TrafficBaseline.load(b_path)
            state.baseline_path = str(b_path)
        except Exception as exc:
            notices.append(f"Existing baseline unreadable ({b_path}): {exc}")

    # Load existing persisted alerts if present (never fabricate alerts)
    state.alerts = load_persisted_alerts(
        jsonl_path=cfg.storage.alerts_jsonl_path,
        sqlite_path=cfg.storage.sqlite_db_path,
    )

    # Load existing evaluation summary if present
    state.evaluation_summary = load_existing_evaluation_summary(cfg.evaluation.results_dir)
    return state, notices


def discover_files(extensions: tuple[str, ...], roots: tuple[str, ...] = ("data", "outputs")) -> list[Path]:
    """Find matching files under local workspace directories."""
    found: list[Path] = []
    for root_name in roots:
        root = Path(root_name)
        if not root.exists():
            continue
        for p in sorted(root.rglob("*")):
            if p.is_file() and p.suffix.lower() in extensions:
                found.append(p)
    return found


def load_persisted_alerts(
    jsonl_path: Optional[str] = None,
    sqlite_path: Optional[str] = None,
    limit: int = 500,
) -> list[Alert]:
    """Load real alerts from SQLite or JSONL storage if available."""
    alerts: list[Alert] = []
    seen_ids: set[str] = set()

    if jsonl_path and Path(jsonl_path).exists():
        try:
            lines = Path(jsonl_path).read_text(encoding="utf-8").splitlines()
            for line in lines[-limit:]:
                line = line.strip()
                if not line:
                    continue
                raw = json.loads(line)
                aid = str(raw["alert_id"])
                if aid in seen_ids:
                    continue
                seen_ids.add(aid)
                alerts.append(
                    Alert(
                        alert_id=aid,
                        timestamp=float(raw["timestamp"]),
                        window_start=float(raw["window_start"]),
                        window_end=float(raw["window_end"]),
                        src_ip=str(raw["src_ip"]),
                        category=str(raw["category"]),
                        severity=str(raw["severity"]),
                        reasons=list(raw.get("reasons") or []),
                        confidence_note=str(raw.get("confidence_note") or ""),
                        feature_scores=list(raw.get("feature_scores") or []),
                        metadata=dict(raw.get("metadata") or {}),
                    )
                )
        except Exception:
            pass

    if not alerts and sqlite_path and Path(sqlite_path).exists():
        try:
            with sqlite3.connect(sqlite_path) as conn:
                rows = conn.execute(
                    """
                    SELECT alert_id, timestamp, window_start, window_end, src_ip,
                           category, severity, confidence_note, reasons_json,
                           feature_scores_json, metadata_json
                    FROM alerts
                    ORDER BY timestamp DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            for row in rows:
                alerts.append(
                    Alert(
                        alert_id=str(row[0]),
                        timestamp=float(row[1]),
                        window_start=float(row[2]),
                        window_end=float(row[3]),
                        src_ip=str(row[4]),
                        category=str(row[5]),
                        severity=str(row[6]),
                        confidence_note=str(row[7]),
                        reasons=json.loads(row[8]),
                        feature_scores=json.loads(row[9]),
                        metadata=json.loads(row[10]),
                    )
                )
        except Exception:
            pass

    return alerts


def load_existing_evaluation_summary(results_dir: str | Path) -> Optional[dict[str, Any]]:
    """Load saved evaluation_summary.json if it exists."""
    summary_path = Path(results_dir) / "evaluation_summary.json"
    if not summary_path.exists():
        return None
    try:
        return json.loads(summary_path.read_text(encoding="utf-8"))
    except Exception:
        return None


def get_backend_status(
    probe_socket: bool = False,
    refresh_windows_backend: bool = False,
    interface: Optional[str] = None,
) -> CaptureBackendDiagnostic:
    """Return live packet capture backend readiness and diagnostics."""
    return diagnose_capture_backend(
        interface=interface,
        probe_socket=probe_socket,
        refresh_windows_backend=refresh_windows_backend,
    )


def get_available_interfaces() -> list[str]:
    """Return available network interfaces safely."""
    try:
        return list_interfaces()
    except Exception:
        return []


def run_pcap_analysis(
    pcap_path: str | Path,
    baseline: Optional[TrafficBaseline],
    cfg: NetPulseConfig,
    z_threshold: Optional[float] = None,
    save_alerts: bool = False,
) -> PcapAnalysisResult:
    """Execute full offline PCAP analysis using existing NetPulse pipeline."""
    packets, stats = read_pcap(pcap_path)
    return _analyze_packets(
        packets=packets,
        stats=stats,
        baseline=baseline,
        cfg=cfg,
        z_threshold=z_threshold,
        save_alerts=save_alerts,
    )


def run_live_capture_analysis(
    interface: Optional[str],
    bpf_filter: str,
    packet_limit: Optional[int],
    timeout_seconds: Optional[float],
    baseline: Optional[TrafficBaseline],
    cfg: NetPulseConfig,
    stop_event: Optional[threading.Event] = None,
    on_packet: Optional[Callable[[ParsedPacket], None]] = None,
    save_alerts: bool = False,
    protection_manager: Optional[ProtectionManager] = None,
) -> PcapAnalysisResult:
    """Execute finite live capture via Scapy sniff() and analyze captured packets."""
    packets, stats = capture_live(
        interface=interface or None,
        bpf_filter=bpf_filter,
        packet_limit=packet_limit,
        timeout_seconds=timeout_seconds,
        promisc=cfg.capture.promisc,
        on_packet=None,
        stop_event=stop_event,
    )
    if on_packet is not None:
        for p in packets:
            on_packet(p)
    result = _analyze_packets(
        packets=packets,
        stats=stats,
        baseline=baseline,
        cfg=cfg,
        save_alerts=save_alerts,
    )
    if protection_manager is not None and protection_manager.policy_cfg.mode == "automatic":
        from netpulse.explanations import explain_alert

        for alert in result.alerts:
            protection_manager.process_alert_for_auto_protection(alert, explain_alert(alert))
    return result


def _enrich_alert_context(
    alerts: list[Alert],
    packets: list[ParsedPacket],
    stats: CaptureStats,
) -> None:
    """Attach observed packet/capture context without altering detection algorithms."""
    is_live = stats.source.startswith("live:")
    iface = stats.source.removeprefix("live:") if is_live else None
    local_ips = get_local_host_ips()

    mac_by_ip: dict[str, str] = {}
    protos_by_ip: dict[str, set[str]] = {}
    dsts_by_ip: dict[str, set[str]] = {}
    for pkt in packets:
        if not pkt.src_ip:
            continue
        if pkt.src_mac and pkt.src_ip not in mac_by_ip:
            mac_by_ip[pkt.src_ip] = pkt.src_mac
        protos_by_ip.setdefault(pkt.src_ip, set()).add(pkt.protocol)
        if pkt.dst_ip:
            dsts_by_ip.setdefault(pkt.src_ip, set()).add(pkt.dst_ip)

    for alert in alerts:
        meta = alert.metadata
        meta.setdefault("capture_location", stats.source)
        meta.setdefault("is_historical", not is_live)
        if iface and iface != "default":
            meta.setdefault("interface", iface)
        if alert.src_ip in mac_by_ip:
            meta.setdefault("source_mac", mac_by_ip[alert.src_ip])
        if alert.src_ip in protos_by_ip:
            meta.setdefault("protocols", sorted(protos_by_ip[alert.src_ip]))
        dsts = meta.get("dst_ips_sample") or sorted(dsts_by_ip.get(alert.src_ip, set()))
        if alert.src_ip in local_ips:
            direction = "outgoing"
        elif any(d in local_ips for d in dsts):
            direction = "incoming"
        else:
            direction = "unknown"
        meta.setdefault("traffic_direction", direction)


def _analyze_packets(
    packets: list[ParsedPacket],
    stats: CaptureStats,
    baseline: Optional[TrafficBaseline],
    cfg: NetPulseConfig,
    z_threshold: Optional[float] = None,
    save_alerts: bool = False,
) -> PcapAnalysisResult:
    threshold = z_threshold if z_threshold is not None else cfg.anomaly.z_threshold
    if threshold <= 0:
        raise ValueError("Z-score threshold must be positive.")

    windows = extract_window_features(packets, window_seconds=cfg.windowing.window_seconds)
    z_detector: Optional[ZScoreDetector] = None
    if baseline is not None:
        z_detector = ZScoreDetector(
            baseline=baseline,
            z_threshold=threshold,
            min_windows=cfg.baseline.min_windows,
            zero_std_epsilon=cfg.baseline.zero_std_epsilon,
            fallback_std=cfg.baseline.fallback_std,
            monitored_features=cfg.anomaly.monitored_features,
            enable_mad_comparison=cfg.anomaly.enable_mad_comparison,
        )

    engine = DetectionEngine(
        zscore_detector=z_detector,
        detectors_cfg=cfg.detectors,
        window_seconds=cfg.windowing.window_seconds,
    )
    alerts, evaluations = engine.analyze(windows, packets=packets)
    _enrich_alert_context(alerts, packets, stats)

    persisted: Optional[dict[str, Optional[str]]] = None
    if save_alerts:
        store = AlertStore(
            jsonl_path=cfg.storage.alerts_jsonl_path,
            sqlite_path=cfg.storage.sqlite_db_path,
        )
        persisted = store.persist(
            alerts,
            run_label=stats.source,
            metadata={"capture_stats": stats.to_dict()},
        )

    return PcapAnalysisResult(
        source=stats.source,
        stats=stats,
        windows=windows,
        alerts=alerts,
        evaluations=evaluations,
        persisted_paths=persisted,
    )


def train_baseline_from_pcap(
    pcap_path: str | Path,
    out_path: str | Path,
    window_seconds: float,
    feature_names: Optional[list[str]] = None,
) -> tuple[TrafficBaseline, CaptureStats, Path]:
    """Train and persist a normal baseline from a benign PCAP capture."""
    if window_seconds <= 0:
        raise ValueError("Window duration must be positive.")
    packets, stats = read_pcap(pcap_path)
    windows = extract_window_features(packets, window_seconds=window_seconds)
    baseline = fit_baseline(
        windows=windows,
        feature_names=feature_names,
        window_seconds=window_seconds,
        source=str(pcap_path),
        metadata={"capture_stats": stats.to_dict()},
    )
    saved_path = baseline.save(out_path)
    return baseline, stats, saved_path


def run_evaluation_suite(
    manifest_path: str | Path,
    baseline_path: str | Path,
    cfg: NetPulseConfig,
    out_dir: Optional[str | Path] = None,
) -> tuple[dict[str, Any], dict[str, Path]]:
    """Run existing offline evaluation suite and return saved summary + artifact paths."""
    m_path = Path(manifest_path)
    if not m_path.exists():
        raise FileNotFoundError(f"Evaluation manifest not found: {m_path}")

    baseline = TrafficBaseline.load(baseline_path)
    manifest_raw = json.loads(m_path.read_text(encoding="utf-8"))
    specs = [LabeledCaptureSpec(**item) for item in manifest_raw]

    exp_df, labeled_windows, _ = run_capture_experiments(specs, baseline, cfg)
    thresh_metrics = evaluate_labeled_windows(
        labeled_windows=labeled_windows,
        baseline=baseline,
        thresholds=cfg.evaluation.thresholds,
        detectors_cfg=cfg.detectors,
        min_windows=cfg.baseline.min_windows,
        zero_std_epsilon=cfg.baseline.zero_std_epsilon,
        fallback_std=cfg.baseline.fallback_std,
    )
    target_dir = Path(out_dir or cfg.evaluation.results_dir)
    artifacts = save_evaluation_artifacts(
        exp_df,
        thresh_metrics,
        target_dir,
        baseline_windows=baseline.sample_count,
    )
    summary = json.loads(artifacts["summary_json"].read_text(encoding="utf-8"))
    return summary, artifacts
