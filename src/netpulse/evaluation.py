"""Scientific evaluation, threshold sweeps, performance profiling, and plots."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import time
import tracemalloc
from typing import Any, Iterable, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from netpulse.anomaly import ZScoreDetector
from netpulse.baseline import TrafficBaseline
from netpulse.capture import read_pcap
from netpulse.config import DetectorsConfig, NetPulseConfig
from netpulse.detectors import DetectionEngine
from netpulse.features import extract_window_features
from netpulse.models import Alert, WindowFeatures


@dataclass(slots=True)
class ClassificationMetrics:
    """Standard intrusion detection classification metrics."""

    threshold: float
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    accuracy: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class LabeledCaptureSpec:
    """Metadata describing a separate labeled capture session for evaluation."""

    experiment_id: str
    traffic_category: str
    capture_file: str
    ground_truth_label: int  # 0 = benign, 1 = attack
    attack_type: str  # "none", "port_scan", "syn_flood", "arp_spoofing_indicator", etc.
    target_src_ip: Optional[str] = None


def compute_classification_metrics(
    y_true: Iterable[int],
    y_pred: Iterable[int],
    threshold: float = 0.0,
) -> ClassificationMetrics:
    """Compute TP, FP, TN, FN, precision, recall, F1, FPR, and accuracy."""
    truth = list(y_true)
    pred = list(y_pred)
    if len(truth) != len(pred):
        raise ValueError("y_true and y_pred must have equal length")

    tp = sum(1 for t, p in zip(truth, pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(truth, pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(truth, pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(truth, pred) if t == 1 and p == 0)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        2.0 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / len(truth) if truth else 0.0

    return ClassificationMetrics(
        threshold=threshold,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        accuracy=round(accuracy, 4),
    )


def evaluate_labeled_windows(
    labeled_windows: list[tuple[WindowFeatures, int]],
    baseline: TrafficBaseline,
    thresholds: list[float],
    detectors_cfg: Optional[DetectorsConfig] = None,
    min_windows: int = 5,
    zero_std_epsilon: float = 1e-6,
    fallback_std: float = 1.0,
) -> list[ClassificationMetrics]:
    """Run threshold sweep across labeled (WindowFeatures, label) samples."""
    cfg = detectors_cfg or DetectorsConfig()
    results: list[ClassificationMetrics] = []

    for thresh in thresholds:
        z_detector = ZScoreDetector(
            baseline=baseline,
            z_threshold=thresh,
            min_windows=min_windows,
            zero_std_epsilon=zero_std_epsilon,
            fallback_std=fallback_std,
        )
        # Scale attack detector Z-score gate together with the threshold sweep.
        scaled_cfg = DetectorsConfig(
            port_scan=type(cfg.port_scan)(
                enabled=cfg.port_scan.enabled,
                min_unique_dst_ports=cfg.port_scan.min_unique_dst_ports,
                min_syn_count=cfg.port_scan.min_syn_count,
                min_z_score=thresh,
                max_completion_ratio=cfg.port_scan.max_completion_ratio,
            ),
            syn_flood=type(cfg.syn_flood)(
                enabled=cfg.syn_flood.enabled,
                min_syn_per_sec=cfg.syn_flood.min_syn_per_sec,
                min_syn_count=cfg.syn_flood.min_syn_count,
                min_z_score=thresh,
                max_completion_ratio=cfg.syn_flood.max_completion_ratio,
            ),
            arp_spoofing=cfg.arp_spoofing,
        )
        engine = DetectionEngine(
            zscore_detector=z_detector,
            detectors_cfg=scaled_cfg,
            window_seconds=baseline.window_seconds,
        )

        y_true: list[int] = []
        y_pred: list[int] = []
        for win, label in labeled_windows:
            alerts, _ = engine.analyze([win])
            y_true.append(label)
            y_pred.append(1 if alerts else 0)

        results.append(compute_classification_metrics(y_true, y_pred, threshold=thresh))

    return results


def run_capture_experiments(
    specs: list[LabeledCaptureSpec],
    baseline: TrafficBaseline,
    cfg: NetPulseConfig,
) -> tuple[pd.DataFrame, list[tuple[WindowFeatures, int]], list[Alert]]:
    """Evaluate separate labeled PCAP sessions end-to-end with latency & memory metrics."""
    rows: list[dict[str, Any]] = []
    all_labeled_windows: list[tuple[WindowFeatures, int]] = []
    all_alerts: list[Alert] = []

    z_detector = ZScoreDetector(
        baseline=baseline,
        z_threshold=cfg.anomaly.z_threshold,
        min_windows=cfg.baseline.min_windows,
        zero_std_epsilon=cfg.baseline.zero_std_epsilon,
        fallback_std=cfg.baseline.fallback_std,
        monitored_features=cfg.anomaly.monitored_features,
        enable_mad_comparison=cfg.anomaly.enable_mad_comparison,
    )

    for spec in specs:
        tracemalloc.start()
        wall_t0 = time.perf_counter()
        cpu_t0 = time.process_time()

        packets, cap_stats = read_pcap(spec.capture_file)
        windows = extract_window_features(
            packets, window_seconds=cfg.windowing.window_seconds
        )
        engine = DetectionEngine(
            zscore_detector=z_detector,
            detectors_cfg=cfg.detectors,
            window_seconds=cfg.windowing.window_seconds,
        )
        alerts, evals = engine.analyze(windows, packets=packets)

        cpu_elapsed = time.process_time() - cpu_t0
        wall_elapsed = time.perf_counter() - wall_t0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # Assign window-level labels for the Z-score threshold sweep (flow/window scenarios).
        # Packet-level L2 ARP spoofing indicators are evaluated at session level via ArpSpoofingMonitor
        # rather than Z-score feature thresholds.
        if spec.attack_type != "arp_spoofing_indicator":
            for win in windows:
                if spec.ground_truth_label == 0:
                    win_label = 0
                elif spec.target_src_ip is not None:
                    win_label = 1 if win.src_ip == spec.target_src_ip else 0
                else:
                    win_label = 1
                all_labeled_windows.append((win, win_label))

        if spec.target_src_ip is not None:
            relevant_alerts = [a for a in alerts if a.src_ip == spec.target_src_ip]
        else:
            relevant_alerts = list(alerts)

        detected = 1 if relevant_alerts else 0
        alert_categories = sorted({a.category for a in relevant_alerts})
        max_z = max((e.max_z_score for e in evals), default=0.0)

        # Detection latency in capture-time (from first packet of target/capture to first alert)
        capture_start_ts = min((p.timestamp for p in packets), default=0.0)
        if spec.target_src_ip is not None:
            target_ts = [p.timestamp for p in packets if p.src_ip == spec.target_src_ip]
            if target_ts:
                capture_start_ts = min(target_ts)
        first_alert_ts = min((a.timestamp for a in relevant_alerts), default=None)
        detection_latency_s = (
            round(max(0.0, first_alert_ts - capture_start_ts), 4)
            if first_alert_ts is not None
            else None
        )

        rows.append(
            {
                "experiment_id": spec.experiment_id,
                "traffic_category": spec.traffic_category,
                "capture_file": spec.capture_file,
                "ground_truth_label": spec.ground_truth_label,
                "attack_type": spec.attack_type,
                "detection_result": detected,
                "alert_count": len(relevant_alerts),
                "alert_categories": ",".join(alert_categories) if alert_categories else "none",
                "max_z_score": round(max_z, 4),
                "packets_captured": cap_stats.packets_captured,
                "packets_processed": cap_stats.packets_processed,
                "parse_errors": cap_stats.parse_errors,
                "throughput_pps": round(
                    cap_stats.packets_processed / wall_elapsed if wall_elapsed > 0 else 0.0,
                    2,
                ),
                "wall_latency_ms": round(wall_elapsed * 1000.0, 2),
                "cpu_time_ms": round(cpu_elapsed * 1000.0, 2),
                "peak_memory_mb": round(peak_bytes / (1024 * 1024), 4),
                "detection_latency_s": detection_latency_s,
            }
        )
        all_alerts.extend(alerts)

    return pd.DataFrame(rows), all_labeled_windows, all_alerts


def plot_threshold_metrics(
    metrics: list[ClassificationMetrics],
    output_dir: str | Path,
) -> dict[str, Path]:
    """Generate Threshold vs Precision, Recall, and F1-score Matplotlib figures."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    thresholds = [m.threshold for m in metrics]
    precisions = [m.precision for m in metrics]
    recalls = [m.recall for m in metrics]
    f1s = [m.f1_score for m in metrics]
    fprs = [m.false_positive_rate for m in metrics]

    saved: dict[str, Path] = {}

    # 1. Combined Precision / Recall / F1-score curve
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.plot(thresholds, precisions, marker="o", linewidth=2, label="Precision")
    ax.plot(thresholds, recalls, marker="s", linewidth=2, label="Recall")
    ax.plot(thresholds, f1s, marker="^", linewidth=2, label="F1-score")
    ax.plot(thresholds, fprs, marker="x", linestyle="--", linewidth=1.5, label="False Positive Rate")
    ax.set_title("NetPulse Statistical Detection: Z-Score Threshold Sweep")
    ax.set_xlabel("Z-Score Threshold (z)")
    ax.set_ylabel("Metric Score (0.0 - 1.0)")
    ax.set_ylim(-0.05, 1.08)
    ax.grid(True, linestyle=":", alpha=0.6)
    ax.legend()
    combined_path = out_dir / "threshold_metrics_combined.png"
    fig.tight_layout()
    fig.savefig(combined_path, dpi=150)
    plt.close(fig)
    saved["combined"] = combined_path

    # 2. Individual plots requested by specification
    for name, values, ylabel in [
        ("threshold_vs_precision", precisions, "Precision"),
        ("threshold_vs_recall", recalls, "Recall"),
        ("threshold_vs_f1", f1s, "F1-score"),
    ]:
        fig_i, ax_i = plt.subplots(figsize=(7, 4.5))
        ax_i.plot(thresholds, values, marker="o", linewidth=2)
        ax_i.set_title(f"NetPulse: {ylabel} vs. Z-Score Threshold")
        ax_i.set_xlabel("Z-Score Threshold (z)")
        ax_i.set_ylabel(ylabel)
        ax_i.set_ylim(-0.05, 1.08)
        ax_i.grid(True, linestyle=":", alpha=0.6)
        p = out_dir / f"{name}.png"
        fig_i.tight_layout()
        fig_i.savefig(p, dpi=150)
        plt.close(fig_i)
        saved[name] = p

    return saved


def save_evaluation_artifacts(
    experiment_df: pd.DataFrame,
    threshold_metrics: list[ClassificationMetrics],
    output_dir: str | Path,
    baseline_windows: Optional[int] = None,
) -> dict[str, Path]:
    """Save CSV, JSON, and Matplotlib plots from experimental runs."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    exp_csv = out_dir / "experiment_results.csv"
    experiment_df.to_csv(exp_csv, index=False)

    thresh_df = pd.DataFrame([m.to_dict() for m in threshold_metrics])
    thresh_csv = out_dir / "threshold_sweep.csv"
    thresh_df.to_csv(thresh_csv, index=False)

    first_sweep = threshold_metrics[0] if threshold_metrics else None
    total_eval_windows = (
        (first_sweep.tp + first_sweep.fp + first_sweep.tn + first_sweep.fn)
        if first_sweep is not None
        else 0
    )
    dataset_summary = {
        "session_count": int(len(experiment_df)),
        "benign_sessions": int((experiment_df["ground_truth_label"] == 0).sum())
        if not experiment_df.empty
        else 0,
        "attack_sessions": int((experiment_df["ground_truth_label"] == 1).sum())
        if not experiment_df.empty
        else 0,
        "total_packets_processed": int(experiment_df["packets_processed"].sum())
        if not experiment_df.empty
        else 0,
        "baseline_training_windows": baseline_windows,
        "threshold_sweep_windows_total": total_eval_windows,
        "threshold_sweep_positive_windows": (first_sweep.tp + first_sweep.fn)
        if first_sweep is not None
        else 0,
        "threshold_sweep_negative_windows": (first_sweep.tn + first_sweep.fp)
        if first_sweep is not None
        else 0,
    }

    summary_json = out_dir / "evaluation_summary.json"
    summary_payload = {
        "dataset_summary": dataset_summary,
        "experiments": experiment_df.to_dict(orient="records"),
        "threshold_sweep": [m.to_dict() for m in threshold_metrics],
    }
    summary_json.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

    plots = plot_threshold_metrics(threshold_metrics, out_dir)
    return {
        "experiment_csv": exp_csv,
        "threshold_csv": thresh_csv,
        "summary_json": summary_json,
        **plots,
    }
