"""Command-line interface for NetPulse."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Optional

from netpulse.alerts import AlertStore, format_alert_summary
from netpulse.anomaly import ZScoreDetector
from netpulse.baseline import TrafficBaseline, fit_baseline
from netpulse.capture import CaptureError, capture_live, list_interfaces, read_pcap
from netpulse.config import NetPulseConfig, load_config
from netpulse.detectors import DetectionEngine
from netpulse.evaluation import (
    LabeledCaptureSpec,
    evaluate_labeled_windows,
    run_capture_experiments,
    save_evaluation_artifacts,
)
from netpulse.features import extract_window_features


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netpulse",
        description="NetPulse: Explainable Statistical Network Intrusion Detection System",
    )
    parser.add_argument("--tui", action="store_true", help="Launch interactive Terminal UI")
    parser.add_argument("--config", default=None, help="Path to YAML config file (TUI mode)")
    parser.add_argument("--debug", action="store_true", help="Enable detailed diagnostics in TUI")
    sub = parser.add_subparsers(dest="command", required=False)

    sub.add_parser("interfaces", help="List available network interfaces")

    p_cap = sub.add_parser("capture", help="Capture live packets and optionally save to PCAP")
    p_cap.add_argument("--config", default=None, help="Path to YAML config file")
    p_cap.add_argument("--iface", default=None, help="Network interface name")
    p_cap.add_argument("--filter", default="", help="BPF capture filter")
    p_cap.add_argument("--count", type=int, default=50, help="Packet limit (default: 50)")
    p_cap.add_argument("--timeout", type=float, default=15.0, help="Timeout in seconds")

    p_train = sub.add_parser("train-baseline", help="Train normal traffic baseline from benign PCAP")
    p_train.add_argument("--pcap", required=True, help="Path to benign training PCAP")
    p_train.add_argument("--config", default=None, help="Path to YAML config file")
    p_train.add_argument("--out", default=None, help="Output baseline JSON path")

    p_analyze = sub.add_parser("analyze", help="Analyze PCAP or live traffic using NetPulse")
    p_analyze.add_argument("--pcap", default=None, help="Path to PCAP file for offline analysis")
    p_analyze.add_argument("--live", action="store_true", help="Capture live traffic instead of PCAP")
    p_analyze.add_argument("--iface", default=None, help="Live capture interface")
    p_analyze.add_argument("--filter", default="", help="BPF filter for live capture")
    p_analyze.add_argument("--count", type=int, default=None, help="Packet limit for live capture")
    p_analyze.add_argument("--timeout", type=float, default=20.0, help="Live capture timeout (s)")
    p_analyze.add_argument("--baseline", default=None, help="Path to trained baseline JSON")
    p_analyze.add_argument("--config", default=None, help="Path to YAML config file")
    p_analyze.add_argument("--z-threshold", type=float, default=None, help="Override Z-score threshold")
    p_analyze.add_argument("--save-alerts", action="store_true", help="Persist alerts to JSONL and SQLite")

    p_eval = sub.add_parser("evaluate", help="Run labeled capture experiments and threshold sweeps")
    p_eval.add_argument("--manifest", required=True, help="JSON manifest of labeled PCAP experiments")
    p_eval.add_argument("--baseline", required=True, help="Path to trained benign baseline JSON")
    p_eval.add_argument("--config", default=None, help="Path to YAML config file")
    p_eval.add_argument("--out-dir", default=None, help="Output directory for CSV/JSON/plots")

    return parser


def _cmd_interfaces() -> int:
    for idx, iface in enumerate(list_interfaces(), start=1):
        print(f"{idx}. {iface}")
    return 0


def _cmd_capture(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    iface = args.iface if args.iface is not None else cfg.capture.interface
    bpf = args.filter or cfg.capture.bpf_filter
    try:
        packets, stats = capture_live(
            interface=iface,
            bpf_filter=bpf,
            packet_limit=args.count,
            timeout_seconds=args.timeout,
            promisc=cfg.capture.promisc,
        )
    except CaptureError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    print(
        f"Captured={stats.packets_captured}, Processed={stats.packets_processed}, "
        f"Errors={stats.parse_errors}, Elapsed={stats.elapsed_seconds:.3f}s, "
        f"Throughput={stats.throughput_pps:.2f} pkt/s"
    )
    for pkt in packets[:10]:
        print(
            f"  t={pkt.timestamp:.4f} proto={pkt.protocol} "
            f"{pkt.src_ip or pkt.src_mac}:{pkt.src_port or '-'} -> "
            f"{pkt.dst_ip or pkt.dst_mac}:{pkt.dst_port or '-'} len={pkt.length}"
        )
    return 0


def _cmd_train_baseline(args: argparse.Namespace) -> int:
    try:
        cfg = load_config(args.config)
        packets, stats = read_pcap(args.pcap)
        windows = extract_window_features(packets, window_seconds=cfg.windowing.window_seconds)
        baseline = fit_baseline(
            windows=windows,
            feature_names=cfg.anomaly.monitored_features,
            window_seconds=cfg.windowing.window_seconds,
            source=str(args.pcap),
            metadata={"capture_stats": stats.to_dict()},
        )
    except (FileNotFoundError, CaptureError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    out_path = Path(args.out or cfg.baseline.path)
    baseline.save(out_path)
    print(
        f"Saved baseline to {out_path} "
        f"(windows={baseline.sample_count}, features={len(baseline.features)}, "
        f"packets={stats.packets_processed})"
    )
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    try:
        cfg: NetPulseConfig = load_config(args.config)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    if args.z_threshold is not None:
        if args.z_threshold <= 0:
            print("[ERROR] --z-threshold must be positive.", file=sys.stderr)
            return 2
        cfg.anomaly.z_threshold = args.z_threshold

    if bool(args.pcap) == bool(args.live):
        print("[ERROR] Provide exactly one of --pcap or --live.", file=sys.stderr)
        return 2

    if args.pcap:
        try:
            packets, stats = read_pcap(args.pcap)
        except (FileNotFoundError, CaptureError) as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2
    else:
        iface = args.iface if args.iface is not None else cfg.capture.interface
        try:
            packets, stats = capture_live(
                interface=iface,
                bpf_filter=args.filter or cfg.capture.bpf_filter,
                packet_limit=args.count or cfg.capture.packet_limit,
                timeout_seconds=args.timeout or cfg.capture.timeout_seconds,
                promisc=cfg.capture.promisc,
            )
        except CaptureError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2

    windows = extract_window_features(packets, window_seconds=cfg.windowing.window_seconds)
    baseline_path = args.baseline or cfg.baseline.path
    z_detector: Optional[ZScoreDetector] = None
    if args.baseline is not None and not Path(args.baseline).exists():
        print(f"[ERROR] Baseline file not found: {args.baseline}", file=sys.stderr)
        return 2
    if baseline_path and Path(baseline_path).exists():
        baseline = TrafficBaseline.load(baseline_path)
        z_detector = ZScoreDetector(
            baseline=baseline,
            z_threshold=cfg.anomaly.z_threshold,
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
    alerts, _ = engine.analyze(windows, packets=packets)

    print(
        f"Source={stats.source} | Captured={stats.packets_captured} | "
        f"Processed={stats.packets_processed} | Windows={len(windows)} | "
        f"Alerts={len(alerts)} | Throughput={stats.throughput_pps:.2f} pkt/s"
    )
    for alert in alerts:
        print(" - " + format_alert_summary(alert))

    if args.save_alerts:
        store = AlertStore(
            jsonl_path=cfg.storage.alerts_jsonl_path,
            sqlite_path=cfg.storage.sqlite_db_path,
        )
        saved = store.persist(
            alerts,
            run_label=stats.source,
            metadata={"capture_stats": stats.to_dict()},
        )
        print(f"Persisted alerts: {saved}")

    return 0


def _cmd_evaluate(args: argparse.Namespace) -> int:
    try:
        cfg = load_config(args.config)
        baseline = TrafficBaseline.load(args.baseline)
        manifest_path = Path(args.manifest)
        if not manifest_path.exists():
            raise FileNotFoundError(f"Manifest file not found: {manifest_path}")
        manifest_raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        specs = [LabeledCaptureSpec(**item) for item in manifest_raw]
        exp_df, labeled_windows, _ = run_capture_experiments(specs, baseline, cfg)
    except (FileNotFoundError, CaptureError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    thresh_metrics = evaluate_labeled_windows(
        labeled_windows=labeled_windows,
        baseline=baseline,
        thresholds=cfg.evaluation.thresholds,
        detectors_cfg=cfg.detectors,
        min_windows=cfg.baseline.min_windows,
        zero_std_epsilon=cfg.baseline.zero_std_epsilon,
        fallback_std=cfg.baseline.fallback_std,
    )
    out_dir = Path(args.out_dir or cfg.evaluation.results_dir)
    artifacts = save_evaluation_artifacts(
        exp_df,
        thresh_metrics,
        out_dir,
        baseline_windows=baseline.sample_count,
    )

    total_pkts = int(exp_df["packets_processed"].sum()) if not exp_df.empty else 0
    print(
        f"Dataset Summary: sessions={len(exp_df)}, packets={total_pkts}, "
        f"baseline_windows={baseline.sample_count}, "
        f"evaluated_windows={len(labeled_windows)}"
    )
    print("Experiment Summary:")
    print(exp_df.to_string(index=False))
    print("\nThreshold Sweep:")
    for m in thresh_metrics:
        print(
            f"  z={m.threshold:.1f} | TP={m.tp} FP={m.fp} TN={m.tn} FN={m.fn} | "
            f"P={m.precision:.3f} R={m.recall:.3f} F1={m.f1_score:.3f} FPR={m.false_positive_rate:.3f}"
        )
    print(f"\nSaved evaluation artifacts in {out_dir}: {list(artifacts.keys())}")
    return 0


def _launch_tui(config_path: Optional[str] = None, debug: bool = False) -> int:
    try:
        from netpulse.ui import run_tui
    except ImportError as exc:
        print(
            f"[ERROR] Terminal UI dependencies (textual, rich) are missing: {exc}. "
            "Install them with: pip install -r requirements.txt",
            file=sys.stderr,
        )
        return 2
    try:
        return run_tui(config_path=config_path, debug=debug)
    except KeyboardInterrupt:
        return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.tui or args.command is None:
        return _launch_tui(config_path=args.config, debug=args.debug)
    if args.command == "interfaces":
        return _cmd_interfaces()
    if args.command == "capture":
        return _cmd_capture(args)
    if args.command == "train-baseline":
        return _cmd_train_baseline(args)
    if args.command == "analyze":
        return _cmd_analyze(args)
    if args.command == "evaluate":
        return _cmd_evaluate(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
