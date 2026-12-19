"""Tests for evaluation metrics, threshold sweep, and plotting."""

from __future__ import annotations

import math
from pathlib import Path

from netpulse.baseline import fit_baseline
from netpulse.evaluation import (
    compute_classification_metrics,
    evaluate_labeled_windows,
    plot_threshold_metrics,
)
from netpulse.models import WindowFeatures


def _win(idx: int, pkts: int, ports: int, syns: int, ratio: float = 1.0) -> WindowFeatures:
    completed = int(round(syns * ratio))
    return WindowFeatures(
        window_index=idx,
        window_start=idx * 10.0,
        window_end=(idx + 1) * 10.0,
        src_ip=f"192.168.56.{10 + idx}",
        packet_count=pkts,
        total_bytes=pkts * 80,
        packets_per_sec=pkts / 10.0,
        bytes_per_sec=pkts * 8.0,
        unique_dst_ips=1,
        unique_dst_ports=ports,
        tcp_syn_count=syns,
        tcp_syn_ack_count=0,
        tcp_rst_count=0,
        tcp_conn_attempts=syns,
        tcp_completed_handshakes=completed,
        tcp_incomplete_handshakes=syns - completed,
        tcp_completion_ratio=ratio,
        iat_mean=0.2,
        iat_std=0.05,
    )


def test_classification_metrics_exact() -> None:
    m = compute_classification_metrics([1, 1, 0, 0, 1], [1, 0, 1, 0, 1], threshold=3.0)
    assert m.tp == 2
    assert m.fp == 1
    assert m.tn == 1
    assert m.fn == 1
    assert math.isclose(m.precision, 2 / 3, rel_tol=1e-4)
    assert math.isclose(m.recall, 2 / 3, rel_tol=1e-4)
    assert math.isclose(m.false_positive_rate, 0.5, rel_tol=1e-4)


def test_threshold_sweep_and_plots(tmp_path: Path) -> None:
    train_wins = [_win(i, 12 + (i % 3), 2, 2 + (i % 2)) for i in range(6)]
    baseline = fit_baseline(train_wins, window_seconds=10.0)

    test_labeled = [
        (_win(20, 13, 2, 2, ratio=1.0), 0),
        (_win(21, 14, 2, 3, ratio=1.0), 0),
        (_win(22, 45, 30, 30, ratio=0.05), 1),
        (_win(23, 250, 1, 250, ratio=0.0), 1),
    ]
    sweep = evaluate_labeled_windows(test_labeled, baseline, thresholds=[2.0, 3.0, 5.0])
    assert len(sweep) == 3

    saved = plot_threshold_metrics(sweep, tmp_path / "plots")
    for path in saved.values():
        assert path.exists()
        assert path.stat().st_size > 0
