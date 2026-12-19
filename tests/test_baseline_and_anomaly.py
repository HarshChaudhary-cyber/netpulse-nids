"""Tests for baseline learning, persistence, and Z-score anomaly detection."""

from __future__ import annotations

import math
from pathlib import Path

from netpulse.anomaly import ZScoreDetector
from netpulse.baseline import TrafficBaseline, fit_baseline
from netpulse.models import WindowFeatures


def _make_window(
    idx: int,
    packet_count: int,
    unique_dst_ports: int = 2,
    tcp_syn_count: int = 2,
    tcp_rst_count: int = 0,
    iat_mean: float = 0.5,
) -> WindowFeatures:
    return WindowFeatures(
        window_index=idx,
        window_start=idx * 10.0,
        window_end=(idx + 1) * 10.0,
        src_ip="192.168.56.10",
        packet_count=packet_count,
        total_bytes=packet_count * 100,
        packets_per_sec=packet_count / 10.0,
        bytes_per_sec=packet_count * 10.0,
        unique_dst_ips=1,
        unique_dst_ports=unique_dst_ports,
        tcp_syn_count=tcp_syn_count,
        tcp_syn_ack_count=0,
        tcp_rst_count=tcp_rst_count,
        tcp_conn_attempts=tcp_syn_count,
        tcp_completed_handshakes=tcp_syn_count,
        tcp_incomplete_handshakes=0,
        tcp_completion_ratio=1.0,
        iat_mean=iat_mean,
        iat_std=0.05,
    )


def test_baseline_save_load_and_zscore_math(tmp_path: Path) -> None:
    benign_windows = [
        _make_window(0, packet_count=10),
        _make_window(1, packet_count=12),
        _make_window(2, packet_count=8),
        _make_window(3, packet_count=10),
        _make_window(4, packet_count=10),
    ]
    baseline = fit_baseline(
        benign_windows,
        feature_names=["packet_count", "tcp_rst_count", "iat_mean"],
        window_seconds=10.0,
        source="unit_test",
    )
    out = baseline.save(tmp_path / "baseline.json")
    loaded = TrafficBaseline.load(out)

    # mean = 10.0, sample std = sqrt((0+4+4+0+0)/4) = sqrt(2)
    assert math.isclose(loaded.features["packet_count"].mean, 10.0)
    assert math.isclose(loaded.features["packet_count"].std, math.sqrt(2.0), rel_tol=1e-6)
    assert loaded.features["tcp_rst_count"].std == 0.0

    detector = ZScoreDetector(loaded, z_threshold=3.0, min_windows=5, fallback_std=1.0)
    anomalous_win = _make_window(99, packet_count=20, tcp_rst_count=5, iat_mean=0.01)
    eval_res = detector.evaluate_window(anomalous_win)

    assert eval_res.is_anomalous is True
    by_feat = {s.feature: s for s in eval_res.all_scores}
    expected_z = (20.0 - 10.0) / math.sqrt(2.0)
    assert math.isclose(by_feat["packet_count"].z_score or 0.0, expected_z, rel_tol=1e-3)
    # median=10.0, values=[8,10,10,10,12] -> |x-median|=[2,0,0,0,2] -> mad=0 -> fallback_std=1.0
    assert by_feat["packet_count"].mad_z_score is not None
    assert math.isclose(by_feat["packet_count"].mad_z_score, 0.67448975 * 10.0 / 1.0, rel_tol=1e-3)
    assert by_feat["tcp_rst_count"].status == "anomalous"
    assert by_feat["tcp_rst_count"].z_score == 5.0  # fallback_std=1.0
    assert len(eval_res.reasons) >= 2


def test_insufficient_and_missing_baseline_features() -> None:
    benign_windows = [_make_window(0, packet_count=10), _make_window(1, packet_count=12)]
    baseline = fit_baseline(benign_windows, feature_names=["packet_count"])
    detector = ZScoreDetector(baseline, z_threshold=3.0, min_windows=5, monitored_features=["packet_count", "unique_dst_ports"])
    eval_res = detector.evaluate_window(_make_window(2, packet_count=100, unique_dst_ports=50))

    by_feat = {s.feature: s for s in eval_res.all_scores}
    assert by_feat["packet_count"].status == "insufficient_baseline"
    assert by_feat["unique_dst_ports"].status == "missing_feature"
    assert eval_res.is_anomalous is False
