"""Tests for CLI argument handling and end-to-end offline subcommands."""

from __future__ import annotations

import json
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from netpulse.cli import main


def test_cli_train_analyze_evaluate_and_error_handling(tmp_path: Path, capsys) -> None:
    train_pcap = tmp_path / "train.pcap"
    eval_pcap = tmp_path / "eval_scan.pcap"
    baseline_json = tmp_path / "baseline.json"
    manifest_json = tmp_path / "manifest.json"
    eval_dir = tmp_path / "eval_out"

    # Build 6 benign windows for baseline
    train_pkts = []
    for w in range(6):
        for k in range(3):
            t0 = 1000.0 + w * 10.0 + k
            s = Ether() / IP(src="10.0.0.10", dst="10.0.0.20") / TCP(sport=40000 + k, dport=80, flags="S", seq=100 + k)
            sa = Ether() / IP(src="10.0.0.20", dst="10.0.0.10") / TCP(sport=80, dport=40000 + k, flags="SA", seq=200, ack=101 + k)
            a = Ether() / IP(src="10.0.0.10", dst="10.0.0.20") / TCP(sport=40000 + k, dport=80, flags="A", seq=101 + k, ack=201)
            s.time, sa.time, a.time = t0, t0 + 0.01, t0 + 0.02
            train_pkts.extend([s, sa, a])
    wrpcap(str(train_pcap), train_pkts)

    # Build port-scan eval pcap
    scan_pkts = []
    for idx, port in enumerate(range(20, 45)):
        p = Ether() / IP(src="10.0.0.50", dst="10.0.0.20") / TCP(sport=50000 + idx, dport=port, flags="S", seq=500 + idx)
        p.time = 2000.0 + idx * 0.1
        scan_pkts.append(p)
    wrpcap(str(eval_pcap), scan_pkts)

    assert main(["train-baseline", "--pcap", str(train_pcap), "--out", str(baseline_json)]) == 0
    assert baseline_json.exists()

    assert main(["analyze", "--pcap", str(eval_pcap), "--baseline", str(baseline_json)]) == 0
    out = capsys.readouterr().out
    assert "port_scan" in out

    manifest_json.write_text(
        json.dumps(
            [
                {
                    "experiment_id": "cli_exp_01",
                    "traffic_category": "attack",
                    "capture_file": str(eval_pcap),
                    "ground_truth_label": 1,
                    "attack_type": "port_scan",
                    "target_src_ip": "10.0.0.50",
                }
            ]
        ),
        encoding="utf-8",
    )
    assert main(
        [
            "evaluate",
            "--manifest",
            str(manifest_json),
            "--baseline",
            str(baseline_json),
            "--out-dir",
            str(eval_dir),
        ]
    ) == 0
    assert (eval_dir / "evaluation_summary.json").exists()

    # Error handling checks
    assert main(["analyze"]) == 2
    assert main(["analyze", "--pcap", str(eval_pcap), "--live"]) == 2
    assert main(["analyze", "--pcap", str(tmp_path / "missing.pcap")]) == 2
    assert main(["analyze", "--pcap", str(eval_pcap), "--baseline", str(tmp_path / "missing.json")]) == 2
    assert main(["analyze", "--pcap", str(eval_pcap), "--z-threshold", "-1"]) == 2
