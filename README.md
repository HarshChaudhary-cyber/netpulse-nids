# NetPulse — Explainable Statistical Network Intrusion Detection System

**NetPulse** is an independent undergraduate cybersecurity and scientific software engineering prototype for network traffic monitoring, statistical feature engineering, normal-behavior baseline learning, and explainable anomaly detection.

> **Scope & Attribution Notice:** NetPulse is an independent educational research prototype. It was **not** developed for CERN, tested on CERN infrastructure, or validated at enterprise scale.

---

## 1. What NetPulse Is

NetPulse inspects packet traffic (from live network interfaces via Scapy or offline PCAP captures), aggregates activity by source IP and configurable time window (default: 10 seconds), learns a statistical baseline from benign traffic, and raises explainable alerts when traffic deviates from normal patterns or exhibits port-scan, SYN-flood, or ARP-conflict indicators.

### Implemented Capabilities
- **Offline PCAP & Live Capture (`capture.py`)**: Streaming PCAP reader (`PcapReader`) and Scapy `sniff()` wrapper with explicit capture telemetry (`packets_captured`, `packets_processed`, `parse_errors`, `throughput_pps`).
- **Protocol Parsing (`parser.py`)**: Normalized extraction across Ethernet, IPv4/IPv6, TCP (distinguishing pure `SYN` from `SYN-ACK`), UDP, ICMP, and ARP.
- **Flow & Windowed Feature Engineering (`features.py`)**: 10-second `(src_ip, window)` aggregation with bidirectional 4-tuple TCP handshake tracking (`TcpConnectionTracker`) so unrelated `SYN` and `SYN-ACK` packets are never conflated.
- **Statistical Baseline & Scoring (`baseline.py`, `anomaly.py`)**: JSON-persisted benign baselines (`mean`, `std`, `median`, `mad`), Z-score scoring, optional Modified MAD Z-score comparison, and safe handling of zero-variance and insufficient-baseline features.
- **Attack & Anomaly Detectors (`detectors.py`)**:
  - Port scan detection (port diversity, SYN attempts, low handshake completion ratio, Z-score support).
  - SYN flood detection (SYN/s rate, incomplete handshakes, Z-score support).
  - ARP spoofing indicator monitor (IP-to-MAC mapping changes and Ethernet/ARP MAC conflicts).
- **Explainable Alert Persistence (`alerts.py`)**: Human-readable per-feature reasons persisted to JSONL (`outputs/alerts.jsonl`) and SQLite (`outputs/netpulse.db`).
- **Quantitative Evaluation (`evaluation.py`)**: Separate-session evaluation runner, TP/FP/TN/FN, Precision/Recall/F1/FPR, latency, CPU time, peak memory (`tracemalloc`), and Matplotlib threshold sweep plots.

---

## 2. Why It Was Built

Many intrusion detection prototypes either rely on opaque black-box classifiers or emit raw packet alerts without statistical context. NetPulse explores how lightweight, transparent statistical telemetry can:
1. Quantify *why* a traffic window is anomalous at the individual feature level.
2. Separate benign training sessions from evaluation sessions to avoid data leakage.
3. Measure precision–recall–false-positive trade-offs empirically across detection thresholds.

---

## 3. System Architecture

```text
Network Traffic (Live NIC / Offline PCAP)
      |
      v
Packet Capture              [src/netpulse/capture.py]
      |
      v
Packet Parsing              [src/netpulse/parser.py]
      |
      v
Flow & Time-Window Engine   [src/netpulse/features.py]
      |
      v
Normal Traffic Baseline     [src/netpulse/baseline.py]
      |
      v
Statistical Anomaly Scoring [src/netpulse/anomaly.py]
      |
      v
Detection Engine            [src/netpulse/detectors.py]
      |
      v
Explainable Alerts          [src/netpulse/alerts.py]
      |
      v
Experimental Evaluation     [src/netpulse/evaluation.py]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/FEATURE_DEFINITIONS.md](docs/FEATURE_DEFINITIONS.md) for detailed module contracts and feature formulas.

---

## 4. Mathematical Approach

### Standard Z-Score
For each monitored feature $x$ in a `(src_ip, window)` slice, NetPulse computes:

$$z = \frac{x - \mu}{\sigma}$$

where $\mu$ is the benign baseline sample mean and $\sigma$ is the benign baseline sample standard deviation (`ddof=1`).

- **Directional assumptions**: Volume, rate, diversity, and TCP control-flag features (`packet_count`, `total_bytes`, `packets_per_sec`, `bytes_per_sec`, `unique_dst_ips`, `unique_dst_ports`, `tcp_syn_count`, `tcp_syn_ack_count`, `tcp_rst_count`, `tcp_conn_attempts`) are evaluated as upper-tail deviations ($z \ge \tau$), whereas inter-arrival timing features (`iat_mean`, `iat_std`) use two-sided deviations ($|z| \ge \tau$).
- **Zero-variance handling**: When $\sigma \le \epsilon$ in benign traffic (for example, `tcp_rst_count = 0` across all benign windows), matching observations yield $z = 0$, while non-zero deviations are scored against a configurable `fallback_std` (default `1.0`) and annotated explicitly.
- **Insufficient/missing baseline handling**: Features absent from the baseline or trained on fewer than `min_windows` windows are marked `missing_feature` / `insufficient_baseline` instead of producing silent false errors.

### Optional Median / MAD Comparison
NetPulse also computes the modified Z-score alongside standard Z-score for robustness comparison:

$$z_{\text{MAD}} = 0.67449 \cdot \frac{x - \text{median}}{\text{MAD}}$$

> A fixed Z-score threshold highlights statistically unusual behavior relative to the learned baseline; it does not by itself prove malicious intent.

---

## 5. Installation & Reproducing Experiments

### Environment Setup

```bash
git clone https://github.com/HarshChaudhary-cyber/netpulse-nids.git
cd netpulse-nids
python -m venv .venv
```

Activate the virtual environment:
- **Ubuntu Linux / macOS**: `source .venv/bin/activate`
- **Windows PowerShell**: `.\.venv\Scripts\Activate.ps1`

Install dependencies and package:
```bash
pip install -r requirements.txt
pip install -e .
```

Run automated tests:
```bash
pytest
```

### Reproduce the Included Offline Evaluation
All training and evaluation captures are strictly separated by capture session (`exp_00` for training; `exp_01`–`exp_05` for evaluation):

```bash
python scripts/generate_sample_pcaps.py
netpulse train-baseline --pcap data/sample_pcaps/exp_00_train_benign.pcap --config configs/netpulse.example.yaml
netpulse evaluate --manifest data/sample_pcaps/manifest.json --baseline data/baselines/normal_baseline.json --config configs/netpulse.example.yaml
```

For VirtualBox (Kali + Ubuntu Sensor + Ubuntu Victim) live lab setup instructions, see [docs/EXPERIMENT_GUIDE.md](docs/EXPERIMENT_GUIDE.md).

---

## 6. Actual Evaluation Results

The measurements below were produced by running `netpulse evaluate` on the deterministic synthetic Scapy PCAP suite (`data/sample_pcaps/manifest.json`) against a baseline trained exclusively on `exp_00_train_benign.pcap` (`60` windows, `581` packets).

### Session-Level Experiment Results (`z_threshold = 3.0`)

| Experiment | Category | Attack Type | Ground Truth | Detected | Alert Categories | Max Z-Score | Packets | Throughput (pkt/s) | Wall Latency (ms) | Peak Memory (MB) | Detection Latency (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `exp_01` | benign | `none` | 0 | 1 | `statistical_anomaly` (2 windows) | 3.6295 | 333 | 725.38 | 459.07 | 0.5956 | — |
| `exp_02` | attack | `port_scan` | 1 | 1 | `port_scan` | 44.0000 | 241 | 800.63 | 301.01 | 0.5383 | 8.05 |
| `exp_03` | attack | `port_scan` | 1 | 1 | `port_scan` | 10.4893 | 154 | 722.88 | 213.04 | 0.4023 | 9.05 |
| `exp_04` | attack | `syn_flood` | 1 | 1 | `syn_flood` | 140.6120 | 362 | 843.93 | 428.95 | 0.5817 | 9.05 |
| `exp_05` | attack | `arp_spoofing_indicator` | 1 | 1 | `arp_spoofing_indicator` | 2.3643 | 105 | 751.37 | 139.74 | 0.3806 | 11.95 |

### Window-Level Z-Score Threshold Sweep (`exp_01`–`exp_04`, 78 windows)

*(Note: `exp_05` ARP spoofing is evaluated at the L2 packet level above rather than via Z-score thresholds.)*

| Threshold ($z$) | TP | FP | TN | FN | Precision | Recall | F1-score | False Positive Rate |
|---|---|---|---|---|---|---|---|---|
| 1.5 | 3 | 40 | 35 | 0 | 0.0698 | 1.0000 | 0.1304 | 0.5333 |
| 2.0 | 3 | 12 | 63 | 0 | 0.2000 | 1.0000 | 0.3333 | 0.1600 |
| 2.5 | 3 | 6 | 69 | 0 | 0.3333 | 1.0000 | 0.5000 | 0.0800 |
| 3.0 | 3 | 3 | 72 | 0 | 0.5000 | 1.0000 | 0.6667 | 0.0400 |
| 3.5 | 3 | 2 | 73 | 0 | 0.6000 | 1.0000 | 0.7500 | 0.0267 |
| 4.0 | 3 | 1 | 74 | 0 | 0.7500 | 1.0000 | 0.8571 | 0.0133 |
| 5.0 | 3 | 1 | 74 | 0 | 0.7500 | 1.0000 | 0.8571 | 0.0133 |
| 6.0 | 3 | 1 | 74 | 0 | 0.7500 | 1.0000 | 0.8571 | 0.0133 |

![Z-Score Threshold Sweep](outputs/evaluation/threshold_metrics_combined.png)

---

## 7. Limitations

- **Synthetic Offline Evaluation Only on Build Host**: Current quantitative results come from deterministic synthetic Scapy PCAPs (`exp_00`–`exp_05`). Live Layer-2 capture was tested on Windows 11 up to interface enumeration and error handling, where it requires Npcap; live Ubuntu Linux / VirtualBox VM captures (`tcpdump`, `nmap`, `hping3`) have not yet been executed in this repository.
- **Fixed Window Boundaries**: A scan or burst split evenly across two consecutive 10-second windows reduces per-window counts.
- **Static Baseline Assumption**: Traffic volume changes (e.g., legitimate software updates) can trigger Z-score alerts until the baseline is updated.
- **Encrypted Traffic Visibility**: SSH brute-force correlation via victim `auth.log` is deferred as future work; encrypted SSH packet headers alone cannot reveal authentication failures.
- **Prototype Throughput**: Python + Scapy parsing measured ~660–844 pkt/s in end-to-end evaluated runs (~3,669 pkt/s in raw `analyze` replay); this is suitable for controlled lab evaluation, not high-throughput production networks.

---

## 8. Future Research Directions

1. Execute full multi-VM VirtualBox captures (Kali attacker, Ubuntu sensor, Ubuntu server) with `tcpdump` and benchmark against Suricata rules.
2. Add SSH brute-force correlation combining repeated port-22 connection attempts with victim `/var/log/auth.log` failure counts.
3. Compare static Z-score and Median/MAD baselines against rolling/EWMA adaptive baselines and `scikit-learn` unsupervised models (Isolation Forest, One-Class SVM).
4. Add optional sliding-window aggregation and a lightweight Streamlit telemetry viewer.
