# NetPulse — Explainable Statistical Network Intrusion Detection System

**NetPulse** is an independent undergraduate cybersecurity and scientific software engineering prototype for network traffic monitoring, statistical feature engineering, normal-behavior baseline learning, and explainable anomaly detection.

> **Scope & Attribution Notice:** NetPulse is an independent educational research prototype. It was **not** developed for CERN, tested on CERN infrastructure, or validated at enterprise scale.

---

## 1. What NetPulse Is

NetPulse inspects packet traffic (from live network interfaces via Scapy or offline PCAP captures), aggregates activity by source IP and configurable time window (default: 10 seconds), learns a statistical baseline from benign traffic, and raises explainable alerts when traffic deviates from normal patterns or exhibits port-scan, SYN-flood, or ARP-conflict indicators.

Running `netpulse` (or `netpulse --tui`) opens a full-screen, Claude Code-inspired **Textual Terminal UI** (`src/netpulse/ui/`) while preserving all existing CLI subcommands (`interfaces`, `capture`, `train-baseline`, `analyze`, `evaluate`).

### Terminal UI Overview

```text
+-----------------------------------------------------------------------------------+
| NETPULSE v0.1.0 | Explainable Statistical NIDS   OS | Python | Mode: OFFLINE-READY|
+-----------------------+-----------------------------------------------------------+
| NAVIGATION            |  _   _      _   ____        _                           |
| [1] Dashboard         | | \ | | ___| |_|  _ \ _   _| |___  ___                  |
| [2] Live Monitoring   | |  \| |/ _ \ __| |_) | | | | / __|/ _ \                 |
| [3] PCAP Analysis     | | |\  |  __/ |_|  __/| |_| | \__ \  __/                 |
| [4] Baseline Mgmt     | |_| \_|\___|\__|_|    \__,_|_|___/\___|                 |
| [5] Security Alerts   |                                                           |
| [6] Evaluation        | [Packets]   [Live Capture]   [Alerts]   [Baseline]        |
| [7] Settings          | [Recent Alerts DataTable & Quick Actions]                 |
| [8] Help & About      |                                                           |
| [9] Protection        |                                                           |
+-----------------------+-----------------------------------------------------------+
| 1-9 Sections | r Refresh | q / Ctrl+C Quit                                        |
+-----------------------------------------------------------------------------------+
```

### Implemented Capabilities
- **Interactive Terminal UI (`src/netpulse/ui/`)**: Full-screen Textual interface with Dashboard, Live Monitoring, PCAP Analysis, Baseline Management, plain-language Security Alerts (with confirmation-gated blocking), Evaluation & Reports, Settings, Help & Quick Tutorial, and Protection / Blocked Devices (`[9]`).
- **Beginner-Friendly Explanation Engine (`src/netpulse/explanations/`)**: Offline deterministic engine translating technical alerts into plain-language summaries (`What happened?`, `Why flagged?`, `Where did it come from?`, `Could this harm the computer?`, `Risk` vs `Confidence`, and ordered recommendations) with expandable advanced technical metrics.
- **Safe Firewall Protection (`src/netpulse/protection/`)**: Defaults to **Monitor Only**. Supports Windows Defender Firewall (`NetSecurity` PowerShell) and Ubuntu UFW with strict IP/direction validation, protected system address exclusions (localhost, local host, gateway, DNS, broadcast, multicast), Trusted Devices allowlist, local SQLite/JSONL protection audit history, and opt-in Automatic Protection restricted to verified high-confidence incoming non-LAN attacks.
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

### Environment Setup (Windows 11 & Linux)

```powershell
git clone https://github.com/HarshChaudhary-cyber/netpulse-nids.git
cd netpulse-nids
python -m venv .venv
```

Activate the virtual environment:
- **Windows PowerShell**: `.\.venv\Scripts\Activate.ps1`
- **Ubuntu Linux / macOS**: `source .venv/bin/activate`

Install dependencies and package:
```powershell
pip install -r requirements.txt
pip install -e .
```

### Launching the Interactive Terminal UI

**Windows (PowerShell / Windows Terminal):**
```powershell
.\.venv\Scripts\Activate.ps1
netpulse
# or explicitly:
netpulse --tui
python -m netpulse
```

**Ubuntu Linux (Bash / Terminal):**
```bash
source .venv/bin/activate
netpulse
# or explicitly:
netpulse --tui
python -m netpulse
```

### Terminal UI Keyboard Shortcuts
- `1`–`9`: Switch sections (`1` Dashboard, `2` Live Monitoring, `3` PCAP Analysis, `4` Baseline Management, `5` Security Alerts, `6` Evaluation & Reports, `7` Settings, `8` Help & About, `9` Protection & Blocked Devices)
- `Tab` / `Shift+Tab`: Move focus between inputs, tables, and buttons
- `Up` / `Down`: Navigate sidebar items and table rows
- `Enter`: Activate focused button or select alert row for detailed explanation
- `r`: Refresh session statistics and tables
- `q` or `Ctrl+C`: Exit NetPulse cleanly

### Offline Installation (Air-Gapped / Wheelhouse)

1. On a connected machine matching the target OS/Python version, download all wheels:
   ```bash
   pip download -r requirements.txt -d wheelhouse/
   ```
2. On the offline target machine, install from the local wheelhouse with zero internet access:
   ```bash
   pip install --no-index --find-links wheelhouse -r requirements.txt
   pip install --no-index --no-build-isolation --no-deps -e .
   ```

### Offline Runtime Guarantee
Once installed, NetPulse requires **zero internet access** at runtime: no cloud APIs, no external telemetry, no remote fonts/assets, and no automatic update checks. PCAP parsing, baseline training, Z-score/MAD anomaly scoring, alert persistence, and evaluation all run locally.

### Live Capture Requirements (Optional System Driver vs. Python Dependencies)

Python packages (`scapy`, `textual`, `numpy`, `pandas`, `matplotlib`, `PyYAML`) are sufficient for all **offline** PCAP analysis, baseline training, anomaly scoring, and evaluation. Live Layer-2 packet capture additionally requires an OS capture driver/permission:

- **Windows 10/11 (Npcap Required for Live Capture)**:
  1. Download Npcap from https://npcap.com/#download (do **not** install legacy WinPcap).
  2. Run the Npcap installer. Per Scapy's current Windows documentation, leave **WinPcap API-compatible mode disabled** unless required by an older third-party tool.
  3. Restart Windows if prompted, then restart NetPulse and click **Check Capture Backend Again** in the Live Monitoring view.
  - **Scapy integration details**: On Windows, Scapy initializes `conf.use_pcap` and loads `wpcap.dll` / `Packet.dll` from `C:\Windows\System32\Npcap` to bind `conf.L2listen` (`conf.use_npcap = True`). Without Npcap, `get_if_list()` can still enumerate adapters, but `conf.L2listen` resolves to `_NotAvailableSocket`. NetPulse intentionally does **not** fall back to `conf.L3socket` because Ethernet headers and ARP frames are required for ARP spoofing indicators and Layer-2 parsing.
  - **Windows verification commands**:
    ```powershell
    sc.exe query npcap
    netpulse interfaces
    netpulse capture --count 5 --timeout 5
    ```
  - **Permission troubleshooting**: If Npcap was installed with *"Restrict Npcap driver's access to Administrators only"*, run NetPulse from an Administrator PowerShell/Windows Terminal (or reinstall without that restriction).

- **Ubuntu Linux**:
  - Uses native `AF_PACKET` / `libpcap` (no Npcap needed).
  - Live capture requires `sudo` or `CAP_NET_RAW` (`sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)`).
  - Captures in the UI and CLI run as bounded batches (`packet_limit` / `timeout_seconds`).

### Run Automated Tests
```powershell
pytest
```

### Troubleshooting
- **Terminal UI dependencies missing**: Ensure `textual` and `rich` are installed via `pip install -r requirements.txt`.
- **Small terminal window**: NetPulse adapts sidebar width and stat cards dynamically on resize, and all screens scroll vertically.
- **Windows VS Code PowerShell Extension startup quote error**: If your Windows username contains an apostrophe (e.g., `Harsh's PC`), the VS Code PowerShell Extension startup banner may print `TerminatorExpectedAtEndOfString` before showing the prompt; open a standard **PowerShell** terminal tab or run commands directly at the `PS ...>` prompt.

### One-Command Windows Offline Demo

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run_windows_demo.ps1
```

Pass `-RegeneratePcaps` only if you want to overwrite the existing synthetic PCAPs and retrain `data\baselines\normal_baseline.json`.

### Reproduce the Included Offline Evaluation Manually
All training and evaluation captures are strictly separated by capture session (`exp_00` for training; `exp_01`–`exp_05` for evaluation):

```powershell
python scripts/generate_sample_pcaps.py
netpulse train-baseline --pcap data/sample_pcaps/exp_00_train_benign.pcap --config configs/netpulse.example.yaml
netpulse analyze --pcap data/sample_pcaps/exp_02_port_scan_syn.pcap --baseline data/baselines/normal_baseline.json --config configs/netpulse.example.yaml
netpulse evaluate --manifest data/sample_pcaps/manifest.json --baseline data/baselines/normal_baseline.json --config configs/netpulse.example.yaml
```

For VirtualBox (Kali + Ubuntu Sensor + Ubuntu Victim) live lab setup instructions, see [docs/EXPERIMENT_GUIDE.md](docs/EXPERIMENT_GUIDE.md).

---

## 6. Actual Evaluation Results (Synthetic Offline Suite)

> **Evaluation Scope Note:** The results below are measured on **deterministic synthetic Scapy PCAPs** (`data/sample_pcaps/`) to verify offline detection logic and threshold behavior reproducibly on Windows 11. They do **not** represent real-world or enterprise network performance.

The measurements below were produced on Windows 11 by running `netpulse evaluate` on [data/sample_pcaps/manifest.json](data/sample_pcaps/manifest.json):

- **Training dataset (`exp_00_train_benign.pcap`)**: `60` benign windows, `581` packets.
- **Evaluation dataset (`exp_01`–`exp_05`)**: `5` separate capture sessions (`1` benign, `4` attack), `1,195` total packets processed.
- **Threshold sweep dataset (`exp_01`–`exp_04`)**: `78` evaluated `(src_ip, window)` slices (`3` positive attacker windows, `75` negative benign/background windows).

### Session-Level Experiment Results (`z_threshold = 3.0`)

| Experiment | Category | Attack Type | Ground Truth | Detected | Alert Categories | Max Z-Score | Packets | Throughput (pkt/s) | Wall Latency (ms) | Peak Memory (MB) | Detection Latency (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `exp_01` | benign | `none` | 0 | 1 | `statistical_anomaly` (2 windows) | 3.6295 | 333 | 1052.54 | 316.38 | 0.5959 | — |
| `exp_02` | attack | `port_scan` | 1 | 1 | `port_scan` | 44.0000 | 241 | 1140.61 | 211.29 | 0.5383 | 8.05 |
| `exp_03` | attack | `port_scan` | 1 | 1 | `port_scan` | 10.4893 | 154 | 920.59 | 167.28 | 0.4022 | 9.05 |
| `exp_04` | attack | `syn_flood` | 1 | 1 | `syn_flood` | 140.6120 | 362 | 1219.54 | 296.83 | 0.5817 | 9.05 |
| `exp_05` | attack | `arp_spoofing_indicator` | 1 | 1 | `arp_spoofing_indicator` | 2.3643 | 105 | 1139.91 | 92.11 | 0.3805 | 11.95 |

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

### Investigation of False Positives

- **Benign session (`exp_01`, 2 FPs at $z=3.0$)**: Window 5 includes a 7-connection benign client burst from `192.168.56.10` (`tcp_syn_count=7`, $z=3.40$, whereas `mad_z=1.69` stays below threshold) plus the symmetrical server-side reply burst from `192.168.56.20` across 14 ephemeral client ports (`unique_dst_ports` $z=3.63$, `tcp_syn_ack_count` $z=3.51$). Both disappear at $z \ge 4.0$.
- **Background victim reply (`exp_02`, 1 FP at $z \ge 4.0$)**: Because `exp_02` only labels attacker IP `192.168.56.50` as positive (`1`), the victim server `192.168.56.20` sending 44 `TCP RST` packets back to the scanner triggers a `statistical_anomaly` alert (`tcp_rst_count=44`, $z=44.0$ against zero-variance benign baseline). This illustrates a real trade-off of shared per-IP baselines that combine client and server roles.

![Z-Score Threshold Sweep](outputs/evaluation/threshold_metrics_combined.png)

---

## 7. Limitations

- **Synthetic Offline Evaluation Only on Build Host**: Current quantitative results come from deterministic synthetic Scapy PCAPs (`exp_00`–`exp_05`). Live Layer-2 capture was tested on Windows 11 up to interface enumeration and error handling, where it requires Npcap; live Ubuntu Linux / VirtualBox VM captures (`tcpdump`, `nmap`, `hping3`) have not yet been executed in this repository.
- **Fixed Window Boundaries**: A scan or burst split evenly across two consecutive 10-second windows reduces per-window counts.
- **Static Baseline Assumption**: Traffic volume changes (e.g., legitimate software updates) can trigger Z-score alerts until the baseline is updated.
- **Encrypted Traffic Visibility**: SSH brute-force correlation via victim `auth.log` is deferred as future work; encrypted SSH packet headers alone cannot reveal authentication failures.
- **Prototype Throughput**: Python + Scapy offline parsing measured ~921–1,220 pkt/s in evaluated runs with `tracemalloc` profiling (~2,624–4,557 pkt/s in `analyze` replay); this is suitable for controlled lab evaluation, not high-throughput production networks.

---

## 8. Future Linux Deployment & Research Directions

1. Deploy on Ubuntu Linux inside an isolated VirtualBox lab (Kali attacker, Ubuntu sensor, Ubuntu server), verify live Layer-2 capture with `tcpdump` and `netpulse analyze --live`, and benchmark against Suricata rules.
2. Add SSH brute-force correlation combining repeated port-22 connection attempts with victim `/var/log/auth.log` failure counts.
3. Compare static Z-score and Median/MAD baselines against rolling/EWMA adaptive baselines and `scikit-learn` unsupervised models (Isolation Forest, One-Class SVM).
4. Add optional sliding-window aggregation and a lightweight Streamlit telemetry viewer.
