# NetPulse System Architecture

NetPulse separates packet acquisition, protocol parsing, flow/window aggregation, statistical baseline modeling, anomaly scoring, attack-specific detection, alert persistence, and quantitative evaluation into independent Python modules under `src/netpulse/`.

## Pipeline Diagram

```
Network Traffic (Live NIC / Offline PCAP)
      |
      v
Packet Capture              [src/netpulse/capture.py]
(Scapy sniff / PcapReader + CaptureStats)
      |
      v
Packet Parsing              [src/netpulse/parser.py]
(Ethernet / IP / IPv6 / TCP / UDP / ICMP / ARP -> ParsedPacket)
      |
      v
Flow & Time-Window Engine   [src/netpulse/features.py]
(10s Windows by src_ip + Bidirectional 4-tuple TcpConnectionTracker)
      |
      v
Normal Traffic Baseline     [src/netpulse/baseline.py]
(Benign mean, std, median, MAD -> JSON persistence)
      |
      v
Statistical Anomaly Scoring [src/netpulse/anomaly.py]
(Z-score + Modified MAD Z-score, zero-std & missing-feature handling)
      |
      v
Detection Engine            [src/netpulse/detectors.py]
(Port Scan, SYN Flood, Statistical Anomaly, ARP Spoofing Indicators)
      |
      v
Explainable Alerts          [src/netpulse/alerts.py]
(Human-readable reasons + JSONL & SQLite persistence)
      |
      v
Experimental Evaluation     [src/netpulse/evaluation.py]
(TP/FP/TN/FN, Precision/Recall/F1/FPR, Latency, Memory, Matplotlib Curves)
```

## Module Responsibilities

- `config.py`: Loads and validates YAML configuration (`configs/netpulse.example.yaml`).
- `models.py`: Typed dataclasses (`ParsedPacket`, `CaptureStats`, `WindowFeatures`, `FeatureScore`, `Alert`).
- `capture.py`: Streams offline PCAPs (`PcapReader`) and captures live packets (`sniff`) with explicit capture/processed/error/throughput telemetry.
- `parser.py`: Normalizes L2/L3/L4/ARP headers and separates pure `SYN` (`SYN=1, ACK=0`) from `SYN-ACK` (`SYN=1, ACK=1`).
- `features.py`: Aggregates traffic into fixed time windows grouped by `src_ip` and tracks bidirectional TCP 3-way handshakes (`SYN -> SYN-ACK -> ACK`) keyed by exact 4-tuple endpoints.
- `baseline.py`: Learns feature distributions (`mean`, `std`, `median`, `mad`) strictly from benign training captures.
- `anomaly.py`: Evaluates `z = (x - mu) / sigma` and modified MAD Z-scores, safely handling zero-variance features and insufficient/missing baseline entries.
- `detectors.py`: Implements port-scan detection, SYN-flood detection, statistical fallback alerts, and ARP IP-to-MAC anomaly monitoring.
- `alerts.py`: Formats alerts and persists runs + alerts to JSON Lines and SQLite.
- `evaluation.py`: Evaluates separate labeled capture sessions, computes classification + performance metrics, and generates threshold sweep plots.
