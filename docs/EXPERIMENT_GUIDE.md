# NetPulse VirtualBox & Reproducible Experiment Guide

## 1. Isolated VirtualBox Lab Topology

Only run live attack simulations inside an isolated Host-Only or Internal VirtualBox network that you own.

- **Attacker VM**: Kali Linux (`eth0` / `eth1` on VirtualBox Host-Only / Internal network, e.g., `192.168.56.50/24`)
- **Sensor VM**: Ubuntu Linux running NetPulse (`enp0s8` on the same isolated network, e.g., `192.168.56.10/24`, promiscuous mode enabled in VirtualBox NIC settings for mirror/broadcast visibility)
- **Victim VM**: Ubuntu Server running OpenSSH (`sshd`) and a test HTTP service (`python3 -m http.server 8080`, `192.168.56.20/24`)

### Verify Packet Visibility Before Running NetPulse

On the Ubuntu Sensor VM:
```bash
ip link show
sudo tcpdump -i enp0s8 -c 20 -nn
```

## 2. Reproducing the Offline Benchmark (Included Synthetic PCAPs)

```bash
python -m venv .venv
# Linux: source .venv/bin/activate
# Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .

python scripts/generate_sample_pcaps.py
netpulse train-baseline --pcap data/sample_pcaps/exp_00_train_benign.pcap --config configs/netpulse.example.yaml
netpulse evaluate --manifest data/sample_pcaps/manifest.json --baseline data/baselines/normal_baseline.json --config configs/netpulse.example.yaml
```

## 3. Running Real Controlled Lab Captures (Ubuntu + Kali)

1. **Capture clean benign baseline** (normal SSH + HTTP + DNS browsing for 2-3 minutes, no attack tools running):
   ```bash
   sudo tcpdump -i enp0s8 -w data/raw/lab_train_benign.pcap
   ```
2. **Train baseline**:
   ```bash
   netpulse train-baseline --pcap data/raw/lab_train_benign.pcap --out data/baselines/lab_baseline.json
   ```
3. **Capture separate evaluation sessions** (one capture per scenario so training and testing sessions remain strictly separated):
   - Benign evaluation: normal browsing/SSH (`lab_eval_benign.pcap`)
   - Controlled port scan from Kali: `nmap -sS -p 1-100 --max-rate 50 192.168.56.20` (`lab_port_scan.pcap`)
   - Rate-limited SYN test from Kali: `sudo hping3 -S -p 8080 -i u20000 -c 250 192.168.56.20` (`lab_syn_flood.pcap`)
4. **Live detection on Ubuntu Sensor**:
   ```bash
   sudo .venv/bin/netpulse analyze --live --iface enp0s8 --timeout 30 --baseline data/baselines/lab_baseline.json --save-alerts
   ```
