"""Generate deterministic, separate-session synthetic PCAP datasets for NetPulse.

These PCAPs provide reproducible offline test traces modeling benign traffic,
port scans, rate-limited SYN floods, and ARP mapping conflicts without
requiring root privileges or live VirtualBox VMs. They are explicitly labeled
as synthetic laboratory traces rather than real enterprise or CERN captures.
"""

from __future__ import annotations

import json
from pathlib import Path
import random

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap


SERVER_IP = "192.168.56.20"
SERVER_MAC = "08:00:27:00:00:20"
GATEWAY_IP = "192.168.56.1"
GATEWAY_MAC = "08:00:27:00:00:01"

CLIENTS = [
    ("192.168.56.10", "08:00:27:00:00:10"),
    ("192.168.56.11", "08:00:27:00:00:11"),
    ("192.168.56.12", "08:00:27:00:00:12"),
]


def _append_tcp_handshake_and_data(
    pkts: list,
    rng: random.Random,
    t0: float,
    client_ip: str,
    client_mac: str,
    server_ip: str,
    server_mac: str,
    sport: int,
    dport: int,
    payload_bytes: int = 180,
) -> None:
    c_seq = rng.randint(1000, 900000)
    s_seq = rng.randint(1000, 900000)

    syn = Ether(src=client_mac, dst=server_mac) / IP(src=client_ip, dst=server_ip) / TCP(
        sport=sport, dport=dport, flags="S", seq=c_seq
    )
    syn.time = t0

    sa = Ether(src=server_mac, dst=client_mac) / IP(src=server_ip, dst=client_ip) / TCP(
        sport=dport, dport=sport, flags="SA", seq=s_seq, ack=c_seq + 1
    )
    sa.time = t0 + 0.005

    ack = Ether(src=client_mac, dst=server_mac) / IP(src=client_ip, dst=server_ip) / TCP(
        sport=sport, dport=dport, flags="A", seq=c_seq + 1, ack=s_seq + 1
    )
    ack.time = t0 + 0.010

    data = (
        Ether(src=client_mac, dst=server_mac)
        / IP(src=client_ip, dst=server_ip)
        / TCP(sport=sport, dport=dport, flags="PA", seq=c_seq + 1, ack=s_seq + 1)
        / Raw(b"X" * payload_bytes)
    )
    data.time = t0 + 0.030

    resp = (
        Ether(src=server_mac, dst=client_mac)
        / IP(src=server_ip, dst=client_ip)
        / TCP(sport=dport, dport=sport, flags="PA", seq=s_seq + 1, ack=c_seq + 1 + payload_bytes)
        / Raw(b"Y" * (payload_bytes + 40))
    )
    resp.time = t0 + 0.055

    pkts.extend([syn, sa, ack, data, resp])


def _generate_benign_session(
    seed: int,
    base_time: float,
    num_windows: int,
    window_seconds: float = 10.0,
    include_burst: bool = False,
) -> list:
    rng = random.Random(seed)
    pkts: list = []

    for win in range(num_windows):
        w_start = base_time + win * window_seconds
        for c_ip, c_mac in CLIENTS:
            # 2 to 4 normal TCP connections (HTTP 80/443 or SSH 22) per 10s window
            n_conns = rng.randint(2, 4)
            if include_burst and win == num_windows - 1 and c_ip == CLIENTS[0][0]:
                # Benign slightly heavier web session to test false positive sensitivity
                n_conns = 7
            for k in range(n_conns):
                offset = rng.uniform(0.2, window_seconds - 0.5)
                sport = rng.randint(35000, 60000)
                dport = rng.choice([22, 80, 443])
                _append_tcp_handshake_and_data(
                    pkts,
                    rng,
                    w_start + offset,
                    c_ip,
                    c_mac,
                    SERVER_IP,
                    SERVER_MAC,
                    sport,
                    dport,
                    payload_bytes=rng.randint(80, 260),
                )

            # 1 to 2 benign DNS UDP queries
            for _ in range(rng.randint(1, 2)):
                offset = rng.uniform(0.1, window_seconds - 0.2)
                dns_q = (
                    Ether(src=c_mac, dst=GATEWAY_MAC)
                    / IP(src=c_ip, dst=GATEWAY_IP)
                    / UDP(sport=rng.randint(30000, 60000), dport=53)
                    / Raw(b"DNSQ" * 8)
                )
                dns_q.time = w_start + offset
                pkts.append(dns_q)

        # Occasional legitimate static ARP reply
        arp = Ether(src=GATEWAY_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2, psrc=GATEWAY_IP, hwsrc=GATEWAY_MAC, pdst=SERVER_IP, hwdst=SERVER_MAC
        )
        arp.time = w_start + 0.05
        pkts.append(arp)

    pkts.sort(key=lambda p: p.time)
    return pkts


def main() -> None:
    out_dir = Path("data/sample_pcaps")
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Separate benign training capture (12 windows = 120s)
    train_pkts = _generate_benign_session(seed=101, base_time=1700000000.0, num_windows=12)
    train_path = out_dir / "exp_00_train_benign.pcap"
    wrpcap(str(train_path), train_pkts)

    # 2. Separate benign evaluation capture (6 windows = 60s, includes one busier benign window)
    eval_benign_pkts = _generate_benign_session(
        seed=202, base_time=1700001000.0, num_windows=6, include_burst=True
    )
    eval_benign_path = out_dir / "exp_01_eval_benign.pcap"
    wrpcap(str(eval_benign_path), eval_benign_pkts)

    # 3. Port scan (Nmap-style SYN scan across 45 ports) + normal background traffic
    ps_pkts = _generate_benign_session(seed=303, base_time=1700002000.0, num_windows=3)
    attacker_ip = "192.168.56.50"
    attacker_mac = "08:00:27:00:00:50"
    scan_start = 1700002012.0
    for idx, port in enumerate(range(20, 65)):
        syn = Ether(src=attacker_mac, dst=SERVER_MAC) / IP(src=attacker_ip, dst=SERVER_IP) / TCP(
            sport=44000 + idx, dport=port, flags="S", seq=5000 + idx
        )
        syn.time = scan_start + idx * 0.12
        ps_pkts.append(syn)
        if port in (22, 80):
            sa = Ether(src=SERVER_MAC, dst=attacker_mac) / IP(
                src=SERVER_IP, dst=attacker_ip
            ) / TCP(sport=port, dport=44000 + idx, flags="SA", seq=9000 + idx, ack=5001 + idx)
            sa.time = syn.time + 0.004
            ps_pkts.append(sa)
        else:
            rst = Ether(src=SERVER_MAC, dst=attacker_mac) / IP(
                src=SERVER_IP, dst=attacker_ip
            ) / TCP(sport=port, dport=44000 + idx, flags="RA", seq=0, ack=5001 + idx)
            rst.time = syn.time + 0.004
            ps_pkts.append(rst)
    ps_pkts.sort(key=lambda p: p.time)
    ps_path = out_dir / "exp_02_port_scan_syn.pcap"
    wrpcap(str(ps_path), ps_pkts)

    # 4. Slower / smaller port scan (18 ports) + background traffic
    ps_slow_pkts = _generate_benign_session(seed=404, base_time=1700003000.0, num_windows=3)
    attacker_slow_ip = "192.168.56.51"
    attacker_slow_mac = "08:00:27:00:00:51"
    for idx, port in enumerate([21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 3306, 5432, 8080, 8443]):
        syn = Ether(src=attacker_slow_mac, dst=SERVER_MAC) / IP(
            src=attacker_slow_ip, dst=SERVER_IP
        ) / TCP(sport=46000 + idx, dport=port, flags="S", seq=7000 + idx)
        syn.time = 1700003011.0 + idx * 0.4
        ps_slow_pkts.append(syn)
    ps_slow_pkts.sort(key=lambda p: p.time)
    ps_slow_path = out_dir / "exp_03_port_scan_slow.pcap"
    wrpcap(str(ps_slow_path), ps_slow_pkts)

    # 5. Controlled rate-limited SYN flood (220 SYNs in ~8s) + background traffic
    sf_pkts = _generate_benign_session(seed=505, base_time=1700004000.0, num_windows=3)
    flood_ip = "192.168.56.60"
    flood_mac = "08:00:27:00:00:60"
    for idx in range(220):
        syn = Ether(src=flood_mac, dst=SERVER_MAC) / IP(src=flood_ip, dst=SERVER_IP) / TCP(
            sport=20000 + idx, dport=80, flags="S", seq=12000 + idx
        )
        syn.time = 1700004011.0 + idx * 0.035
        sf_pkts.append(syn)
    sf_pkts.sort(key=lambda p: p.time)
    sf_path = out_dir / "exp_04_syn_flood_limited.pcap"
    wrpcap(str(sf_path), sf_pkts)

    # 6. ARP spoofing indicator session (conflicting ARP replies)
    arp_pkts = _generate_benign_session(seed=606, base_time=1700005000.0, num_windows=2)
    spoof_mac = "de:ad:be:ef:00:99"
    for i in range(4):
        spoof_reply = Ether(src=spoof_mac, dst=SERVER_MAC) / ARP(
            op=2,
            psrc=GATEWAY_IP,
            hwsrc=spoof_mac,
            pdst=SERVER_IP,
            hwdst=SERVER_MAC,
        )
        spoof_reply.time = 1700005012.0 + i * 1.0
        arp_pkts.append(spoof_reply)
    arp_pkts.sort(key=lambda p: p.time)
    arp_path = out_dir / "exp_05_arp_spoofing_indicator.pcap"
    wrpcap(str(arp_path), arp_pkts)

    manifest = [
        {
            "experiment_id": "exp_01",
            "traffic_category": "benign",
            "capture_file": str(eval_benign_path.as_posix()),
            "ground_truth_label": 0,
            "attack_type": "none",
            "target_src_ip": None,
        },
        {
            "experiment_id": "exp_02",
            "traffic_category": "attack",
            "capture_file": str(ps_path.as_posix()),
            "ground_truth_label": 1,
            "attack_type": "port_scan",
            "target_src_ip": attacker_ip,
        },
        {
            "experiment_id": "exp_03",
            "traffic_category": "attack",
            "capture_file": str(ps_slow_path.as_posix()),
            "ground_truth_label": 1,
            "attack_type": "port_scan",
            "target_src_ip": attacker_slow_ip,
        },
        {
            "experiment_id": "exp_04",
            "traffic_category": "attack",
            "capture_file": str(sf_path.as_posix()),
            "ground_truth_label": 1,
            "attack_type": "syn_flood",
            "target_src_ip": flood_ip,
        },
        {
            "experiment_id": "exp_05",
            "traffic_category": "attack",
            "capture_file": str(arp_path.as_posix()),
            "ground_truth_label": 1,
            "attack_type": "arp_spoofing_indicator",
            "target_src_ip": GATEWAY_IP,
        },
    ]
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Generated 6 synthetic PCAPs and {manifest_path}")


if __name__ == "__main__":
    main()
