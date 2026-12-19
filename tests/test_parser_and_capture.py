"""Tests for packet parsing and offline PCAP capture reading."""

from __future__ import annotations

from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.utils import wrpcap

from netpulse.capture import read_pcap
from netpulse.parser import parse_packet


def test_parse_tcp_syn_vs_syn_ack() -> None:
    syn_pkt = Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02") / IP(
        src="192.168.56.10", dst="192.168.56.20"
    ) / TCP(sport=50001, dport=22, flags="S", seq=1000)
    syn_pkt.time = 100.0

    synack_pkt = Ether(src="aa:bb:cc:dd:ee:02", dst="aa:bb:cc:dd:ee:01") / IP(
        src="192.168.56.20", dst="192.168.56.10"
    ) / TCP(sport=22, dport=50001, flags="SA", seq=2000, ack=1001)
    synack_pkt.time = 100.01

    parsed_syn = parse_packet(syn_pkt)
    assert parsed_syn.protocol == "TCP"
    assert parsed_syn.is_syn is True
    assert parsed_syn.is_syn_ack is False
    assert parsed_syn.src_ip == "192.168.56.10"
    assert parsed_syn.dst_port == 22

    parsed_sa = parse_packet(synack_pkt)
    assert parsed_sa.protocol == "TCP"
    assert parsed_sa.is_syn is False
    assert parsed_sa.is_syn_ack is True
    assert parsed_sa.is_ack is True


def test_parse_udp_icmp_arp() -> None:
    udp_pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=5353, dport=53)
    icmp_pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP()
    arp_pkt = Ether(src="11:22:33:44:55:66", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2, psrc="10.0.0.1", hwsrc="11:22:33:44:55:66", pdst="10.0.0.2"
    )

    assert parse_packet(udp_pkt).protocol == "UDP"
    assert parse_packet(udp_pkt).dst_port == 53
    assert parse_packet(icmp_pkt).protocol == "ICMP"
    parsed_arp = parse_packet(arp_pkt)
    assert parsed_arp.protocol == "ARP"
    assert parsed_arp.arp_op == 2
    assert parsed_arp.arp_psrc == "10.0.0.1"
    assert parsed_arp.arp_hwsrc == "11:22:33:44:55:66"


def test_read_pcap_and_packet_limit(tmp_path: Path) -> None:
    pcap_file = tmp_path / "sample.pcap"
    pkts = []
    for i in range(5):
        p = Ether() / IP(src="192.168.56.10", dst="192.168.56.20") / UDP(sport=1000 + i, dport=80)
        p.time = 1700000000.0 + i * 0.5
        pkts.append(p)
    wrpcap(str(pcap_file), pkts)

    all_parsed, stats = read_pcap(pcap_file)
    assert len(all_parsed) == 5
    assert stats.packets_captured == 5
    assert stats.packets_processed == 5
    assert stats.parse_errors == 0

    limited, lim_stats = read_pcap(pcap_file, packet_limit=3)
    assert len(limited) == 3
    assert lim_stats.packets_processed == 3
