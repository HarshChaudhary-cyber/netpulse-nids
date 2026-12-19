"""Packet parsing from Scapy packet objects into normalized ParsedPacket records."""

from __future__ import annotations

from typing import Any

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from netpulse.models import ParsedPacket


def parse_packet(pkt: Any) -> ParsedPacket:
    """Extract normalized L2/L3/L4/ARP metadata from a Scapy packet."""
    timestamp = float(getattr(pkt, "time", 0.0))
    length = len(pkt)

    src_mac = None
    dst_mac = None
    eth_type = None
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        src_mac = str(eth.src).lower() if eth.src else None
        dst_mac = str(eth.dst).lower() if eth.dst else None
        eth_type = int(eth.type) if eth.type is not None else None

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        return ParsedPacket(
            timestamp=timestamp,
            length=length,
            protocol="ARP",
            src_mac=src_mac,
            dst_mac=dst_mac,
            eth_type=eth_type,
            src_ip=str(arp.psrc) if arp.psrc else None,
            dst_ip=str(arp.pdst) if arp.pdst else None,
            arp_op=int(arp.op) if arp.op is not None else None,
            arp_psrc=str(arp.psrc) if arp.psrc else None,
            arp_hwsrc=str(arp.hwsrc).lower() if arp.hwsrc else None,
            arp_pdst=str(arp.pdst) if arp.pdst else None,
            arp_hwdst=str(arp.hwdst).lower() if arp.hwdst else None,
        )

    src_ip = None
    dst_ip = None
    protocol = "OTHER"

    if pkt.haslayer(IP):
        ip = pkt[IP]
        src_ip = str(ip.src)
        dst_ip = str(ip.dst)
        protocol = "IP"
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        src_ip = str(ip6.src)
        dst_ip = str(ip6.dst)
        protocol = "IPv6"

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        flags_val = int(tcp.flags)
        syn_flag = bool(flags_val & 0x02)
        ack_flag = bool(flags_val & 0x10)
        rst_flag = bool(flags_val & 0x04)
        fin_flag = bool(flags_val & 0x01)
        return ParsedPacket(
            timestamp=timestamp,
            length=length,
            protocol="TCP",
            src_mac=src_mac,
            dst_mac=dst_mac,
            eth_type=eth_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            tcp_flags=str(tcp.flags),
            tcp_seq=int(tcp.seq) if tcp.seq is not None else None,
            tcp_ack=int(tcp.ack) if tcp.ack is not None else None,
            is_syn=syn_flag and not ack_flag,
            is_syn_ack=syn_flag and ack_flag,
            is_ack=ack_flag,
            is_rst=rst_flag,
            is_fin=fin_flag,
        )

    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        return ParsedPacket(
            timestamp=timestamp,
            length=length,
            protocol="UDP",
            src_mac=src_mac,
            dst_mac=dst_mac,
            eth_type=eth_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(udp.sport),
            dst_port=int(udp.dport),
        )

    if pkt.haslayer(ICMP):
        return ParsedPacket(
            timestamp=timestamp,
            length=length,
            protocol="ICMP",
            src_mac=src_mac,
            dst_mac=dst_mac,
            eth_type=eth_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
        )

    return ParsedPacket(
        timestamp=timestamp,
        length=length,
        protocol=protocol,
        src_mac=src_mac,
        dst_mac=dst_mac,
        eth_type=eth_type,
        src_ip=src_ip,
        dst_ip=dst_ip,
    )
