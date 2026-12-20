"""Live network capture and offline PCAP reading via Scapy."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import platform
import threading
import time
from typing import Callable, Iterator, Optional

from scapy.all import PcapReader, conf, get_if_list, sniff  # type: ignore[attr-defined]

from netpulse.models import CaptureStats, ParsedPacket
from netpulse.parser import parse_packet


class CaptureError(RuntimeError):
    """Raised when live packet capture or PCAP loading fails."""


@dataclass(slots=True)
class LiveCaptureBackendStatus:
    """Honest report of whether Layer-2 live capture is supported on this host."""

    available: bool
    os_name: str
    backend_detail: str
    reason: str


def check_live_capture_backend() -> LiveCaptureBackendStatus:
    """Check whether Scapy has a usable Layer-2 live capture backend without capturing."""
    os_name = platform.system()
    if os_name == "Windows":
        use_pcap = bool(getattr(conf, "use_pcap", False))
        if not use_pcap:
            return LiveCaptureBackendStatus(
                available=False,
                os_name=os_name,
                backend_detail="Npcap/WinPcap not detected",
                reason="Live Layer-2 capture on Windows requires Npcap (WinPcap-compatible mode). Offline PCAP analysis remains fully available.",
            )
        return LiveCaptureBackendStatus(
            available=True,
            os_name=os_name,
            backend_detail="Npcap / libpcap provider enabled",
            reason="Live Layer-2 capture backend detected (requires appropriate privileges).",
        )

    if os_name == "Linux":
        return LiveCaptureBackendStatus(
            available=True,
            os_name=os_name,
            backend_detail="Linux AF_PACKET / libpcap",
            reason="Linux socket backend available (requires root or CAP_NET_RAW for live capture).",
        )

    return LiveCaptureBackendStatus(
        available=bool(getattr(conf, "use_pcap", False)),
        os_name=os_name,
        backend_detail="Platform socket/libpcap",
        reason="Verify libpcap permissions before live capture.",
    )


def list_interfaces() -> list[str]:
    """Return available capture interface names."""
    return [str(iface) for iface in get_if_list()]


def iter_pcap(
    pcap_path: str | Path,
    packet_limit: Optional[int] = None,
    stats: Optional[CaptureStats] = None,
) -> Iterator[ParsedPacket]:
    """Stream packets from a PCAP/PCAPNG file and yield ParsedPacket instances."""
    path = Path(pcap_path)
    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    local_stats = stats if stats is not None else CaptureStats(source=str(path))
    local_stats.packets_dropped = None  # Offline replay does not have NIC drop counters.
    t0 = time.perf_counter()

    try:
        with PcapReader(str(path)) as reader:
            for raw_pkt in reader:
                local_stats.packets_captured += 1
                try:
                    parsed = parse_packet(raw_pkt)
                except Exception:
                    local_stats.parse_errors += 1
                    continue
                local_stats.packets_processed += 1
                yield parsed
                if packet_limit is not None and local_stats.packets_processed >= packet_limit:
                    break
    except Exception as exc:
        raise CaptureError(f"Failed reading PCAP '{path}': {exc}") from exc
    finally:
        local_stats.elapsed_seconds = time.perf_counter() - t0


def read_pcap(
    pcap_path: str | Path,
    packet_limit: Optional[int] = None,
) -> tuple[list[ParsedPacket], CaptureStats]:
    """Read all packets from a PCAP file and return parsed packets plus telemetry."""
    stats = CaptureStats(source=str(pcap_path))
    packets = list(iter_pcap(pcap_path=pcap_path, packet_limit=packet_limit, stats=stats))
    return packets, stats


def capture_live(
    interface: Optional[str] = None,
    bpf_filter: str = "",
    packet_limit: Optional[int] = None,
    timeout_seconds: Optional[float] = None,
    promisc: bool = True,
    on_packet: Optional[Callable[[ParsedPacket], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> tuple[list[ParsedPacket], CaptureStats]:
    """Capture live packets using Scapy sniff() with performance and error telemetry."""
    stats = CaptureStats(source=f"live:{interface or 'default'}")
    packets: list[ParsedPacket] = []
    t0 = time.perf_counter()

    def _handle_pkt(raw_pkt: object) -> None:
        stats.packets_captured += 1
        try:
            parsed = parse_packet(raw_pkt)
        except Exception:
            stats.parse_errors += 1
            return
        stats.packets_processed += 1
        if on_packet is not None:
            on_packet(parsed)
        else:
            packets.append(parsed)

    sniff_kwargs: dict[str, object] = {
        "prn": _handle_pkt,
        "store": False,
        "promisc": promisc,
    }
    if interface:
        sniff_kwargs["iface"] = interface
    if bpf_filter:
        sniff_kwargs["filter"] = bpf_filter
    if packet_limit is not None:
        sniff_kwargs["count"] = packet_limit
    if timeout_seconds is not None:
        sniff_kwargs["timeout"] = timeout_seconds
    if stop_event is not None:
        sniff_kwargs["stop_filter"] = lambda _pkt: stop_event.is_set()

    try:
        sniff(**sniff_kwargs)
    except PermissionError as exc:
        raise CaptureError(
            "Insufficient privileges for live packet capture. Run as root / CAP_NET_RAW on Linux "
            "or Administrator with Npcap on Windows."
        ) from exc
    except OSError as exc:
        raise CaptureError(
            f"Live capture failed on interface '{interface or 'default'}': {exc}. "
            "Verify the interface name and ensure libpcap/Npcap is installed."
        ) from exc
    except Exception as exc:
        raise CaptureError(f"Live capture error: {exc}") from exc
    finally:
        stats.elapsed_seconds = time.perf_counter() - t0

    return packets, stats
