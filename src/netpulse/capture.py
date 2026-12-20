"""Live network capture, Npcap/libpcap diagnostics, and offline PCAP reading via Scapy."""

from __future__ import annotations

from dataclasses import dataclass, field
import importlib
import os
from pathlib import Path
import platform
import sys
import threading
import time
from typing import Callable, Iterator, Optional

import scapy
from scapy.all import PcapReader, conf, get_if_list, sniff  # type: ignore[attr-defined]

from netpulse.models import CaptureStats, ParsedPacket
from netpulse.parser import parse_packet

WINDOWS_SERVICE_STATES = {
    0: "NOT_INSTALLED",
    1: "STOPPED",
    2: "START_PENDING",
    3: "STOP_PENDING",
    4: "RUNNING",
    5: "CONTINUE_PENDING",
    6: "PAUSE_PENDING",
    7: "PAUSED",
}

NPCAP_DOWNLOAD_URL = "https://npcap.com/#download"


class CaptureError(RuntimeError):
    """Raised when live packet capture or PCAP loading fails."""


@dataclass(slots=True)
class CaptureBackendDiagnostic:
    """Detailed diagnostic report for Layer-2 live packet capture readiness."""

    os_name: str
    os_release: str
    scapy_version: str
    capture_backend: str
    npcap_installed: Optional[bool]
    npcap_service_status: Optional[str]
    scapy_use_pcap: bool
    scapy_use_npcap: bool
    interfaces: list[str] = field(default_factory=list)
    layer2_available: bool = False
    permission_issue: bool = False
    status_code: str = "unknown"
    status_label: str = "SETUP REQUIRED"
    headline: str = ""
    explanation: str = ""
    recommended_action: str = ""
    details: str = ""


# Backward-compatible alias for earlier callers/tests
LiveCaptureBackendStatus = CaptureBackendDiagnostic


def list_interfaces() -> list[str]:
    """Return available capture interface names."""
    try:
        return [str(iface) for iface in get_if_list()]
    except Exception:
        return []


def _check_windows_npcap_files() -> tuple[bool, Path]:
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    npcap_dir = windir / "System32" / "Npcap"
    wpcap = npcap_dir / "wpcap.dll"
    packet = npcap_dir / "Packet.dll"
    return (wpcap.exists() and packet.exists()), npcap_dir


def _query_windows_npcap_service() -> str:
    try:
        from scapy.arch.windows.structures import get_service_status

        info = get_service_status("npcap")
        state = int(info.get("dwCurrentState", 0))
        return WINDOWS_SERVICE_STATES.get(state, f"STATE_{state}")
    except PermissionError:
        return "ACCESS_DENIED"
    except Exception:
        return "UNKNOWN"


def _get_scapy_capture_state() -> tuple[bool, bool, str]:
    use_pcap = bool(getattr(conf, "use_pcap", False))
    use_npcap = bool(getattr(conf, "use_npcap", False))
    l2_cls_name = getattr(getattr(conf, "L2listen", None), "__name__", "None")
    return use_pcap, use_npcap, l2_cls_name


def _is_scapy_l2_unavailable(l2_cls_name: Optional[str] = None) -> bool:
    name = l2_cls_name or getattr(getattr(conf, "L2listen", None), "__name__", "None")
    return name == "None" or "NotAvailable" in name


def _try_refresh_windows_scapy_backend() -> None:
    """Re-initialize Scapy's Windows Npcap/libpcap bindings when Npcap becomes available."""
    if platform.system() != "Windows":
        return
    try:
        conf.use_pcap = True
        import scapy.libs.winpcapy as winpcapy
        import scapy.arch.libpcap as libpcap
        import scapy.arch.windows as win_arch

        importlib.reload(winpcapy)
        importlib.reload(libpcap)
        importlib.reload(win_arch)
    except Exception:
        # Leave Scapy diagnostic state as-is so caller reports the real failure.
        pass


def _probe_l2_socket(interface: Optional[str] = None) -> tuple[bool, Optional[str], bool]:
    """Open and immediately close a Layer-2 capture socket without sniffing traffic.

    Returns (ok, error_message, is_permission_error).
    """
    if _is_scapy_l2_unavailable():
        return False, "Scapy L2listen socket is unavailable (_NotAvailableSocket).", False
    l2_cls = conf.L2listen
    kwargs: dict[str, object] = {}
    if interface:
        kwargs["iface"] = interface
    sock = None
    try:
        sock = l2_cls(**kwargs)
        return True, None, False
    except PermissionError as exc:
        return False, str(exc), True
    except (OSError, RuntimeError) as exc:
        msg = str(exc)
        low = msg.lower()
        is_perm = (
            "permission" in low
            or "access is denied" in low
            or "operation not permitted" in low
            or "cap_net_raw" in low
        )
        return False, msg, is_perm
    except Exception as exc:
        return False, str(exc), False
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def diagnose_capture_backend(
    interface: Optional[str] = None,
    probe_socket: bool = False,
    refresh_windows_backend: bool = False,
) -> CaptureBackendDiagnostic:
    """Inspect OS, Npcap/libpcap, Scapy backend, permissions, and interface readiness."""
    os_name = platform.system()
    os_release = platform.release()
    scapy_ver = str(getattr(scapy, "__version__", "unknown"))

    if refresh_windows_backend and os_name == "Windows":
        npcap_ok, _ = _check_windows_npcap_files()
        if npcap_ok and _is_scapy_l2_unavailable():
            _try_refresh_windows_scapy_backend()

    interfaces = list_interfaces()
    use_pcap, use_npcap, l2_cls_name = _get_scapy_capture_state()
    l2_unavailable = _is_scapy_l2_unavailable(l2_cls_name)

    if os_name == "Windows":
        npcap_installed, npcap_dir = _check_windows_npcap_files()
        service_status = _query_windows_npcap_service()
        backend_name = (
            "Npcap (Scapy libpcap/L2listen)"
            if use_npcap
            else ("Scapy libpcap" if use_pcap else f"Unavailable ({l2_cls_name})")
        )
        details = (
            f"os={os_name} {os_release}; scapy={scapy_ver}; "
            f"npcap_dir={npcap_dir}; npcap_files={npcap_installed}; "
            f"npcap_service={service_status}; use_pcap={use_pcap}; "
            f"use_npcap={use_npcap}; L2listen={l2_cls_name}; interfaces={len(interfaces)}"
        )

        if not npcap_installed:
            return CaptureBackendDiagnostic(
                os_name=os_name,
                os_release=os_release,
                scapy_version=scapy_ver,
                capture_backend=backend_name,
                npcap_installed=False,
                npcap_service_status=service_status,
                scapy_use_pcap=use_pcap,
                scapy_use_npcap=use_npcap,
                interfaces=interfaces,
                layer2_available=False,
                permission_issue=False,
                status_code="npcap_not_installed",
                status_label="SETUP REQUIRED",
                headline="Windows Packet Capture Driver Missing",
                explanation="NetPulse can analyse existing PCAP files, but live network capture requires Npcap on Windows.",
                recommended_action=(
                    f"Download Npcap from {NPCAP_DOWNLOAD_URL}, install it (Scapy recommends leaving "
                    "WinPcap API-compatible mode disabled), restart Windows if requested, then restart NetPulse."
                ),
                details=details,
            )

        if service_status in {"NOT_INSTALLED", "STOPPED"}:
            return CaptureBackendDiagnostic(
                os_name=os_name,
                os_release=os_release,
                scapy_version=scapy_ver,
                capture_backend=backend_name,
                npcap_installed=True,
                npcap_service_status=service_status,
                scapy_use_pcap=use_pcap,
                scapy_use_npcap=use_npcap,
                interfaces=interfaces,
                layer2_available=False,
                permission_issue=False,
                status_code="npcap_driver_unavailable",
                status_label="SETUP REQUIRED",
                headline="Npcap Driver Service Not Running",
                explanation=(
                    f"Npcap DLLs were found at {npcap_dir}, but the Npcap kernel driver service "
                    f"status is '{service_status}'."
                ),
                recommended_action=(
                    "Start the Npcap service ('sc start npcap' in an Administrator PowerShell) or "
                    "reinstall Npcap / reboot Windows, then click 'Check Capture Backend Again'."
                ),
                details=details,
            )

        if not use_pcap or l2_unavailable:
            return CaptureBackendDiagnostic(
                os_name=os_name,
                os_release=os_release,
                scapy_version=scapy_ver,
                capture_backend=backend_name,
                npcap_installed=True,
                npcap_service_status=service_status,
                scapy_use_pcap=use_pcap,
                scapy_use_npcap=use_npcap,
                interfaces=interfaces,
                layer2_available=False,
                permission_issue=False,
                status_code="backend_init_failed",
                status_label="SETUP REQUIRED",
                headline="Scapy Windows Capture Backend Initialization Failed",
                explanation=(
                    "Npcap appears installed, but Scapy could not initialize its Layer-2 libpcap backend "
                    "(conf.use_pcap is False or L2listen is unavailable)."
                ),
                recommended_action=(
                    "Restart NetPulse after Npcap installation, or click 'Check Capture Backend Again'. "
                    "Verify Npcap installation (recommended: WinPcap compatibility mode disabled)."
                ),
                details=details,
            )

        if not interfaces:
            return CaptureBackendDiagnostic(
                os_name=os_name,
                os_release=os_release,
                scapy_version=scapy_ver,
                capture_backend=backend_name,
                npcap_installed=True,
                npcap_service_status=service_status,
                scapy_use_pcap=use_pcap,
                scapy_use_npcap=use_npcap,
                interfaces=interfaces,
                layer2_available=False,
                permission_issue=False,
                status_code="no_interfaces",
                status_label="SETUP REQUIRED",
                headline="No Network Interfaces Available",
                explanation="Npcap is loaded, but no usable network capture adapters were enumerated.",
                recommended_action="Check that at least one network adapter is enabled and click 'Refresh Interfaces'.",
                details=details,
            )

        if interface and interface not in interfaces:
            return CaptureBackendDiagnostic(
                os_name=os_name,
                os_release=os_release,
                scapy_version=scapy_ver,
                capture_backend=backend_name,
                npcap_installed=True,
                npcap_service_status=service_status,
                scapy_use_pcap=use_pcap,
                scapy_use_npcap=use_npcap,
                interfaces=interfaces,
                layer2_available=False,
                permission_issue=False,
                status_code="invalid_interface",
                status_label="INVALID INTERFACE",
                headline="Selected Interface Not Found",
                explanation=f"Interface '{interface}' was not found among the {len(interfaces)} available adapters.",
                recommended_action="Click 'Refresh Interfaces' and select a valid adapter.",
                details=details,
            )

        if probe_socket:
            ok, err_msg, is_perm = _probe_l2_socket(interface)
            if not ok:
                if is_perm:
                    return CaptureBackendDiagnostic(
                        os_name=os_name,
                        os_release=os_release,
                        scapy_version=scapy_ver,
                        capture_backend=backend_name,
                        npcap_installed=True,
                        npcap_service_status=service_status,
                        scapy_use_pcap=use_pcap,
                        scapy_use_npcap=use_npcap,
                        interfaces=interfaces,
                        layer2_available=False,
                        permission_issue=True,
                        status_code="permission_denied",
                        status_label="PERMISSION DENIED",
                        headline="Live Capture Permission Denied",
                        explanation=f"Npcap is installed, but opening the Layer-2 socket failed: {err_msg}",
                        recommended_action=(
                            "Run NetPulse from an Administrator PowerShell/Terminal, or reinstall Npcap without "
                            "'Restrict Npcap driver's access to Administrators only'."
                        ),
                        details=details,
                    )
                return CaptureBackendDiagnostic(
                    os_name=os_name,
                    os_release=os_release,
                    scapy_version=scapy_ver,
                    capture_backend=backend_name,
                    npcap_installed=True,
                    npcap_service_status=service_status,
                    scapy_use_pcap=use_pcap,
                    scapy_use_npcap=use_npcap,
                    interfaces=interfaces,
                    layer2_available=False,
                    permission_issue=False,
                    status_code="backend_init_failed",
                    status_label="SETUP REQUIRED",
                    headline="Layer-2 Socket Probe Failed",
                    explanation=f"Could not open Scapy Layer-2 capture socket: {err_msg}",
                    recommended_action="Verify adapter state, restart NetPulse, or check Npcap service status.",
                    details=details,
                )

        # Do not claim verified readiness unless socket probe succeeded OR service is confirmed RUNNING
        # with Scapy Npcap backend initialized.
        if probe_socket or service_status == "RUNNING":
            return CaptureBackendDiagnostic(
                os_name=os_name,
                os_release=os_release,
                scapy_version=scapy_ver,
                capture_backend=backend_name,
                npcap_installed=True,
                npcap_service_status=service_status,
                scapy_use_pcap=use_pcap,
                scapy_use_npcap=use_npcap,
                interfaces=interfaces,
                layer2_available=True,
                permission_issue=False,
                status_code="ready",
                status_label="READY",
                headline="Windows Live Capture Ready",
                explanation="Npcap driver and Scapy Layer-2 capture backend are ready.",
                recommended_action="Select a network adapter and click 'Start Capture'.",
                details=details,
            )

        return CaptureBackendDiagnostic(
            os_name=os_name,
            os_release=os_release,
            scapy_version=scapy_ver,
            capture_backend=backend_name,
            npcap_installed=True,
            npcap_service_status=service_status,
            scapy_use_pcap=use_pcap,
            scapy_use_npcap=use_npcap,
            interfaces=interfaces,
            layer2_available=False,
            permission_issue=False,
            status_code="npcap_driver_unavailable",
            status_label="CHECK REQUIRED",
            headline="Npcap Driver Verification Needed",
            explanation=(
                f"Npcap DLLs exist, but service status is '{service_status}' and Layer-2 socket "
                "access has not yet been verified."
            ),
            recommended_action="Click 'Check Capture Backend Again' to verify Layer-2 socket access.",
            details=details,
        )

    # Linux / POSIX path: never require Npcap or apply Windows-only config.
    backend_name = (
        f"Linux AF_PACKET / {l2_cls_name}"
        if os_name == "Linux"
        else f"POSIX {l2_cls_name}"
    )
    geteuid_fn = getattr(os, "geteuid", None)
    is_root = bool(geteuid_fn() == 0) if callable(geteuid_fn) else False
    details = (
        f"os={os_name} {os_release}; scapy={scapy_ver}; euid_root={is_root}; "
        f"use_pcap={use_pcap}; L2listen={l2_cls_name}; interfaces={len(interfaces)}"
    )

    if l2_unavailable:
        return CaptureBackendDiagnostic(
            os_name=os_name,
            os_release=os_release,
            scapy_version=scapy_ver,
            capture_backend=backend_name,
            npcap_installed=None,
            npcap_service_status=None,
            scapy_use_pcap=use_pcap,
            scapy_use_npcap=False,
            interfaces=interfaces,
            layer2_available=False,
            permission_issue=False,
            status_code="backend_init_failed",
            status_label="SETUP REQUIRED",
            headline="Scapy Layer-2 Backend Unavailable",
            explanation="Scapy Layer-2 socket backend could not be initialized on this host.",
            recommended_action="Ensure libpcap/AF_PACKET support is available and check Python environment.",
            details=details,
        )

    if not interfaces:
        return CaptureBackendDiagnostic(
            os_name=os_name,
            os_release=os_release,
            scapy_version=scapy_ver,
            capture_backend=backend_name,
            npcap_installed=None,
            npcap_service_status=None,
            scapy_use_pcap=use_pcap,
            scapy_use_npcap=False,
            interfaces=interfaces,
            layer2_available=False,
            permission_issue=False,
            status_code="no_interfaces",
            status_label="SETUP REQUIRED",
            headline="No Network Interfaces Available",
            explanation="No capture interfaces were enumerated by Scapy.",
            recommended_action="Verify network interfaces with 'ip link show' and refresh.",
            details=details,
        )

    if interface and interface not in interfaces:
        return CaptureBackendDiagnostic(
            os_name=os_name,
            os_release=os_release,
            scapy_version=scapy_ver,
            capture_backend=backend_name,
            npcap_installed=None,
            npcap_service_status=None,
            scapy_use_pcap=use_pcap,
            scapy_use_npcap=False,
            interfaces=interfaces,
            layer2_available=False,
            permission_issue=False,
            status_code="invalid_interface",
            status_label="INVALID INTERFACE",
            headline="Selected Interface Not Found",
            explanation=f"Interface '{interface}' is not in the enumerated interface list.",
            recommended_action="Click 'Refresh Interfaces' and choose a valid interface.",
            details=details,
        )

    if probe_socket:
        ok, err_msg, is_perm = _probe_l2_socket(interface)
        if not ok:
            if is_perm:
                return CaptureBackendDiagnostic(
                    os_name=os_name,
                    os_release=os_release,
                    scapy_version=scapy_ver,
                    capture_backend=backend_name,
                    npcap_installed=None,
                    npcap_service_status=None,
                    scapy_use_pcap=use_pcap,
                    scapy_use_npcap=False,
                    interfaces=interfaces,
                    layer2_available=False,
                    permission_issue=True,
                    status_code="permission_denied",
                    status_label="PERMISSION DENIED",
                    headline="Capture Privileges Required",
                    explanation=f"Layer-2 socket permission denied: {err_msg}",
                    recommended_action=(
                        f"Run NetPulse with sudo or grant CAP_NET_RAW to {sys.executable} "
                        "(e.g. sudo setcap cap_net_raw,cap_net_admin=eip <python>)."
                    ),
                    details=details,
                )
            return CaptureBackendDiagnostic(
                os_name=os_name,
                os_release=os_release,
                scapy_version=scapy_ver,
                capture_backend=backend_name,
                npcap_installed=None,
                npcap_service_status=None,
                scapy_use_pcap=use_pcap,
                scapy_use_npcap=False,
                interfaces=interfaces,
                layer2_available=False,
                permission_issue=False,
                status_code="backend_init_failed",
                status_label="SETUP REQUIRED",
                headline="Layer-2 Socket Probe Failed",
                explanation=f"Could not open Layer-2 socket: {err_msg}",
                recommended_action="Verify interface permissions and kernel AF_PACKET availability.",
                details=details,
            )

        return CaptureBackendDiagnostic(
            os_name=os_name,
            os_release=os_release,
            scapy_version=scapy_ver,
            capture_backend=backend_name,
            npcap_installed=None,
            npcap_service_status=None,
            scapy_use_pcap=use_pcap,
            scapy_use_npcap=False,
            interfaces=interfaces,
            layer2_available=True,
            permission_issue=False,
            status_code="ready",
            status_label="READY",
            headline="Linux Live Capture Ready",
            explanation="Native Linux Layer-2 socket probe succeeded.",
            recommended_action="Select an interface and start capture.",
            details=details,
        )

    if is_root:
        return CaptureBackendDiagnostic(
            os_name=os_name,
            os_release=os_release,
            scapy_version=scapy_ver,
            capture_backend=backend_name,
            npcap_installed=None,
            npcap_service_status=None,
            scapy_use_pcap=use_pcap,
            scapy_use_npcap=False,
            interfaces=interfaces,
            layer2_available=True,
            permission_issue=False,
            status_code="ready",
            status_label="READY",
            headline="Linux Live Capture Ready",
            explanation="Running with root privileges using native Linux Layer-2 sockets (no Npcap needed).",
            recommended_action="Select an interface and start capture.",
            details=details,
        )

    return CaptureBackendDiagnostic(
        os_name=os_name,
        os_release=os_release,
        scapy_version=scapy_ver,
        capture_backend=backend_name,
        npcap_installed=None,
        npcap_service_status=None,
        scapy_use_pcap=use_pcap,
        scapy_use_npcap=False,
        interfaces=interfaces,
        layer2_available=False,
        permission_issue=True,
        status_code="permission_denied",
        status_label="PRIVILEGES REQUIRED",
        headline="Elevated Capture Privileges May Be Required",
        explanation=(
            "Running as a non-root user on Linux. Layer-2 raw packet capture requires root or CAP_NET_RAW."
        ),
        recommended_action=(
            "Run with sudo, grant CAP_NET_RAW to the Python binary, or click 'Check Capture Backend Again' "
            "to verify whether CAP_NET_RAW is already configured."
        ),
        details=details,
    )


def check_live_capture_backend(
    probe_socket: bool = False,
    refresh_windows_backend: bool = False,
) -> CaptureBackendDiagnostic:
    """Return Layer-2 live capture capability diagnostics without starting packet capture."""
    return diagnose_capture_backend(
        probe_socket=probe_socket,
        refresh_windows_backend=refresh_windows_backend,
    )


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
    """Capture Layer-2 live packets using Scapy sniff() with strict backend checks.

    Never falls back to Layer-3 sockets (conf.L3socket), because NetPulse requires
    Ethernet and ARP frames for L2 parsing and ARP spoofing indicators.
    """
    diag = diagnose_capture_backend(
        interface=interface,
        probe_socket=False,
        refresh_windows_backend=True,
    )
    if not diag.layer2_available and diag.status_code != "permission_denied":
        # Allow Linux non-root with CAP_NET_RAW to proceed if L2 socket actually opens,
        # while blocking missing Npcap, stopped driver, no interfaces, and invalid interfaces.
        raise CaptureError(f"{diag.headline}: {diag.explanation} {diag.recommended_action}")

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
    except KeyboardInterrupt:
        stats.interrupted = True
    except PermissionError as exc:
        raise CaptureError(
            "Capture permission denied. Run as Administrator (Windows) or root / CAP_NET_RAW (Linux)."
        ) from exc
    except OSError as exc:
        msg = str(exc)
        low = msg.lower()
        if "permission" in low or "access is denied" in low or "operation not permitted" in low:
            raise CaptureError(
                f"Capture permission denied: {msg}. Run as Administrator (Windows) or root / CAP_NET_RAW (Linux)."
            ) from exc
        raise CaptureError(
            f"Live capture failed on interface '{interface or 'default'}': {msg}. "
            "Verify the interface and Layer-2 capture driver."
        ) from exc
    except Exception as exc:
        raise CaptureError(f"Live capture error: {exc}") from exc
    finally:
        stats.elapsed_seconds = time.perf_counter() - t0
        if stop_event is not None and stop_event.is_set():
            stats.interrupted = True

    return packets, stats
