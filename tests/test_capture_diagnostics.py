"""Tests for cross-platform Layer-2 capture diagnostics, Npcap checks, and capture_live."""

from __future__ import annotations

from pathlib import Path
import threading

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

import netpulse.capture as cap
from netpulse.capture import CaptureError, capture_live, diagnose_capture_backend


class _FakeL2Socket:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _PermissionDeniedL2Socket:
    def __init__(self, **kwargs):
        raise PermissionError("Access is denied")


class _FakeNotAvailableSocket:
    pass


_FakeNotAvailableSocket.__name__ = "_NotAvailableSocket"


def test_windows_without_npcap(monkeypatch) -> None:
    monkeypatch.setattr(cap.platform, "system", lambda: "Windows")
    monkeypatch.setattr(cap.platform, "release", lambda: "11")
    monkeypatch.setattr(cap, "_check_windows_npcap_files", lambda: (False, Path(r"C:\Windows\System32\Npcap")))
    monkeypatch.setattr(cap, "_query_windows_npcap_service", lambda: "NOT_INSTALLED")
    monkeypatch.setattr(cap, "list_interfaces", lambda: [r"\Device\NPF_{1111}"])
    monkeypatch.setattr(cap, "_get_scapy_capture_state", lambda: (False, False, "_NotAvailableSocket"))

    diag = diagnose_capture_backend()
    assert diag.status_code == "npcap_not_installed"
    assert diag.status_label == "SETUP REQUIRED"
    assert diag.headline == "Windows Packet Capture Driver Missing"
    assert diag.layer2_available is False
    assert diag.npcap_installed is False
    assert len(diag.interfaces) == 1

    # capture_live must fail with clear diagnostic, never fall back to L3socket
    with pytest.raises(CaptureError, match="Windows Packet Capture Driver Missing"):
        capture_live(interface=r"\Device\NPF_{1111}", packet_limit=1, timeout_seconds=1.0)


def test_windows_npcap_installed_but_driver_stopped(monkeypatch) -> None:
    monkeypatch.setattr(cap.platform, "system", lambda: "Windows")
    monkeypatch.setattr(cap.platform, "release", lambda: "11")
    monkeypatch.setattr(cap, "_check_windows_npcap_files", lambda: (True, Path(r"C:\Windows\System32\Npcap")))
    monkeypatch.setattr(cap, "_query_windows_npcap_service", lambda: "STOPPED")
    monkeypatch.setattr(cap, "list_interfaces", lambda: [r"\Device\NPF_{1111}"])
    monkeypatch.setattr(cap, "_get_scapy_capture_state", lambda: (True, True, "_FakeL2Socket"))

    diag = diagnose_capture_backend()
    assert diag.status_code == "npcap_driver_unavailable"
    assert diag.layer2_available is False
    assert diag.npcap_installed is True
    assert diag.npcap_service_status == "STOPPED"


def test_windows_backend_init_failure_and_permission_denied(monkeypatch) -> None:
    monkeypatch.setattr(cap.platform, "system", lambda: "Windows")
    monkeypatch.setattr(cap.platform, "release", lambda: "11")
    monkeypatch.setattr(cap, "_check_windows_npcap_files", lambda: (True, Path(r"C:\Windows\System32\Npcap")))
    monkeypatch.setattr(cap, "_query_windows_npcap_service", lambda: "RUNNING")
    monkeypatch.setattr(cap, "list_interfaces", lambda: [r"\Device\NPF_{1111}"])
    monkeypatch.setattr(cap, "_get_scapy_capture_state", lambda: (False, False, "_NotAvailableSocket"))

    diag_init = diagnose_capture_backend()
    assert diag_init.status_code == "backend_init_failed"
    assert diag_init.layer2_available is False

    # Now backend initialized, but L2 socket probe raises PermissionError
    monkeypatch.setattr(cap, "_get_scapy_capture_state", lambda: (True, True, "_PermissionDeniedL2Socket"))
    monkeypatch.setattr(cap.conf, "L2listen", _PermissionDeniedL2Socket, raising=False)

    diag_perm = diagnose_capture_backend(probe_socket=True)
    assert diag_perm.status_code == "permission_denied"
    assert diag_perm.permission_issue is True
    assert diag_perm.layer2_available is False


def test_windows_npcap_ready_and_invalid_interface(monkeypatch) -> None:
    monkeypatch.setattr(cap.platform, "system", lambda: "Windows")
    monkeypatch.setattr(cap.platform, "release", lambda: "11")
    monkeypatch.setattr(cap, "_check_windows_npcap_files", lambda: (True, Path(r"C:\Windows\System32\Npcap")))
    monkeypatch.setattr(cap, "_query_windows_npcap_service", lambda: "RUNNING")
    monkeypatch.setattr(cap, "list_interfaces", lambda: [r"\Device\NPF_{ETH0}"])
    monkeypatch.setattr(cap, "_get_scapy_capture_state", lambda: (True, True, "_FakeL2Socket"))
    monkeypatch.setattr(cap.conf, "L2listen", _FakeL2Socket, raising=False)

    diag_ok = diagnose_capture_backend(interface=r"\Device\NPF_{ETH0}", probe_socket=True)
    assert diag_ok.status_code == "ready"
    assert diag_ok.status_label == "READY"
    assert diag_ok.layer2_available is True

    diag_bad_iface = diagnose_capture_backend(interface="nonexistent_eth99", probe_socket=True)
    assert diag_bad_iface.status_code == "invalid_interface"
    assert diag_bad_iface.layer2_available is False

    with pytest.raises(CaptureError, match="Selected Interface Not Found"):
        capture_live(interface="nonexistent_eth99", packet_limit=1, timeout_seconds=1.0)


def test_linux_backend_selection_and_privileges(monkeypatch) -> None:
    monkeypatch.setattr(cap.platform, "system", lambda: "Linux")
    monkeypatch.setattr(cap.platform, "release", lambda: "6.8.0")
    monkeypatch.setattr(cap, "list_interfaces", lambda: ["lo", "enp0s8"])
    monkeypatch.setattr(cap, "_get_scapy_capture_state", lambda: (True, False, "_FakeL2Socket"))
    monkeypatch.setattr(cap.conf, "L2listen", _FakeL2Socket, raising=False)

    # Non-root without probe
    monkeypatch.setattr(cap.os, "geteuid", lambda: 1000, raising=False)
    diag_nonroot = diagnose_capture_backend(probe_socket=False)
    assert diag_nonroot.npcap_installed is None
    assert diag_nonroot.status_code == "permission_denied"
    assert diag_nonroot.layer2_available is False

    # Non-root WITH CAP_NET_RAW verified via socket probe
    diag_cap = diagnose_capture_backend(probe_socket=True)
    assert diag_cap.status_code == "ready"
    assert diag_cap.layer2_available is True

    # Root user
    monkeypatch.setattr(cap.os, "geteuid", lambda: 0, raising=False)
    diag_root = diagnose_capture_backend(probe_socket=False)
    assert diag_root.status_code == "ready"
    assert diag_root.layer2_available is True


def test_capture_live_preserves_l2_packets_and_interruption(monkeypatch) -> None:
    monkeypatch.setattr(cap.platform, "system", lambda: "Linux")
    monkeypatch.setattr(cap, "list_interfaces", lambda: ["enp0s8"])
    monkeypatch.setattr(cap.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(cap, "_get_scapy_capture_state", lambda: (True, False, "_FakeL2Socket"))
    monkeypatch.setattr(cap.conf, "L2listen", _FakeL2Socket, raising=False)

    sample_l2 = (
        Ether(src="aa:bb:cc:00:00:01", dst="aa:bb:cc:00:00:02")
        / IP(src="192.168.56.50", dst="192.168.56.20")
        / TCP(sport=44444, dport=22, flags="S", seq=12345)
    )
    sample_l2.time = 1700000001.5

    def _fake_sniff(**kwargs):
        prn = kwargs["prn"]
        prn(sample_l2)
        if "stop_filter" in kwargs:
            assert kwargs["stop_filter"](sample_l2) is False
        raise KeyboardInterrupt()

    monkeypatch.setattr(cap, "sniff", _fake_sniff)
    stop_ev = threading.Event()
    pkts, stats = capture_live(interface="enp0s8", packet_limit=10, timeout_seconds=5.0, stop_event=stop_ev)

    assert len(pkts) == 1
    assert pkts[0].src_mac == "aa:bb:cc:00:00:01"
    assert pkts[0].dst_mac == "aa:bb:cc:00:00:02"
    assert pkts[0].protocol == "TCP"
    assert pkts[0].is_syn is True
    assert stats.packets_captured == 1
    assert stats.packets_processed == 1
    assert stats.interrupted is True
