"""Header, navigation sidebar, and stat card widgets for NetPulse TUI."""

from __future__ import annotations

import platform
import sys

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Label, ListItem, ListView, Static

from netpulse import __version__
from netpulse.ui.theme import BANNER_LOGO


NAV_SECTIONS: list[tuple[str, str, str]] = [
    ("dashboard", "1", "Dashboard"),
    ("live", "2", "Live Monitoring"),
    ("pcap", "3", "PCAP Analysis"),
    ("baseline", "4", "Baseline Mgmt"),
    ("alerts", "5", "Security Alerts"),
    ("evaluation", "6", "Evaluation"),
    ("settings", "7", "Settings"),
    ("help", "8", "Help & About"),
    ("protection", "9", "Protection"),
]


class StatusHeader(Static):
    """Top status bar displaying NetPulse identity, runtime environment, and independent readiness."""

    def __init__(
        self,
        backend_ready: bool = False,
        backend_label: str = "SETUP REQUIRED",
        protection_mode: str = "MONITOR ONLY",
        firewall_label: str = "CHECK",
    ) -> None:
        super().__init__(id="status-header")
        self._backend_ready = backend_ready
        self._backend_label = backend_label
        self._engine_status = "READY"
        self._protection_mode = protection_mode
        self._firewall_label = firewall_label

    def _format_title(self) -> str:
        os_info = f"{platform.system()} {platform.release()}"
        py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        return f"NETPULSE v{__version__}  |  Network Security Monitor  |  OS: {os_info}  |  Python: {py_ver}"

    def _format_meta(
        self,
        engine_status: str,
        live_status: str,
        prot_mode: str,
        fw_status: str,
    ) -> str:
        return (
            f"DETECTION: {engine_status} | PCAP: READY | LIVE: {live_status} | "
            f"MODE: {prot_mode} | FIREWALL: {fw_status} | OFFLINE: YES"
        )

    def compose(self) -> ComposeResult:
        with Vertical(classes="header-grid"):
            yield Static(self._format_title(), id="banner-title")
            yield Static(
                self._format_meta(
                    self._engine_status,
                    self._backend_label,
                    self._protection_mode,
                    self._firewall_label,
                ),
                id="header-meta",
            )

    def update_status(
        self,
        engine_status: str,
        backend_label: str,
        protection_mode: str | None = None,
        firewall_label: str | None = None,
    ) -> None:
        self._engine_status = engine_status
        self._backend_label = backend_label
        if protection_mode is not None:
            self._protection_mode = protection_mode
        if firewall_label is not None:
            self._firewall_label = firewall_label
        meta = self.query_one("#header-meta", Static)
        meta.update(
            self._format_meta(
                engine_status,
                backend_label,
                self._protection_mode,
                self._firewall_label,
            )
        )


class StatCard(Vertical):
    """Single KPI card showing an honest real metric without fabrication."""

    def __init__(self, card_id: str, label: str, value: str = "0", sub: str = "") -> None:
        super().__init__(id=card_id, classes="stat-card")
        self._label_text = label
        self._value_text = value
        self._sub_text = sub

    def compose(self) -> ComposeResult:
        yield Label(self._label_text, classes="stat-label")
        yield Static(self._value_text, id=f"{self.id}-val", classes="stat-value")
        yield Static(self._sub_text, id=f"{self.id}-sub", classes="stat-sub")

    def set_value(self, value: str, sub: str = "") -> None:
        self.query_one(f"#{self.id}-val", Static).update(value)
        self.query_one(f"#{self.id}-sub", Static).update(sub)


class NavSidebar(Vertical):
    """Left navigation rail with keyboard-accessible section entries."""

    def __init__(self) -> None:
        super().__init__(id="nav-sidebar")

    def compose(self) -> ComposeResult:
        yield Static("NAVIGATION", id="nav-title")
        items = [
            ListItem(Label(f"[{key}] {title}"), id=f"nav-{section_id}")
            for section_id, key, title in NAV_SECTIONS
        ]
        yield ListView(*items, id="nav-list")


def render_banner_text() -> str:
    """Return formatted startup banner text."""
    return (
        f"[bold #d97757]{BANNER_LOGO}[/]\n"
        f"[bold #e6edf3]NetPulse v{__version__}[/] "
        "[#8b949e]— Explainable Statistical Network Intrusion Detection System[/]"
    )
