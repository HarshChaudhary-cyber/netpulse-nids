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
]


class StatusHeader(Static):
    """Top status bar displaying NetPulse identity, runtime environment, and readiness."""

    def __init__(self, backend_ready: bool = False, backend_label: str = "Checking...") -> None:
        super().__init__(id="status-header")
        self._backend_ready = backend_ready
        self._backend_label = backend_label
        self._engine_status = "READY"

    def compose(self) -> ComposeResult:
        os_info = f"{platform.system()} {platform.release()}"
        py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        with Horizontal(classes="header-grid"):
            yield Static(
                f"NETPULSE v{__version__}  |  Explainable Statistical NIDS",
                id="banner-title",
            )
            yield Static(
                f"OS: {os_info}  |  Python: {py_ver}  |  Mode: OFFLINE-READY  |  "
                f"Engine: {self._engine_status}  |  Live: {self._backend_label}",
                id="header-meta",
            )

    def update_status(self, engine_status: str, backend_label: str) -> None:
        self._engine_status = engine_status
        self._backend_label = backend_label
        os_info = f"{platform.system()} {platform.release()}"
        py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        meta = self.query_one("#header-meta", Static)
        meta.update(
            f"OS: {os_info}  |  Python: {py_ver}  |  Mode: OFFLINE-READY  |  "
            f"Engine: {engine_status}  |  Live: {backend_label}"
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
