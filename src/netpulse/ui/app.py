"""Main Textual application shell for NetPulse."""

from __future__ import annotations

from typing import Optional

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.events import Resize
from textual.widgets import ContentSwitcher, Footer, ListView

from netpulse.ui.screens import (
    AlertsView,
    BaselineView,
    DashboardView,
    EvaluationView,
    HelpAboutView,
    LiveMonitorView,
    PcapAnalysisView,
    ProtectionView,
    SettingsView,
)
from netpulse.ui.services import AppState, get_backend_status, initialize_app_state
from netpulse.ui.theme import TEXTUAL_CSS
from netpulse.ui.widgets.common import NAV_SECTIONS, NavSidebar, StatusHeader


class NetPulseApp(App[None]):
    """Claude Code-inspired full-screen terminal interface for NetPulse NIDS."""

    TITLE = "NetPulse NIDS"
    CSS = TEXTUAL_CSS

    BINDINGS = [
        Binding("1", "switch_tab('dashboard')", "Dashboard", show=False),
        Binding("2", "switch_tab('live')", "Live", show=False),
        Binding("3", "switch_tab('pcap')", "PCAP", show=False),
        Binding("4", "switch_tab('baseline')", "Baseline", show=False),
        Binding("5", "switch_tab('alerts')", "Alerts", show=False),
        Binding("6", "switch_tab('evaluation')", "Eval", show=False),
        Binding("7", "switch_tab('settings')", "Settings", show=False),
        Binding("8", "switch_tab('help')", "Help", show=False),
        Binding("9", "switch_tab('protection')", "Protection", show=False),
        Binding("r", "refresh_views", "Refresh"),
        Binding("q", "quit", "Quit"),
        Binding("ctrl+c", "quit", "Quit", show=False),
    ]

    def __init__(self, config_path: Optional[str] = None, debug: bool = False) -> None:
        super().__init__()
        self.state: AppState
        self._startup_notices: list[str]
        self.state, self._startup_notices = initialize_app_state(
            config_path=config_path, debug=debug
        )

    def compose(self) -> ComposeResult:
        backend = get_backend_status()
        fw = self.state.protection.check_backend()
        mode_lbl = self.state.protection.policy_cfg.mode.replace("_", " ").upper()
        yield StatusHeader(
            backend_ready=backend.layer2_available,
            backend_label=backend.status_label,
            protection_mode=mode_lbl,
            firewall_label=fw.status_label,
        )

        with Horizontal(id="main-body"):
            yield NavSidebar()
            with ContentSwitcher(initial="dashboard", id="content-switcher"):
                yield DashboardView(id="dashboard")
                yield LiveMonitorView(id="live")
                yield PcapAnalysisView(id="pcap")
                yield BaselineView(id="baseline")
                yield AlertsView(id="alerts")
                yield EvaluationView(id="evaluation")
                yield SettingsView(id="settings")
                yield HelpAboutView(id="help")
                yield ProtectionView(id="protection")

        yield Footer()

    def on_mount(self) -> None:
        nav_list = self.query_one("#nav-list", ListView)
        nav_list.index = 0
        for notice in self._startup_notices:
            self.notify(notice, severity="warning", timeout=6)

    def on_resize(self, event: Resize) -> None:
        """Gracefully adapt sidebar and grid layout on smaller terminal windows."""
        try:
            sidebar = self.query_one("#nav-sidebar", NavSidebar)
            sidebar.styles.width = 20 if event.size.width < 95 else 28
            for grid in self.query(".stat-grid"):
                grid.styles.grid_size_columns = 1 if event.size.width < 85 else (2 if event.size.width < 115 else 3)
        except Exception:
            pass

    def on_list_view_highlighted(self, event: ListView.Highlighted) -> None:
        if event.list_view.id != "nav-list" or event.item is None or not event.item.id:
            return
        section = event.item.id.removeprefix("nav-")
        self.switch_section(section)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        if event.list_view.id != "nav-list" or event.item is None or not event.item.id:
            return
        section = event.item.id.removeprefix("nav-")
        self.switch_section(section)

    def action_switch_tab(self, section: str) -> None:
        self.switch_section(section)

    def action_refresh_views(self) -> None:
        self.sync_views()
        self.notify("Session views refreshed", timeout=2)

    def switch_section(self, section: str) -> None:
        valid_ids = [s[0] for s in NAV_SECTIONS]
        if section not in valid_ids:
            return
        switcher = self.query_one("#content-switcher", ContentSwitcher)
        if switcher.current != section:
            switcher.current = section
        nav_list = self.query_one("#nav-list", ListView)
        target_idx = valid_ids.index(section)
        if nav_list.index != target_idx:
            nav_list.index = target_idx

    def sync_views(self, probe_backend: bool = False) -> None:
        """Refresh dashboard, baseline, alerts, evaluation, protection, and header from AppState."""
        backend = get_backend_status(probe_socket=probe_backend, refresh_windows_backend=probe_backend)
        backend_label = "CAPTURING" if self.state.active_capture else backend.status_label
        engine_label = "CAPTURING" if self.state.active_capture else "READY"
        fw = self.state.protection.check_backend()
        mode_lbl = self.state.protection.policy_cfg.mode.replace("_", " ").upper()
        self.query_one(StatusHeader).update_status(
            engine_label,
            backend_label,
            protection_mode=mode_lbl,
            firewall_label=fw.status_label,
        )
        self.query_one("#dashboard", DashboardView).refresh_from_state()
        self.query_one("#baseline", BaselineView).refresh_from_state()
        self.query_one("#alerts", AlertsView).refresh_from_state()
        self.query_one("#evaluation", EvaluationView).refresh_from_state()
        self.query_one("#protection", ProtectionView).refresh_from_state()
