"""Dashboard screen showing system readiness, real metrics, and quick actions."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Static

from netpulse.explanations import explain_alert
from netpulse.ui.services import AppState, get_backend_status
from netpulse.ui.widgets.common import StatCard, render_banner_text
from netpulse.ui.widgets.modals import TutorialModal


class DashboardView(Container):
    """Main dashboard summarizing honest system state and recent alerts."""

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="screen-scroll"):
            yield Static(render_banner_text(), id="dash-banner", classes="panel-box")
            yield Static("", id="dash-readiness", classes="panel-box")

            with Container(classes="stat-grid"):
                yield StatCard("card-packets", "Packets Processed", "0", "Current session")
                yield StatCard("card-capture", "Live Capture", "IDLE", "Checking backend")
                yield StatCard("card-alerts", "Alerts Loaded", "0", "Session + persisted")
                yield StatCard("card-baseline", "Baseline Status", "NOT LOADED", "No baseline")
                yield StatCard("card-analysis", "Analysis Status", "Idle", "No capture analyzed")
                yield StatCard("card-last", "Last Source", "None", "Offline-ready")

            with Horizontal(classes="button-row"):
                yield Button("Quick Tutorial", id="dash-tutorial", variant="primary")
                yield Button("Security Alerts [5]", id="dash-go-alerts")
                yield Button("Protection [9]", id="dash-go-protection")
                yield Button("PCAP Analysis [3]", id="dash-go-pcap")
                yield Button("Baseline Mgmt [4]", id="dash-go-baseline")
                yield Button("Refresh [r]", id="dash-refresh")

            with Vertical(classes="panel-box"):
                yield Static("Recent Alerts (Actual Loaded / Detected Only)", classes="section-title")
                yield DataTable(id="dash-alerts-table")

    def on_mount(self) -> None:
        table = self.query_one("#dash-alerts-table", DataTable)
        table.add_columns("Severity", "Category", "Source IP", "Window End", "Primary Reason")
        self.refresh_from_state()

    def refresh_from_state(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        backend = get_backend_status()

        fw = state.protection.check_backend()
        mode_str = state.protection.policy_cfg.mode.replace("_", " ").upper()
        fw_color = "#3fb950" if fw.status_label == "READY" else ("#d29922" if fw.status_label == "PERMISSION REQUIRED" else "#f85149")

        readiness = self.query_one("#dash-readiness", Static)
        live_tag = (
            f"[bold #3fb950]{backend.status_label}[/] ({backend.capture_backend})"
            if backend.layer2_available
            else f"[bold #d29922]{backend.status_label}[/] ({backend.headline})"
        )
        readiness.update(
            f"[bold #e6edf3]Detection:[/] [bold #3fb950]READY[/]  |  "
            f"[bold #e6edf3]PCAP Analysis:[/] [bold #3fb950]READY[/]  |  "
            f"[bold #e6edf3]Live Capture ({backend.os_name}):[/] {live_tag}\n"
            f"[bold #e6edf3]Protection Mode:[/] [bold #58a6ff]{mode_str}[/]  |  "
            f"[bold #e6edf3]Firewall Protection:[/] [bold {fw_color}]{fw.status_label}[/]  |  "
            f"[bold #e6edf3]Offline Runtime:[/] [bold #3fb950]YES (Internet Not Required)[/]\n"
            f"[#8b949e]{backend.explanation} | Local firewall rules protect this computer only.[/]"
        )

        pkt_sub = (
            f"Last throughput: {state.last_capture_stats.throughput_pps:.1f} pkt/s"
            if state.last_capture_stats
            else "Run PCAP or Live analysis"
        )
        self.query_one("#card-packets", StatCard).set_value(
            str(state.total_packets_processed), pkt_sub
        )
        self.query_one("#card-capture", StatCard).set_value(
            "ACTIVE" if state.active_capture else backend.status_label,
            backend.capture_backend,
        )
        high_cnt = sum(1 for a in state.alerts if a.severity.lower() == "high")
        self.query_one("#card-alerts", StatCard).set_value(
            str(len(state.alerts)), f"{high_cnt} high severity"
        )
        if state.baseline is not None:
            self.query_one("#card-baseline", StatCard).set_value(
                "LOADED",
                f"{state.baseline.sample_count} windows ({len(state.baseline.features)} feats)",
            )
        else:
            self.query_one("#card-baseline", StatCard).set_value(
                "NOT LOADED", "Train or load a baseline"
            )

        self.query_one("#card-analysis", StatCard).set_value(
            state.last_analysis_status,
            f"z_threshold={state.config.anomaly.z_threshold:.2f}",
        )
        self.query_one("#card-last", StatCard).set_value(
            state.last_analysis_source or "None",
            f"Window={state.config.windowing.window_seconds:.1f}s",
        )

        table = self.query_one("#dash-alerts-table", DataTable)
        table.clear(columns=False)
        for alert in state.alerts[:8]:
            exp = explain_alert(alert)
            table.add_row(
                exp.risk_level,
                exp.friendly_category,
                alert.src_ip,
                f"{alert.window_end:.2f}",
                exp.friendly_title[:90],
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "dash-tutorial":
            self.app.push_screen(TutorialModal())
            return
        mapping = {
            "dash-go-pcap": "pcap",
            "dash-go-baseline": "baseline",
            "dash-go-alerts": "alerts",
            "dash-go-protection": "protection",
        }
        if event.button.id in mapping:
            self.app.switch_section(mapping[event.button.id])  # type: ignore[attr-defined]
        elif event.button.id == "dash-refresh":
            self.refresh_from_state()
