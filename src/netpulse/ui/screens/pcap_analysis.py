"""Interactive offline PCAP analysis screen."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Optional

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Input, Label, Select, Static, Switch

from netpulse.capture import CaptureError
from netpulse.models import Alert
from netpulse.ui.services import AppState, discover_files, run_pcap_analysis


class PcapAnalysisView(Container):
    """Offline PCAP inspection, alerting, and per-alert explanation screen."""

    def __init__(self, id: str | None = None) -> None:
        super().__init__(id=id)
        self._last_alerts: list[Alert] = []

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="screen-scroll"):
            yield Static("Offline PCAP Analysis", classes="section-title")

            with Vertical(classes="panel-box"):
                with Horizontal(classes="form-row"):
                    yield Label("Available PCAPs:", classes="form-label")
                    yield Select([], prompt="Choose discovered PCAP...", allow_blank=True, id="pcap-select", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("PCAP Path:", classes="form-label")
                    yield Input(value="data/sample_pcaps/exp_02_port_scan_syn.pcap", id="pcap-path", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Z-Score Threshold:", classes="form-label")
                    yield Input(value="3.0", id="pcap-z-threshold", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Save Alerts (Disk):", classes="form-label")
                    yield Switch(value=False, id="pcap-save-switch")

                with Horizontal(classes="button-row"):
                    yield Button("Run PCAP Analysis", id="pcap-run", variant="primary")
                    yield Button("Refresh PCAP List", id="pcap-refresh-list")

                yield Static("Status: Ready (uses active baseline if loaded)", id="pcap-status", classes="muted-text")

            with Vertical(classes="panel-box"):
                yield Static("Packet & Flow Summary", classes="section-title")
                yield Static("No PCAP analyzed yet.", id="pcap-summary")

            with Vertical(classes="panel-box"):
                yield Static("Suspicious / Flagged Source IPs", classes="section-title")
                yield DataTable(id="pcap-src-table")

            with Vertical(classes="panel-box"):
                yield Static("Generated Alerts (Select a row for explanation)", classes="section-title")
                yield DataTable(id="pcap-alerts-table")
                yield Static("Select an alert row to view feature scores and detection reasons.", id="pcap-alert-detail", classes="detail-box")

    def on_mount(self) -> None:
        src_table = self.query_one("#pcap-src-table", DataTable)
        src_table.add_columns("Source IP", "Alerts", "Categories", "Max Packets", "Unique Dst Ports", "TCP SYNs")

        alert_table = self.query_one("#pcap-alerts-table", DataTable)
        alert_table.cursor_type = "row"
        alert_table.add_columns("Severity", "Category", "Source IP", "Window", "Primary Reason")

        self._refresh_pcap_choices()
        state: AppState = self.app.state  # type: ignore[attr-defined]
        self.query_one("#pcap-z-threshold", Input).value = f"{state.config.anomaly.z_threshold:.2f}"

    def _refresh_pcap_choices(self) -> None:
        pcaps = discover_files((".pcap", ".pcapng"), roots=("data",))
        select = self.query_one("#pcap-select", Select)
        select.set_options([(str(p.as_posix()), str(p.as_posix())) for p in pcaps])

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "pcap-select" and isinstance(event.value, str):
            self.query_one("#pcap-path", Input).value = event.value

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "pcap-refresh-list":
            self._refresh_pcap_choices()
            return
        if event.button.id == "pcap-run":
            await self._run_analysis()

    async def _run_analysis(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        status = self.query_one("#pcap-status", Static)
        summary = self.query_one("#pcap-summary", Static)
        run_btn = self.query_one("#pcap-run", Button)

        pcap_path = self.query_one("#pcap-path", Input).value.strip()
        if not pcap_path:
            status.update("[bold #f85149]Error:[/] Enter a PCAP file path.")
            return

        try:
            z_thresh = float(self.query_one("#pcap-z-threshold", Input).value.strip())
            if z_thresh <= 0:
                raise ValueError("Z-score threshold must be > 0.")
        except ValueError as exc:
            status.update(f"[bold #f85149]Invalid Z-score threshold:[/] {exc}")
            return

        save_alerts = bool(self.query_one("#pcap-save-switch", Switch).value)
        run_btn.disabled = True
        status.update(f"[bold #58a6ff]Analyzing {pcap_path}...[/]")

        try:
            result = await asyncio.to_thread(
                run_pcap_analysis,
                Path(pcap_path),
                state.baseline,
                state.config,
                z_thresh,
                save_alerts,
            )
            state.total_packets_processed += result.stats.packets_processed
            state.last_analysis_source = result.source
            state.last_capture_stats = result.stats
            state.last_windows = result.windows
            state.last_analysis_status = f"PCAP OK ({len(result.alerts)} alerts)"
            state.alerts = result.alerts + state.alerts
            self._last_alerts = result.alerts

            baseline_note = (
                f"Baseline active ({state.baseline.sample_count} windows)"
                if state.baseline
                else "No baseline loaded (attack-signature rules only)"
            )
            persisted_note = (
                f" | Saved: {result.persisted_paths}"
                if result.persisted_paths
                else ""
            )
            summary.update(
                f"File: {result.source} | Captured: {result.stats.packets_captured} | "
                f"Processed: {result.stats.packets_processed} | Parse Errors: {result.stats.parse_errors} | "
                f"Windows: {len(result.windows)} | Alerts: {len(result.alerts)} | "
                f"Throughput: {result.stats.throughput_pps:.2f} pkt/s\n"
                f"[#8b949e]{baseline_note}{persisted_note}[/]"
            )

            # Populate suspicious source IPs table
            src_table = self.query_one("#pcap-src-table", DataTable)
            src_table.clear(columns=False)
            alerts_by_ip: dict[str, list[Alert]] = {}
            for a in result.alerts:
                alerts_by_ip.setdefault(a.src_ip, []).append(a)
            win_by_ip: dict[str, list] = {}
            for w in result.windows:
                win_by_ip.setdefault(w.src_ip, []).append(w)

            for ip, ip_alerts in sorted(alerts_by_ip.items()):
                ip_wins = win_by_ip.get(ip, [])
                max_pkts = max((w.packet_count for w in ip_wins), default=0)
                max_ports = max((w.unique_dst_ports for w in ip_wins), default=0)
                max_syns = max((w.tcp_syn_count for w in ip_wins), default=0)
                cats = ", ".join(sorted({a.category for a in ip_alerts}))
                src_table.add_row(ip, str(len(ip_alerts)), cats, str(max_pkts), str(max_ports), str(max_syns))

            # Populate alerts table
            alert_table = self.query_one("#pcap-alerts-table", DataTable)
            alert_table.clear(columns=False)
            for idx, alert in enumerate(result.alerts):
                alert_table.add_row(
                    alert.severity.upper(),
                    alert.category,
                    alert.src_ip,
                    f"{alert.window_start:.1f}-{alert.window_end:.1f}",
                    (alert.reasons[0] if alert.reasons else "")[:95],
                    key=str(idx),
                )

            if result.alerts:
                self._show_alert_detail(result.alerts[0])
            else:
                self.query_one("#pcap-alert-detail", Static).update(
                    "No alerts triggered for this PCAP under current baseline and threshold."
                )

            status.update(f"[bold #3fb950]Completed:[/] {len(result.alerts)} alerts detected.")
            self.app.sync_views()  # type: ignore[attr-defined]
        except FileNotFoundError as exc:
            status.update(f"[bold #f85149]Missing PCAP file:[/] {exc}")
        except CaptureError as exc:
            status.update(f"[bold #f85149]Corrupted or unreadable PCAP:[/] {exc}")
        except ValueError as exc:
            status.update(f"[bold #f85149]Configuration/Input error:[/] {exc}")
        except Exception as exc:
            detail = f"{type(exc).__name__}: {exc}" if state.debug else str(exc)
            status.update(f"[bold #f85149]Analysis failed:[/] {detail}")
        finally:
            run_btn.disabled = False

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "pcap-alerts-table":
            return
        try:
            idx = int(str(event.row_key.value))
            if 0 <= idx < len(self._last_alerts):
                self._show_alert_detail(self._last_alerts[idx])
        except Exception:
            pass

    def _show_alert_detail(self, alert: Alert) -> None:
        lines = [
            f"[bold #f0883e]{alert.category}[/] ({alert.severity.upper()}) | src={alert.src_ip}",
            f"[#8b949e]{alert.confidence_note}[/]",
            "[bold]Reasons:[/]",
        ]
        for r in alert.reasons:
            lines.append(f"  - {r}")
        flagged_scores = [s for s in alert.feature_scores if s.get("status") == "anomalous"]
        if flagged_scores:
            lines.append("[bold]Anomalous Feature Scores:[/]")
            for s in flagged_scores[:8]:
                lines.append(
                    f"  - {s['feature']}: obs={s['observed']:.2f}, "
                    f"mean={s['baseline_mean']:.2f}, std={s['baseline_std']:.2f}, "
                    f"z={s['z_score']}, mad_z={s['mad_z_score']}"
                )
        self.query_one("#pcap-alert-detail", Static).update("\n".join(lines))
