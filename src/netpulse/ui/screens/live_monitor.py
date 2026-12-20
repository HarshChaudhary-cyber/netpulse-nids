"""Live network monitoring screen wrapping finite batch Scapy capture."""

from __future__ import annotations

import asyncio
import threading
from typing import Optional

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Input, Label, Select, Static

from netpulse.capture import CaptureError
from netpulse.ui.services import (
    AppState,
    get_available_interfaces,
    get_backend_status,
    run_live_capture_analysis,
)


class LiveMonitorView(Container):
    """Finite batch live capture view with honest OS backend reporting and safe stop."""

    def __init__(self, id: str | None = None) -> None:
        super().__init__(id=id)
        self._stop_event: Optional[threading.Event] = None

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="screen-scroll"):
            yield Static("Live Network Monitoring (Finite Batch Capture)", classes="section-title")
            yield Static("", id="live-backend-box", classes="panel-box")

            with Vertical(classes="panel-box"):
                with Horizontal(classes="form-row"):
                    yield Label("Interface:", classes="form-label")
                    yield Select([], prompt="Select interface (or default)", allow_blank=True, id="live-iface-select", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("BPF Filter:", classes="form-label")
                    yield Input(value="", placeholder="Optional, e.g. tcp or arp", id="live-bpf", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Packet Limit:", classes="form-label")
                    yield Input(value="50", id="live-count", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Timeout (sec):", classes="form-label")
                    yield Input(value="10", id="live-timeout", classes="form-input")

                with Horizontal(classes="button-row"):
                    yield Button("Start Capture", id="live-start", variant="primary")
                    yield Button("Stop Capture", id="live-stop", disabled=True)
                    yield Button("Refresh Interfaces", id="live-refresh-ifaces")

                yield Static("Status: Idle (finite batch capture via Scapy sniff; not continuous streaming)", id="live-status", classes="muted-text")

            with Vertical(classes="panel-box"):
                yield Static("Capture Statistics & Parsed Alerts", classes="section-title")
                yield Static("No live capture executed in this session.", id="live-stats-summary")
                yield DataTable(id="live-alerts-table")

    def on_mount(self) -> None:
        table = self.query_one("#live-alerts-table", DataTable)
        table.add_columns("Severity", "Category", "Source IP", "Window End", "Reasons")
        self._refresh_backend_and_ifaces()

    def _refresh_backend_and_ifaces(self) -> None:
        backend = get_backend_status()
        box = self.query_one("#live-backend-box", Static)
        if backend.available:
            box.update(
                f"[bold #3fb950]Live Backend Ready ({backend.os_name}):[/] {backend.backend_detail}\n"
                f"[#8b949e]{backend.reason} Note: captures run as bounded batches (count/timeout) via Scapy sniff().[/]"
            )
        else:
            box.update(
                f"[bold #d29922]Live Capture Unavailable ({backend.os_name}):[/] {backend.backend_detail}\n"
                f"[#8b949e]{backend.reason}[/]"
            )

        ifaces = get_available_interfaces()
        select = self.query_one("#live-iface-select", Select)
        options = [(iface, iface) for iface in ifaces]
        select.set_options(options)

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "live-refresh-ifaces":
            self._refresh_backend_and_ifaces()
            return
        if event.button.id == "live-stop":
            if self._stop_event is not None:
                self._stop_event.set()
                self.query_one("#live-status", Static).update("Status: Stopping capture safely...")
            return
        if event.button.id == "live-start":
            await self._start_capture()

    async def _start_capture(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        status_lbl = self.query_one("#live-status", Static)
        stats_box = self.query_one("#live-stats-summary", Static)
        start_btn = self.query_one("#live-start", Button)
        stop_btn = self.query_one("#live-stop", Button)

        raw_iface = self.query_one("#live-iface-select", Select).value
        iface = raw_iface if isinstance(raw_iface, str) else None
        bpf = self.query_one("#live-bpf", Input).value.strip()

        try:
            count_val = self.query_one("#live-count", Input).value.strip()
            timeout_val = self.query_one("#live-timeout", Input).value.strip()
            packet_limit = int(count_val) if count_val else None
            timeout_sec = float(timeout_val) if timeout_val else None
            if packet_limit is not None and packet_limit <= 0:
                raise ValueError("Packet limit must be positive.")
            if timeout_sec is not None and timeout_sec <= 0:
                raise ValueError("Timeout must be positive.")
        except ValueError as exc:
            status_lbl.update(f"[bold #f85149]Invalid input:[/] {exc}")
            return

        self._stop_event = threading.Event()
        state.active_capture = True
        start_btn.disabled = True
        stop_btn.disabled = False
        status_lbl.update("[bold #58a6ff]Capturing live packets (bounded batch)...[/]")
        self.app.sync_views()  # type: ignore[attr-defined]

        try:
            result = await asyncio.to_thread(
                run_live_capture_analysis,
                iface,
                bpf,
                packet_limit,
                timeout_sec,
                state.baseline,
                state.config,
                self._stop_event,
                None,
                False,
            )
            state.total_packets_processed += result.stats.packets_processed
            state.last_analysis_source = result.source
            state.last_capture_stats = result.stats
            state.last_windows = result.windows
            state.last_analysis_status = f"Live OK ({len(result.alerts)} alerts)"
            state.alerts = result.alerts + state.alerts

            stats_box.update(
                f"Source: {result.source} | Captured: {result.stats.packets_captured} | "
                f"Processed: {result.stats.packets_processed} | Parse Errors: {result.stats.parse_errors} | "
                f"Windows: {len(result.windows)} | Elapsed: {result.stats.elapsed_seconds:.2f}s | "
                f"Throughput: {result.stats.throughput_pps:.2f} pkt/s"
            )
            table = self.query_one("#live-alerts-table", DataTable)
            table.clear(columns=False)
            for alert in result.alerts:
                table.add_row(
                    alert.severity.upper(),
                    alert.category,
                    alert.src_ip,
                    f"{alert.window_end:.2f}",
                    "; ".join(alert.reasons)[:110],
                )
            status_lbl.update(f"[bold #3fb950]Capture complete:[/] {result.stats.packets_processed} packets analyzed.")
        except CaptureError as exc:
            status_lbl.update(f"[bold #d29922]Capture unavailable/stopped:[/] {exc}")
            stats_box.update(f"Capture error: {exc}")
        except Exception as exc:
            msg = str(exc)
            status_lbl.update(f"[bold #f85149]Unexpected error:[/] {msg}")
        finally:
            state.active_capture = False
            start_btn.disabled = False
            stop_btn.disabled = True
            self.app.sync_views()  # type: ignore[attr-defined]
