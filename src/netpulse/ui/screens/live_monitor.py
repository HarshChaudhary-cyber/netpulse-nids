"""Live network monitoring screen wrapping bounded Layer-2 Scapy capture."""

from __future__ import annotations

import asyncio
import threading
from typing import Optional

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Input, Label, Select, Static

from netpulse.capture import CaptureBackendDiagnostic, CaptureError, NPCAP_DOWNLOAD_URL
from netpulse.ui.services import (
    AppState,
    get_available_interfaces,
    get_backend_status,
    run_live_capture_analysis,
)


def format_backend_panel(diag: CaptureBackendDiagnostic) -> str:
    """Format clear, honest capture-backend diagnostics and Windows setup instructions."""
    if diag.layer2_available:
        return (
            f"[bold #3fb950]STATUS: {diag.status_label}[/] — {diag.headline}\n"
            f"Backend: {diag.capture_backend} | Scapy {diag.scapy_version} | "
            f"Interfaces: {len(diag.interfaces)}\n"
            f"[#8b949e]{diag.explanation} Captures run as bounded batches (packet limit or timeout) via Scapy sniff().[/]\n"
            f"[#8b949e]Diagnostics: {diag.details}[/]"
        )

    if diag.status_code == "npcap_not_installed":
        return (
            f"[bold #d29922]STATUS: {diag.status_label}[/]\n"
            f"[bold #f0883e]{diag.headline}[/]\n\n"
            "NetPulse can analyse existing PCAP files, but live network capture requires Npcap on Windows.\n\n"
            "[bold]Setup Steps:[/]\n"
            f"  1. Download Npcap from {NPCAP_DOWNLOAD_URL}\n"
            "  2. Install Npcap (Scapy recommends leaving WinPcap compatibility mode disabled).\n"
            "  3. Restart Windows if the installer requests it.\n"
            "  4. Restart NetPulse.\n"
            "  5. Refresh network interfaces.\n"
            "  6. Select a network adapter and test capture.\n\n"
            f"[#8b949e]Diagnostics: {diag.details}[/]"
        )

    return (
        f"[bold #d29922]STATUS: {diag.status_label}[/] — [bold #f0883e]{diag.headline}[/]\n"
        f"{diag.explanation}\n"
        f"[bold]Recommended Action:[/] {diag.recommended_action}\n"
        f"[#8b949e]Diagnostics: {diag.details}[/]"
    )


class LiveMonitorView(Container):
    """Finite batch live capture view with honest OS backend diagnostics and safe stop."""

    def __init__(self, id: str | None = None) -> None:
        super().__init__(id=id)
        self._stop_event: Optional[threading.Event] = None
        self._last_diag: Optional[CaptureBackendDiagnostic] = None

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="screen-scroll"):
            yield Static("Live Network Monitoring (Layer-2 Bounded Batch Capture)", classes="section-title")

            with Horizontal(classes="button-row"):
                yield Button("Check Capture Backend Again", id="live-check-backend", variant="primary")
                yield Button("Refresh Interfaces", id="live-refresh-ifaces")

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

                yield Static("Status: Idle (finite batch capture via Scapy sniff; not continuous streaming)", id="live-status", classes="muted-text")

            with Vertical(classes="panel-box"):
                yield Static("Capture Statistics & Parsed Alerts", classes="section-title")
                yield Static("No live capture executed in this session.", id="live-stats-summary")
                yield DataTable(id="live-alerts-table")

    def on_mount(self) -> None:
        table = self.query_one("#live-alerts-table", DataTable)
        table.add_columns("Severity", "Category", "Source IP", "Window End", "Reasons")
        self._refresh_backend_and_ifaces(probe_socket=False, refresh_windows_backend=False)

    def _refresh_backend_and_ifaces(
        self,
        probe_socket: bool = False,
        refresh_windows_backend: bool = False,
    ) -> CaptureBackendDiagnostic:
        raw_iface = self.query_one("#live-iface-select", Select).value
        selected_iface = raw_iface if isinstance(raw_iface, str) else None
        diag = get_backend_status(
            probe_socket=probe_socket,
            refresh_windows_backend=refresh_windows_backend,
            interface=selected_iface,
        )
        self._last_diag = diag
        self.query_one("#live-backend-box", Static).update(format_backend_panel(diag))

        ifaces = diag.interfaces or get_available_interfaces()
        select = self.query_one("#live-iface-select", Select)
        select.set_options([(iface, iface) for iface in ifaces])
        return diag

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "live-refresh-ifaces":
            diag = self._refresh_backend_and_ifaces(probe_socket=False, refresh_windows_backend=False)
            self.query_one("#live-status", Static).update(
                f"Refreshed {len(diag.interfaces)} interface(s). Live capture status: {diag.status_label}."
            )
            return

        if event.button.id == "live-check-backend":
            status_lbl = self.query_one("#live-status", Static)
            status_lbl.update("[bold #58a6ff]Verifying Layer-2 capture backend and socket access...[/]")
            raw_iface = self.query_one("#live-iface-select", Select).value
            selected_iface = raw_iface if isinstance(raw_iface, str) else None
            diag = await asyncio.to_thread(
                get_backend_status,
                True,
                True,
                selected_iface,
            )
            self._last_diag = diag
            self.query_one("#live-backend-box", Static).update(format_backend_panel(diag))
            self.query_one("#live-iface-select", Select).set_options(
                [(iface, iface) for iface in diag.interfaces]
            )
            self.app.sync_views(probe_backend=False)  # type: ignore[attr-defined]
            from netpulse.ui.widgets.common import StatusHeader

            self.app.query_one(StatusHeader).update_status("READY", diag.status_label)
            if diag.layer2_available:
                status_lbl.update("[bold #3fb950]Backend check passed: Layer-2 capture ready.[/]")
            else:
                status_lbl.update(f"[bold #d29922]Backend check: {diag.status_label}[/] — {diag.headline}")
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
        if state.active_capture:
            return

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

        # Re-check backend before attempting capture so Windows missing-driver errors are clear.
        diag = await asyncio.to_thread(get_backend_status, False, True, iface)
        self._last_diag = diag
        self.query_one("#live-backend-box", Static).update(format_backend_panel(diag))
        if not diag.layer2_available and diag.status_code != "permission_denied":
            status_lbl.update(f"[bold #d29922]{diag.status_label}:[/] {diag.headline}")
            stats_box.update(f"{diag.explanation} {diag.recommended_action}")
            return

        self._stop_event = threading.Event()
        state.active_capture = True
        start_btn.disabled = True
        stop_btn.disabled = False
        status_lbl.update("[bold #58a6ff]Capturing Layer-2 packets (bounded batch)...[/]")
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
                state.protection,
            )
            state.total_packets_processed += result.stats.packets_processed
            state.last_analysis_source = result.source
            state.last_capture_stats = result.stats
            state.last_windows = result.windows
            state.alerts = result.alerts + state.alerts

            stats_box.update(
                f"Source: {result.source} | Captured: {result.stats.packets_captured} | "
                f"Processed: {result.stats.packets_processed} | Parse Errors: {result.stats.parse_errors} | "
                f"Windows: {len(result.windows)} | Elapsed: {result.stats.elapsed_seconds:.2f}s | "
                f"Throughput: {result.stats.throughput_pps:.2f} pkt/s | Interrupted: {result.stats.interrupted}"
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

            if result.stats.packets_captured == 0:
                state.last_analysis_status = "Live: 0 packets observed"
                status_lbl.update(
                    "[bold #d29922]No packets captured (0 packets observed on interface).[/] "
                    "Verify traffic on the selected adapter or BPF filter."
                )
            elif result.stats.interrupted:
                state.last_analysis_status = f"Live stopped ({result.stats.packets_processed} pkts)"
                status_lbl.update(
                    f"[bold #d29922]Capture stopped by user:[/] {result.stats.packets_processed} packets analyzed."
                )
            else:
                state.last_analysis_status = f"Live OK ({len(result.alerts)} alerts)"
                status_lbl.update(
                    f"[bold #3fb950]Capture complete:[/] {result.stats.packets_processed} packets analyzed."
                )
        except CaptureError as exc:
            state.last_analysis_status = "Live capture failed"
            status_lbl.update(f"[bold #f85149]Capture error:[/] {exc}")
            stats_box.update(f"Capture error: {exc}")
        except Exception as exc:
            state.last_analysis_status = "Live capture error"
            detail = f"{type(exc).__name__}: {exc}" if state.debug else str(exc)
            status_lbl.update(f"[bold #f85149]Unexpected error:[/] {detail}")
        finally:
            state.active_capture = False
            start_btn.disabled = False
            stop_btn.disabled = True
            self.app.sync_views()  # type: ignore[attr-defined]
