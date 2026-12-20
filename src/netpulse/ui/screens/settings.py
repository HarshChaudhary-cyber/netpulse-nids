"""Settings screen for viewing/loading YAML config and adjusting runtime thresholds."""

from __future__ import annotations

from pathlib import Path

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Input, Label, Static, Switch

from netpulse.config import load_config
from netpulse.ui.services import AppState


class SettingsView(Container):
    """Runtime settings and configuration inspection screen."""

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="screen-scroll"):
            yield Static("Settings & Configuration", classes="section-title")

            with Vertical(classes="panel-box"):
                with Horizontal(classes="form-row"):
                    yield Label("YAML Config Path:", classes="form-label")
                    yield Input(value="configs/netpulse.example.yaml", id="set-cfg-path", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Z-Score Threshold:", classes="form-label")
                    yield Input(value="3.0", id="set-z-thresh", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Window Seconds:", classes="form-label")
                    yield Input(value="10.0", id="set-win-sec", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Enable MAD Compare:", classes="form-label")
                    yield Switch(value=True, id="set-mad-switch")
                with Horizontal(classes="form-row"):
                    yield Label("Debug Diagnostics:", classes="form-label")
                    yield Switch(value=False, id="set-debug-switch")

                with Horizontal(classes="button-row"):
                    yield Button("Apply Runtime Settings", id="set-apply", variant="primary")
                    yield Button("Reload YAML Config", id="set-reload")

                yield Static("Status: Using loaded configuration", id="set-status", classes="muted-text")

            with Vertical(classes="panel-box"):
                yield Static("Offline-First & Detector Configuration Summary", classes="section-title")
                yield Static("", id="set-summary")

    def on_mount(self) -> None:
        self.refresh_from_state()

    def refresh_from_state(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        cfg = state.config
        self.query_one("#set-cfg-path", Input).value = state.config_path or "configs/netpulse.example.yaml"
        self.query_one("#set-z-thresh", Input).value = f"{cfg.anomaly.z_threshold:.2f}"
        self.query_one("#set-win-sec", Input).value = f"{cfg.windowing.window_seconds:.1f}"
        self.query_one("#set-mad-switch", Switch).value = bool(cfg.anomaly.enable_mad_comparison)
        self.query_one("#set-debug-switch", Switch).value = bool(state.debug)

        self.query_one("#set-summary", Static).update(
            f"Config source: {state.config_path or 'built-in defaults'}\n"
            f"Offline mode: Guaranteed (no external APIs, no telemetry, no auto-updates)\n"
            f"Port Scan Detector: enabled={cfg.detectors.port_scan.enabled} "
            f"(min_ports={cfg.detectors.port_scan.min_unique_dst_ports}, min_syn={cfg.detectors.port_scan.min_syn_count})\n"
            f"SYN Flood Detector: enabled={cfg.detectors.syn_flood.enabled} "
            f"(min_syn/s={cfg.detectors.syn_flood.min_syn_per_sec}, min_syn={cfg.detectors.syn_flood.min_syn_count})\n"
            f"ARP Monitor: enabled={cfg.detectors.arp_spoofing.enabled}\n"
            f"Storage: jsonl={cfg.storage.alerts_jsonl_path}, sqlite={cfg.storage.sqlite_db_path}"
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        status = self.query_one("#set-status", Static)

        if event.button.id == "set-reload":
            cfg_path = self.query_one("#set-cfg-path", Input).value.strip()
            try:
                loaded = load_config(Path(cfg_path))
                state.config = loaded
                state.config_path = cfg_path
                self.refresh_from_state()
                self.app.sync_views()  # type: ignore[attr-defined]
                status.update(f"[bold #3fb950]Reloaded configuration:[/] {cfg_path}")
            except Exception as exc:
                status.update(f"[bold #f85149]Config load error:[/] {exc}")
            return

        if event.button.id == "set-apply":
            try:
                z_val = float(self.query_one("#set-z-thresh", Input).value.strip())
                w_val = float(self.query_one("#set-win-sec", Input).value.strip())
                if z_val <= 0 or w_val <= 0:
                    raise ValueError("Threshold and window duration must both be > 0.")
                state.config.anomaly.z_threshold = z_val
                state.config.windowing.window_seconds = w_val
                state.config.anomaly.enable_mad_comparison = bool(
                    self.query_one("#set-mad-switch", Switch).value
                )
                state.debug = bool(self.query_one("#set-debug-switch", Switch).value)
                self.refresh_from_state()
                self.app.sync_views()  # type: ignore[attr-defined]
                status.update(
                    f"[bold #3fb950]Applied:[/] z_threshold={z_val:.2f}, window={w_val:.1f}s, debug={state.debug}"
                )
            except ValueError as exc:
                status.update(f"[bold #f85149]Invalid setting:[/] {exc}")
