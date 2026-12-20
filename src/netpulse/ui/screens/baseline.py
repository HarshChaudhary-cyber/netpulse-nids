"""Baseline training, loading, and feature statistics inspection screen."""

from __future__ import annotations

import asyncio
from pathlib import Path

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Input, Label, Select, Static

from netpulse.baseline import TrafficBaseline
from netpulse.capture import CaptureError
from netpulse.ui.services import AppState, discover_files, train_baseline_from_pcap


class BaselineView(Container):
    """Train normal traffic baselines from benign PCAPs and inspect saved baselines."""

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="screen-scroll"):
            yield Static("Baseline Management", classes="section-title")

            with Vertical(classes="panel-box"):
                yield Static("Load Existing Baseline", classes="section-title")
                with Horizontal(classes="form-row"):
                    yield Label("Saved Baselines:", classes="form-label")
                    yield Select([], prompt="Choose baseline JSON...", allow_blank=True, id="base-select", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Baseline JSON Path:", classes="form-label")
                    yield Input(value="data/baselines/normal_baseline.json", id="base-load-path", classes="form-input")
                with Horizontal(classes="button-row"):
                    yield Button("Load Baseline", id="base-load-btn", variant="primary")
                    yield Button("Refresh List", id="base-refresh-btn")

            with Vertical(classes="panel-box"):
                yield Static("Train New Baseline from Benign PCAP", classes="section-title")
                with Horizontal(classes="form-row"):
                    yield Label("Benign PCAP Path:", classes="form-label")
                    yield Input(value="data/sample_pcaps/exp_00_train_benign.pcap", id="base-train-pcap", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Window Seconds:", classes="form-label")
                    yield Input(value="10.0", id="base-window-sec", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Output JSON Path:", classes="form-label")
                    yield Input(value="data/baselines/normal_baseline.json", id="base-out-path", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Features (comma):", classes="form-label")
                    yield Input(value="", placeholder="Leave blank to use config monitored_features", id="base-features", classes="form-input")
                with Horizontal(classes="button-row"):
                    yield Button("Train & Save Baseline", id="base-train-btn", variant="primary")

                yield Static("Status: Ready", id="base-status", classes="muted-text")

            with Vertical(classes="panel-box"):
                yield Static("Active Baseline Metadata & Feature Distributions", classes="section-title")
                yield Static("No baseline loaded.", id="base-meta-summary")
                yield DataTable(id="base-features-table")

    def on_mount(self) -> None:
        table = self.query_one("#base-features-table", DataTable)
        table.add_columns("Feature", "Windows", "Mean", "Std", "Median", "MAD", "Min", "Max")
        self._refresh_choices()
        self.refresh_from_state()

    def _refresh_choices(self) -> None:
        files = discover_files((".json",), roots=("data/baselines", "outputs"))
        self.query_one("#base-select", Select).set_options(
            [(str(p.as_posix()), str(p.as_posix())) for p in files]
        )

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "base-select" and isinstance(event.value, str):
            self.query_one("#base-load-path", Input).value = event.value

    def refresh_from_state(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        meta = self.query_one("#base-meta-summary", Static)
        table = self.query_one("#base-features-table", DataTable)
        table.clear(columns=False)

        if state.baseline is None:
            meta.update("No baseline currently loaded.")
            return

        b = state.baseline
        meta.update(
            f"Path: {state.baseline_path or 'in-memory'} | Source: {b.source}\n"
            f"Windows: {b.sample_count} | Window Seconds: {b.window_seconds:.1f}s | "
            f"Features: {len(b.features)} | Created: {b.created_at}"
        )
        for feat_name, fb in b.features.items():
            table.add_row(
                feat_name,
                str(fb.count),
                f"{fb.mean:.3f}",
                f"{fb.std:.3f}",
                f"{fb.median:.3f}",
                f"{fb.mad:.3f}",
                f"{fb.min_val:.3f}",
                f"{fb.max_val:.3f}",
            )

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "base-refresh-btn":
            self._refresh_choices()
            return
        if event.button.id == "base-load-btn":
            self._load_baseline()
            return
        if event.button.id == "base-train-btn":
            await self._train_baseline()

    def _load_baseline(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        status = self.query_one("#base-status", Static)
        path_str = self.query_one("#base-load-path", Input).value.strip()
        if not path_str:
            status.update("[bold #f85149]Error:[/] Specify a baseline JSON path.")
            return
        try:
            loaded = TrafficBaseline.load(Path(path_str))
            state.baseline = loaded
            state.baseline_path = path_str
            self.refresh_from_state()
            self.app.sync_views()  # type: ignore[attr-defined]
            status.update(f"[bold #3fb950]Loaded baseline:[/] {path_str} ({loaded.sample_count} windows)")
        except FileNotFoundError as exc:
            status.update(f"[bold #f85149]Missing baseline file:[/] {exc}")
        except Exception as exc:
            status.update(f"[bold #f85149]Invalid baseline file:[/] {exc}")

    async def _train_baseline(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        status = self.query_one("#base-status", Static)
        train_btn = self.query_one("#base-train-btn", Button)

        pcap_path = self.query_one("#base-train-pcap", Input).value.strip()
        out_path = self.query_one("#base-out-path", Input).value.strip()
        feats_raw = self.query_one("#base-features", Input).value.strip()
        features = (
            [f.strip() for f in feats_raw.split(",") if f.strip()]
            if feats_raw
            else state.config.anomaly.monitored_features
        )
        try:
            win_sec = float(self.query_one("#base-window-sec", Input).value.strip())
            if win_sec <= 0:
                raise ValueError("Window duration must be positive.")
        except ValueError as exc:
            status.update(f"[bold #f85149]Invalid window duration:[/] {exc}")
            return

        if not pcap_path or not out_path:
            status.update("[bold #f85149]Error:[/] Both PCAP path and output path are required.")
            return

        train_btn.disabled = True
        status.update(f"[bold #58a6ff]Training baseline from {pcap_path}...[/]")
        try:
            baseline, stats, saved_path = await asyncio.to_thread(
                train_baseline_from_pcap,
                Path(pcap_path),
                Path(out_path),
                win_sec,
                features,
            )
            state.baseline = baseline
            state.baseline_path = str(saved_path)
            self._refresh_choices()
            self.refresh_from_state()
            self.app.sync_views()  # type: ignore[attr-defined]
            status.update(
                f"[bold #3fb950]Saved baseline:[/] {saved_path} "
                f"({baseline.sample_count} windows, {stats.packets_processed} packets)"
            )
        except FileNotFoundError as exc:
            status.update(f"[bold #f85149]Missing PCAP file:[/] {exc}")
        except (CaptureError, ValueError) as exc:
            status.update(f"[bold #f85149]Training failed:[/] {exc}")
        except Exception as exc:
            status.update(f"[bold #f85149]Unexpected error:[/] {exc}")
        finally:
            train_btn.disabled = False
