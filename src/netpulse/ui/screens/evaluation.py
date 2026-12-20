"""Evaluation and reports screen integrating NetPulse evaluation metrics and threshold sweeps."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Input, Label, Static

from netpulse.capture import CaptureError
from netpulse.ui.services import (
    AppState,
    load_existing_evaluation_summary,
    run_evaluation_suite,
)


def _bar(value: float, width: int = 16) -> str:
    filled = max(0, min(width, int(round(value * width))))
    return "#" * filled + "-" * (width - filled)


class EvaluationView(Container):
    """Run labeled capture evaluations and visualize Precision, Recall, F1, and FPR."""

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="screen-scroll"):
            yield Static("Evaluation and Reports", classes="section-title")

            with Vertical(classes="panel-box"):
                with Horizontal(classes="form-row"):
                    yield Label("Manifest JSON:", classes="form-label")
                    yield Input(value="data/sample_pcaps/manifest.json", id="eval-manifest", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Baseline JSON:", classes="form-label")
                    yield Input(value="data/baselines/normal_baseline.json", id="eval-baseline", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Output Dir:", classes="form-label")
                    yield Input(value="outputs/evaluation", id="eval-out-dir", classes="form-input")

                with Horizontal(classes="button-row"):
                    yield Button("Run Evaluation Suite", id="eval-run", variant="primary")
                    yield Button("Load Saved Report", id="eval-load")

                yield Static("Status: Ready", id="eval-status", classes="muted-text")

            with Vertical(classes="panel-box"):
                yield Static("Dataset & Experiment Summary", classes="section-title")
                yield Static("No evaluation report loaded.", id="eval-dataset-summary")
                yield DataTable(id="eval-exp-table")

            with Vertical(classes="panel-box"):
                yield Static("Threshold Sweep Metrics & Terminal Chart", classes="section-title")
                yield DataTable(id="eval-thresh-table")
                yield Static("", id="eval-chart-box", classes="detail-box")

    def on_mount(self) -> None:
        exp_table = self.query_one("#eval-exp-table", DataTable)
        exp_table.add_columns(
            "ID", "Category", "Attack Type", "Truth", "Det", "Max Z", "Pkts", "Throughput", "Mem(MB)"
        )

        thresh_table = self.query_one("#eval-thresh-table", DataTable)
        thresh_table.add_columns(
            "Threshold", "TP", "FP", "TN", "FN", "Precision", "Recall", "F1-Score", "FPR"
        )
        self.refresh_from_state()

    def refresh_from_state(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        summary_box = self.query_one("#eval-dataset-summary", Static)
        exp_table = self.query_one("#eval-exp-table", DataTable)
        thresh_table = self.query_one("#eval-thresh-table", DataTable)
        chart_box = self.query_one("#eval-chart-box", Static)

        exp_table.clear(columns=False)
        thresh_table.clear(columns=False)

        data = state.evaluation_summary
        if not data:
            summary_box.update("No evaluation summary loaded. Click 'Run Evaluation Suite' or 'Load Saved Report'.")
            chart_box.update("")
            return

        ds: dict[str, Any] = data.get("dataset_summary") or {}
        summary_box.update(
            f"Sessions: {ds.get('session_count', len(data.get('experiments', [])))} "
            f"(Benign={ds.get('benign_sessions', '?')}, Attack={ds.get('attack_sessions', '?')}) | "
            f"Packets: {ds.get('total_packets_processed', '?')} | "
            f"Baseline Windows: {ds.get('baseline_training_windows', '?')} | "
            f"Evaluated Flow Windows: {ds.get('threshold_sweep_windows_total', '?')} "
            f"(Pos={ds.get('threshold_sweep_positive_windows', '?')}, Neg={ds.get('threshold_sweep_negative_windows', '?')})"
        )

        for row in data.get("experiments") or []:
            exp_table.add_row(
                str(row.get("experiment_id", "")),
                str(row.get("traffic_category", "")),
                str(row.get("attack_type", "")),
                str(row.get("ground_truth_label", "")),
                str(row.get("detection_result", "")),
                f"{float(row.get('max_z_score', 0.0)):.2f}",
                str(row.get("packets_processed", "")),
                f"{float(row.get('throughput_pps', 0.0)):.1f} pps",
                f"{float(row.get('peak_memory_mb', 0.0)):.3f}",
            )

        chart_lines = ["Threshold | Precision        | Recall           | F1-Score"]
        for m in data.get("threshold_sweep") or []:
            t = float(m.get("threshold", 0.0))
            p = float(m.get("precision", 0.0))
            r = float(m.get("recall", 0.0))
            f1 = float(m.get("f1_score", 0.0))
            fpr = float(m.get("false_positive_rate", 0.0))
            thresh_table.add_row(
                f"{t:.1f}",
                str(m.get("tp", 0)),
                str(m.get("fp", 0)),
                str(m.get("tn", 0)),
                str(m.get("fn", 0)),
                f"{p:.4f}",
                f"{r:.4f}",
                f"{f1:.4f}",
                f"{fpr:.4f}",
            )
            chart_lines.append(
                f"  z={t:<4.1f}  | [{_bar(p, 12)}] {p:.2f} | [{_bar(r, 12)}] {r:.2f} | [{_bar(f1, 12)}] {f1:.2f}"
            )
        chart_box.update("\n".join(chart_lines))

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "eval-load":
            self._load_saved()
            return
        if event.button.id == "eval-run":
            await self._run_eval()

    def _load_saved(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        out_dir = self.query_one("#eval-out-dir", Input).value.strip() or state.config.evaluation.results_dir
        status = self.query_one("#eval-status", Static)
        loaded = load_existing_evaluation_summary(out_dir)
        if loaded is None:
            status.update(f"[bold #d29922]No saved report found in:[/] {out_dir}")
            return
        state.evaluation_summary = loaded
        self.refresh_from_state()
        status.update(f"[bold #3fb950]Loaded report from:[/] {out_dir}")

    async def _run_eval(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        status = self.query_one("#eval-status", Static)
        run_btn = self.query_one("#eval-run", Button)

        manifest = self.query_one("#eval-manifest", Input).value.strip()
        baseline_path = self.query_one("#eval-baseline", Input).value.strip()
        out_dir = self.query_one("#eval-out-dir", Input).value.strip() or state.config.evaluation.results_dir

        if not manifest or not baseline_path:
            status.update("[bold #f85149]Error:[/] Manifest and Baseline paths are required.")
            return

        run_btn.disabled = True
        status.update("[bold #58a6ff]Running labeled evaluation experiments and generating CSV/JSON/PNG...[/]")
        try:
            summary, artifacts = await asyncio.to_thread(
                run_evaluation_suite,
                Path(manifest),
                Path(baseline_path),
                state.config,
                Path(out_dir),
            )
            state.evaluation_summary = summary
            self.refresh_from_state()
            status.update(
                f"[bold #3fb950]Evaluation complete.[/] Saved CSV, JSON, and PNGs to {out_dir} "
                f"({len(artifacts)} files)."
            )
        except FileNotFoundError as exc:
            status.update(f"[bold #f85149]Missing file:[/] {exc}")
        except (CaptureError, ValueError, TypeError) as exc:
            status.update(f"[bold #f85149]Evaluation error:[/] {exc}")
        except Exception as exc:
            status.update(f"[bold #f85149]Unexpected evaluation error:[/] {exc}")
        finally:
            run_btn.disabled = False
