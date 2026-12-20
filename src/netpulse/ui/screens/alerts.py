"""Security alerts browser with severity/category filtering and detailed explanations."""

from __future__ import annotations

from datetime import datetime, timezone

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Label, Select, Static

from netpulse.models import Alert
from netpulse.ui.services import AppState, load_persisted_alerts


class AlertsView(Container):
    """Dedicated alerts screen showing real detected and persisted security alerts."""

    def __init__(self, id: str | None = None) -> None:
        super().__init__(id=id)
        self._filtered_alerts: list[Alert] = []

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="screen-scroll"):
            yield Static("Security Alerts", classes="section-title")

            with Vertical(classes="panel-box"):
                with Horizontal(classes="form-row"):
                    yield Label("Severity Filter:", classes="form-label")
                    yield Select(
                        [("ALL", "ALL"), ("HIGH", "HIGH"), ("MEDIUM", "MEDIUM"), ("LOW", "LOW")],
                        value="ALL",
                        allow_blank=False,
                        id="alerts-sev-filter",
                        classes="form-input",
                    )
                with Horizontal(classes="form-row"):
                    yield Label("Category Filter:", classes="form-label")
                    yield Select(
                        [
                            ("ALL", "ALL"),
                            ("port_scan", "port_scan"),
                            ("syn_flood", "syn_flood"),
                            ("arp_spoofing_indicator", "arp_spoofing_indicator"),
                            ("statistical_anomaly", "statistical_anomaly"),
                        ],
                        value="ALL",
                        allow_blank=False,
                        id="alerts-cat-filter",
                        classes="form-input",
                    )
                with Horizontal(classes="button-row"):
                    yield Button("Reload From Disk", id="alerts-reload", variant="primary")
                    yield Button("Apply Filters", id="alerts-apply")

                yield Static("Showing 0 alerts", id="alerts-count-lbl", classes="muted-text")

            yield DataTable(id="alerts-table")
            yield Static(
                "Select an alert row above to inspect reasons, feature scores, and confidence notes.",
                id="alerts-detail-box",
                classes="detail-box",
            )

    def on_mount(self) -> None:
        table = self.query_one("#alerts-table", DataTable)
        table.cursor_type = "row"
        table.add_columns("Timestamp", "Severity", "Category", "Source IP", "Primary Reason")
        self.refresh_from_state()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id in {"alerts-sev-filter", "alerts-cat-filter"}:
            self.refresh_from_state()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        if event.button.id == "alerts-reload":
            disk_alerts = load_persisted_alerts(
                jsonl_path=state.config.storage.alerts_jsonl_path,
                sqlite_path=state.config.storage.sqlite_db_path,
            )
            existing_ids = {a.alert_id for a in state.alerts}
            for a in disk_alerts:
                if a.alert_id not in existing_ids:
                    state.alerts.append(a)
            self.refresh_from_state()
        elif event.button.id == "alerts-apply":
            self.refresh_from_state()

    def refresh_from_state(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        sev_val = str(self.query_one("#alerts-sev-filter", Select).value or "ALL")
        cat_val = str(self.query_one("#alerts-cat-filter", Select).value or "ALL")

        filtered: list[Alert] = []
        for a in state.alerts:
            if sev_val != "ALL" and a.severity.upper() != sev_val:
                continue
            if cat_val != "ALL" and a.category != cat_val:
                continue
            filtered.append(a)

        self._filtered_alerts = filtered
        self.query_one("#alerts-count-lbl", Static).update(
            f"Showing {len(filtered)} of {len(state.alerts)} alerts (severity={sev_val}, category={cat_val})"
        )

        table = self.query_one("#alerts-table", DataTable)
        table.clear(columns=False)
        for idx, alert in enumerate(filtered):
            ts_str = datetime.fromtimestamp(alert.timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            sev_upper = alert.severity.upper()
            reason = alert.reasons[0] if alert.reasons else alert.confidence_note
            table.add_row(ts_str, sev_upper, alert.category, alert.src_ip, reason[:95], key=str(idx))

        if filtered:
            self._render_detail(filtered[0])
        else:
            self.query_one("#alerts-detail-box", Static).update(
                "No alerts match the current filter (run PCAP analysis or load persisted alerts)."
            )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "alerts-table":
            return
        try:
            idx = int(str(event.row_key.value))
            if 0 <= idx < len(self._filtered_alerts):
                self._render_detail(self._filtered_alerts[idx])
        except Exception:
            pass

    def _render_detail(self, alert: Alert) -> None:
        sev_color = {"HIGH": "#f85149", "MEDIUM": "#d29922", "LOW": "#58a6ff"}.get(
            alert.severity.upper(), "#e6edf3"
        )
        lines = [
            f"[bold {sev_color}][{alert.severity.upper()}][/] [bold #f0883e]{alert.category}[/] "
            f"| src={alert.src_ip} | window=[{alert.window_start:.2f}, {alert.window_end:.2f}]",
            f"[#8b949e]Note: {alert.confidence_note}[/]",
            "[bold]Reasons:[/]",
        ]
        for r in alert.reasons:
            lines.append(f"  - {r}")
        anomalous_scores = [s for s in alert.feature_scores if s.get("status") == "anomalous"]
        if anomalous_scores:
            lines.append("[bold]Relevant Feature Scores:[/]")
            for s in anomalous_scores[:8]:
                lines.append(
                    f"  - {s['feature']}: obs={s['observed']:.2f}, "
                    f"mean={s['baseline_mean']:.2f}, std={s['baseline_std']:.2f}, "
                    f"z={s['z_score']}, mad_z={s['mad_z_score']}"
                )
        self.query_one("#alerts-detail-box", Static).update("\n".join(lines))
