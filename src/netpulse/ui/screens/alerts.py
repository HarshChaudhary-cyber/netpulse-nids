"""Beginner-friendly Security Alerts screen with plain-language explanations and safe blocking."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Optional

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Label, Select, Static

from netpulse.explanations import AlertExplanation, explain_alert
from netpulse.models import Alert
from netpulse.ui.services import AppState, load_persisted_alerts
from netpulse.ui.widgets.modals import ConfirmBlockModal


class AlertsView(Container):
    """Understandable Security Alerts browser with confirmation-gated firewall actions."""

    def __init__(self, id: str | None = None) -> None:
        super().__init__(id=id)
        self._filtered_alerts: list[Alert] = []
        self._selected_alert: Optional[Alert] = None
        self._selected_explanation: Optional[AlertExplanation] = None
        self._show_technical: bool = False
        self._active_focus: str = "all"  # all, understand, origin, harm, actions

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="screen-scroll"):
            yield Static("Security Alerts (Plain-Language View)", classes="section-title")

            with Vertical(classes="panel-box"):
                with Horizontal(classes="form-row"):
                    yield Label("Risk Filter:", classes="form-label")
                    yield Select(
                        [("ALL", "ALL"), ("CRITICAL", "CRITICAL"), ("HIGH", "HIGH"), ("MODERATE", "MODERATE"), ("LOW", "LOW")],
                        value="ALL",
                        allow_blank=False,
                        id="alerts-sev-filter",
                        classes="form-input",
                    )
                with Horizontal(classes="form-row"):
                    yield Label("Alert Type Filter:", classes="form-label")
                    yield Select(
                        [
                            ("ALL", "ALL"),
                            ("Possible Port Scan", "port_scan"),
                            ("Possible SYN Flood", "syn_flood"),
                            ("Possible ARP Spoofing", "arp_spoofing_indicator"),
                            ("Unusual Network Behaviour", "statistical_anomaly"),
                        ],
                        value="ALL",
                        allow_blank=False,
                        id="alerts-cat-filter",
                        classes="form-input",
                    )
                with Horizontal(classes="button-row"):
                    yield Button("Reload Saved Alerts", id="alerts-reload", variant="primary")
                    yield Button("Apply Filters", id="alerts-apply")

                yield Static("Showing 0 alerts", id="alerts-count-lbl", classes="muted-text")

            yield DataTable(id="alerts-table")

            with Vertical(classes="panel-box"):
                with Horizontal(classes="button-row"):
                    yield Button("Understand Alert", id="alert-tab-understand")
                    yield Button("See Where It Came From", id="alert-tab-origin")
                    yield Button("What Could Happen?", id="alert-tab-harm")
                    yield Button("What Should I Do?", id="alert-tab-actions")
                yield Static(
                    "Select an alert row above to see a plain-language explanation.",
                    id="alerts-detail-box",
                    classes="detail-box",
                )
                with Horizontal(classes="button-row"):
                    yield Button("Block This Address", id="alert-block-btn", variant="primary")
                    yield Button("View Technical Details", id="alert-tech-btn")
                    yield Button("Mark as Reviewed", id="alert-review-btn")
                    yield Button("Trust Device", id="alert-trust-btn")
                yield Static("", id="alert-action-status", classes="muted-text")
                yield Static("", id="alert-tech-box", classes="detail-box")

    def on_mount(self) -> None:
        table = self.query_one("#alerts-table", DataTable)
        table.cursor_type = "row"
        table.add_columns("Timestamp", "Risk", "Confidence", "What Happened", "Source IP", "Status")
        self.query_one("#alert-tech-box", Static).display = False
        self.refresh_from_state()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id in {"alerts-sev-filter", "alerts-cat-filter"}:
            self.refresh_from_state()

    def refresh_from_state(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        risk_val = str(self.query_one("#alerts-sev-filter", Select).value or "ALL")
        cat_val = str(self.query_one("#alerts-cat-filter", Select).value or "ALL")

        filtered: list[tuple[Alert, AlertExplanation]] = []
        for a in state.alerts:
            exp = explain_alert(a)
            if risk_val != "ALL" and exp.risk_level != risk_val:
                continue
            if cat_val != "ALL" and a.category != cat_val:
                continue
            filtered.append((a, exp))

        self._filtered_alerts = [a for a, _ in filtered]
        self.query_one("#alerts-count-lbl", Static).update(
            f"Showing {len(filtered)} of {len(state.alerts)} alerts (risk={risk_val}, type={cat_val})"
        )

        table = self.query_one("#alerts-table", DataTable)
        table.clear(columns=False)
        for idx, (alert, exp) in enumerate(filtered):
            ts_str = datetime.fromtimestamp(alert.timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            reviewed_str = "Reviewed" if alert.alert_id in state.reviewed_alert_ids else "New"
            table.add_row(
                ts_str,
                exp.risk_level,
                exp.confidence_level.replace(" CONFIDENCE", ""),
                exp.friendly_category,
                alert.src_ip,
                reviewed_str,
                key=str(idx),
            )

        if filtered:
            self._selected_alert = filtered[0][0]
            self._selected_explanation = filtered[0][1]
            self._render_selected()
        else:
            self._selected_alert = None
            self._selected_explanation = None
            self.query_one("#alerts-detail-box", Static).update(
                "No alerts match the current filter (run PCAP analysis or load saved alerts)."
            )
            self.query_one("#alert-tech-box", Static).update("")

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "alerts-table":
            return
        try:
            idx = int(str(event.row_key.value))
            if 0 <= idx < len(self._filtered_alerts):
                self._selected_alert = self._filtered_alerts[idx]
                self._selected_explanation = explain_alert(self._selected_alert)
                self._render_selected()
        except Exception:
            pass

    def _render_selected(self) -> None:
        exp = self._selected_explanation
        alert = self._selected_alert
        if exp is None or alert is None:
            return

        risk_color = {
            "CRITICAL": "#f85149",
            "HIGH": "#f85149",
            "MODERATE": "#d29922",
            "LOW": "#58a6ff",
        }.get(exp.risk_level, "#e6edf3")

        header = (
            f"[bold #f0883e]SECURITY ALERT — {exp.friendly_category}[/]\n"
            f"[bold #e6edf3]\"{exp.friendly_title}\"[/]\n"
            f"Risk: [bold {risk_color}]{exp.risk_level}[/]   |   "
            f"Confidence: [bold #58a6ff]{exp.confidence_level}[/]"
        )

        sections: list[str] = [header]
        if self._active_focus in {"all", "understand"}:
            sections.append(
                f"\n[bold #f0883e]WHAT HAPPENED?[/]\n{exp.what_happened}\n\n"
                f"[bold #f0883e]WHY DID NETPULSE FLAG IT?[/]\n{exp.why_flagged}\n"
                f"[#8b949e]{exp.risk_and_confidence_reason}[/]"
            )
        if self._active_focus in {"all", "harm"}:
            sections.append(f"\n[bold #f0883e]COULD THIS HARM THE COMPUTER?[/]\n{exp.could_harm}")
        if self._active_focus in {"all", "origin"}:
            origin_lines = [f"  {k}: {v}" for k, v in exp.origin_summary.items()]
            sections.append("\n[bold #f0883e]WHERE DID IT COME FROM?[/]\n" + "\n".join(origin_lines))
        if self._active_focus in {"all", "actions"}:
            rec_lines = [f"  {i}. {step}" for i, step in enumerate(exp.recommendations, start=1)]
            sections.append(
                "\n[bold #f0883e]WHAT SHOULD I DO?[/]\n"
                + "\n".join(rec_lines)
                + f"\n  [bold]Blocking guidance:[/] {exp.block_guidance}"
            )

        self.query_one("#alerts-detail-box", Static).update("\n".join(sections))

        tech_box = self.query_one("#alert-tech-box", Static)
        tech_box.display = self._show_technical
        if self._show_technical:
            tech_box.update("[bold]Advanced Technical Details:[/]\n" + "\n".join(f"  - {t}" for t in exp.technical_details))

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        status = self.query_one("#alert-action-status", Static)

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
            return
        if event.button.id == "alerts-apply":
            self.refresh_from_state()
            return

        focus_map = {
            "alert-tab-understand": "understand",
            "alert-tab-origin": "origin",
            "alert-tab-harm": "harm",
            "alert-tab-actions": "actions",
        }
        if event.button.id in focus_map:
            target = focus_map[event.button.id]
            self._active_focus = "all" if self._active_focus == target else target
            self._render_selected()
            return

        if event.button.id == "alert-tech-btn":
            self._show_technical = not self._show_technical
            self._render_selected()
            return

        if self._selected_alert is None or self._selected_explanation is None:
            status.update("[bold #d29922]Select an alert first.[/]")
            return

        alert = self._selected_alert
        exp = self._selected_explanation

        if event.button.id == "alert-review-btn":
            # Marking as reviewed NEVER silently trusts or allowlists the IP.
            state.reviewed_alert_ids.add(alert.alert_id)
            self.refresh_from_state()
            status.update(
                f"[bold #3fb950]Marked alert {alert.alert_id} as reviewed.[/] "
                "(Note: This did not add the IP to Trusted Devices.)"
            )
            return

        if event.button.id == "alert-trust-btn":
            try:
                rec = state.protection.add_trusted_device(
                    alert.src_ip,
                    label=f"Trusted from {exp.friendly_category}",
                    note=f"Added manually while reviewing alert {alert.alert_id}",
                )
                self.app.sync_views()  # type: ignore[attr-defined]
                status.update(f"[bold #3fb950]Added {rec.ip_address} to Trusted Devices (allowlist).[/]")
            except ValueError as exc:
                status.update(f"[bold #f85149]Cannot trust IP:[/] {exc}")
            return

        if event.button.id == "alert-block-btn":
            decision = state.protection.preview_manual_block(
                ip_address=alert.src_ip,
                direction="inbound",
                category=alert.category,
                is_historical=exp.is_historical,
                traffic_direction=exp.traffic_direction,
            )
            if not decision.allowed:
                status.update(f"[bold #d29922]Block not applied:[/] {decision.reason}")
                return

            def _after_confirm(confirmed: Optional[bool]) -> None:
                if not confirmed:
                    status.update("Block cancelled by user.")
                    return
                self.app.call_later(self._execute_block, alert, exp)

            self.app.push_screen(
                ConfirmBlockModal(
                    ip_address=alert.src_ip,
                    direction="inbound",
                    warnings=decision.warnings,
                ),
                callback=_after_confirm,
            )

    async def _execute_block(self, alert: Alert, exp: AlertExplanation) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        status = self.query_one("#alert-action-status", Static)
        ok, msg, _ = await asyncio.to_thread(
            state.protection.block_ip,
            alert.src_ip,
            alert.alert_id,
            alert.category,
            f"User blocked after {exp.friendly_category}",
            "inbound",
            exp.is_historical,
            exp.traffic_direction,
            True,
            False,
        )
        self.app.sync_views()  # type: ignore[attr-defined]
        color = "#3fb950" if ok else "#f85149"
        status.update(f"[bold {color}]{msg}[/]")
