"""Protection, Blocked Devices, Trusted Devices (Allowlist), and Audit History screen."""

from __future__ import annotations

import asyncio

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Input, Label, Select, Static

from netpulse.protection.models import BlockedRuleRecord, ProtectionMode
from netpulse.ui.services import AppState


class ProtectionView(Container):
    """Manage protection mode, blocked devices, allowlist, and audit history."""

    def __init__(self, id: str | None = None) -> None:
        super().__init__(id=id)
        self._rules: list[BlockedRuleRecord] = []
        self._selected_rule_id: str | None = None
        self._selected_trusted_ip: str | None = None

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="screen-scroll"):
            yield Static("Protection / Blocked Devices", classes="section-title")
            yield Static("", id="prot-status-banner", classes="panel-box")

            with Vertical(classes="panel-box"):
                yield Static("Protection Mode & Local Scope", classes="section-title")
                with Horizontal(classes="form-row"):
                    yield Label("Protection Mode:", classes="form-label")
                    yield Select(
                        [
                            ("Monitor Only (Default - No Blocking)", "monitor_only"),
                            ("Ask Before Blocking (Manual Confirmation)", "ask_before_blocking"),
                            ("Automatic Protection (Opt-In High-Confidence Only)", "automatic"),
                        ],
                        value="monitor_only",
                        allow_blank=False,
                        id="prot-mode-select",
                        classes="form-input",
                    )
                with Horizontal(classes="button-row"):
                    yield Button("Apply Protection Mode", id="prot-apply-mode", variant="primary")
                    yield Button("Check Firewall Backend", id="prot-check-fw")
                yield Static(
                    "Note: Local firewall rules protect ONLY this computer. They cannot stop traffic between other devices on your network.",
                    classes="muted-text",
                )
                yield Static("Status: Ready", id="prot-action-status", classes="muted-text")

            with Vertical(classes="panel-box"):
                yield Static("Blocked Devices (NetPulse-Managed Rules Only)", classes="section-title")
                yield DataTable(id="prot-blocked-table")
                with Horizontal(classes="button-row"):
                    yield Button("View Details", id="prot-view-detail")
                    yield Button("Unblock", id="prot-unblock", variant="primary")
                    yield Button("Refresh Status", id="prot-refresh-rules")
                yield Static("Select a blocked device row to inspect or unblock.", id="prot-rule-detail", classes="detail-box")

            with Vertical(classes="panel-box"):
                yield Static("Trusted Devices (Allowlist)", classes="section-title")
                yield Static(
                    "Allowlisted devices are never auto-blocked. System addresses (localhost, this computer's IP, "
                    "default gateway, DNS, broadcast, multicast) are always protected automatically.",
                    classes="muted-text",
                )
                with Horizontal(classes="form-row"):
                    yield Label("Trusted IP:", classes="form-label")
                    yield Input(value="", placeholder="e.g. 192.168.56.20", id="prot-trust-ip", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Label("Device Label:", classes="form-label")
                    yield Input(value="", placeholder="e.g. Lab Server", id="prot-trust-label", classes="form-input")
                with Horizontal(classes="button-row"):
                    yield Button("Add Trusted Device", id="prot-trust-add")
                    yield Button("Remove Selected Trusted", id="prot-trust-remove")
                yield DataTable(id="prot-trusted-table")

            with Vertical(classes="panel-box"):
                yield Static("Protection History (Audit Log)", classes="section-title")
                yield DataTable(id="prot-audit-table")

    def on_mount(self) -> None:
        blk = self.query_one("#prot-blocked-table", DataTable)
        blk.cursor_type = "row"
        blk.add_columns("IP Address", "First Blocked", "Category", "Direction", "Backend", "Rule Status", "Alert ID")

        trust = self.query_one("#prot-trusted-table", DataTable)
        trust.cursor_type = "row"
        trust.add_columns("IP Address", "Label", "Added At")

        aud = self.query_one("#prot-audit-table", DataTable)
        aud.add_columns("Timestamp", "Action", "IP Address", "Confirmed", "Backend", "Result", "Details")

        self.refresh_from_state()

    def refresh_from_state(self) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        pm = state.protection
        fw = pm.check_backend()

        mode_labels = {
            "monitor_only": "MONITOR ONLY",
            "ask_before_blocking": "ASK BEFORE BLOCKING",
            "automatic": "AUTOMATIC PROTECTION (OPT-IN)",
        }
        mode_text = mode_labels.get(pm.policy_cfg.mode, pm.policy_cfg.mode.upper())
        fw_color = "#3fb950" if fw.status_label == "READY" else ("#d29922" if fw.status_label == "PERMISSION REQUIRED" else "#f85149")

        self.query_one("#prot-status-banner", Static).update(
            f"[bold #3fb950]Detection: READY[/]  |  "
            f"[bold #58a6ff]Protection Mode: {mode_text}[/]  |  "
            f"[bold {fw_color}]Firewall Protection ({fw.backend_name}): {fw.status_label}[/]\n"
            f"[#8b949e]{fw.detail} {fw.corrective_action}[/]"
        )

        mode_select = self.query_one("#prot-mode-select", Select)
        if mode_select.value != pm.policy_cfg.mode:
            mode_select.value = pm.policy_cfg.mode

        # Blocked rules
        self._rules = pm.store.list_blocked_rules()
        blk_table = self.query_one("#prot-blocked-table", DataTable)
        blk_table.clear(columns=False)
        for r in self._rules:
            blk_table.add_row(
                r.ip_address,
                r.created_at[:19].replace("T", " "),
                r.category,
                r.direction,
                r.backend,
                r.status.upper(),
                r.alert_id or "-",
                key=r.rule_id,
            )

        # Trusted devices
        trusted = pm.store.list_trusted_devices()
        trust_table = self.query_one("#prot-trusted-table", DataTable)
        trust_table.clear(columns=False)
        for d in trusted:
            trust_table.add_row(d.ip_address, d.label, d.added_at[:19].replace("T", " "), key=d.ip_address)

        # Audit log
        aud_table = self.query_one("#prot-audit-table", DataTable)
        aud_table.clear(columns=False)
        for e in pm.store.list_audit_entries(limit=100):
            aud_table.add_row(
                e.timestamp[:19].replace("T", " "),
                e.action,
                e.ip_address,
                "Yes" if e.user_confirmed else "No",
                e.backend,
                e.result,
                (e.error_detail or e.rule_name)[:60],
            )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "prot-blocked-table":
            self._selected_rule_id = str(event.row_key.value)
            self._show_selected_rule_detail()
        elif event.data_table.id == "prot-trusted-table":
            self._selected_trusted_ip = str(event.row_key.value)

    def _show_selected_rule_detail(self) -> None:
        box = self.query_one("#prot-rule-detail", Static)
        if not self._selected_rule_id:
            box.update("No blocked rule selected.")
            return
        rule = next((r for r in self._rules if r.rule_id == self._selected_rule_id), None)
        if rule is None:
            box.update("Selected rule not found.")
            return
        box.update(
            f"[bold]IP:[/] {rule.ip_address} (IPv{rule.ip_version}) | [bold]Status:[/] {rule.status.upper()}\n"
            f"[bold]Rule Name:[/] {rule.rule_name} | [bold]Backend:[/] {rule.backend}\n"
            f"[bold]Direction:[/] {rule.direction} | [bold]Scope:[/] {rule.scope}\n"
            f"[bold]Category:[/] {rule.category} | [bold]Alert ID:[/] {rule.alert_id or '-'}\n"
            f"[bold]Reason:[/] {rule.reason}\n"
            f"[bold]Created:[/] {rule.created_at} | [bold]Unblocked:[/] {rule.unblocked_at or 'Until manually unblocked'}"
        )

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        state: AppState = self.app.state  # type: ignore[attr-defined]
        pm = state.protection
        status = self.query_one("#prot-action-status", Static)

        if event.button.id == "prot-apply-mode":
            val = str(self.query_one("#prot-mode-select", Select).value or "monitor_only")
            if val in {"monitor_only", "ask_before_blocking", "automatic"}:
                pm.set_mode(val)  # type: ignore[arg-type]
                self.refresh_from_state()
                self.app.sync_views()  # type: ignore[attr-defined]
                status.update(f"[bold #3fb950]Protection mode updated to:[/] {val}")
            return

        if event.button.id == "prot-check-fw":
            fw = await asyncio.to_thread(pm.check_backend)
            self.refresh_from_state()
            status.update(f"Firewall check: {fw.status_label} — {fw.detail}")
            return

        if event.button.id == "prot-refresh-rules":
            await asyncio.to_thread(pm.refresh_rules_status)
            self.refresh_from_state()
            status.update("[bold #3fb950]Refreshed actual OS firewall status for NetPulse rules.[/]")
            return

        if event.button.id == "prot-view-detail":
            self._show_selected_rule_detail()
            return

        if event.button.id == "prot-unblock":
            rid = self._selected_rule_id or (self._rules[0].rule_id if self._rules else None)
            if not rid:
                status.update("[bold #d29922]No blocked rule selected to unblock.[/]")
                return
            ok, msg = await asyncio.to_thread(pm.unblock_rule, rid)
            self.refresh_from_state()
            self._show_selected_rule_detail()
            color = "#3fb950" if ok else "#f85149"
            status.update(f"[bold {color}]{msg}[/]")
            return

        if event.button.id == "prot-trust-add":
            ip_val = self.query_one("#prot-trust-ip", Input).value.strip()
            lbl_val = self.query_one("#prot-trust-label", Input).value.strip()
            try:
                rec = pm.add_trusted_device(ip_val, label=lbl_val or "Trusted device")
                self.query_one("#prot-trust-ip", Input).value = ""
                self.query_one("#prot-trust-label", Input).value = ""
                self.refresh_from_state()
                status.update(f"[bold #3fb950]Added trusted device:[/] {rec.ip_address} ({rec.label})")
            except ValueError as exc:
                status.update(f"[bold #f85149]Invalid IP:[/] {exc}")
            return

        if event.button.id == "prot-trust-remove":
            if not self._selected_trusted_ip:
                status.update("[bold #d29922]Select a trusted device row first.[/]")
                return
            pm.remove_trusted_device(self._selected_trusted_ip)
            removed = self._selected_trusted_ip
            self._selected_trusted_ip = None
            self.refresh_from_state()
            status.update(f"[bold #3fb950]Removed trusted device:[/] {removed}")
