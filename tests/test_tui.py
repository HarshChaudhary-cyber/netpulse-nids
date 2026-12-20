"""Automated Textual TUI integration tests and CLI backward-compatibility tests."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from textual.containers import VerticalScroll
from textual.widgets import Button, ContentSwitcher, DataTable, Input, Select, Static

from netpulse.cli import main
from netpulse.ui.app import NetPulseApp


async def _click_visible(pilot, app: NetPulseApp, selector: str) -> None:
    btn = app.query_one(selector, Button)
    for anc in btn.ancestors:
        if isinstance(anc, VerticalScroll):
            anc.scroll_to_widget(btn, animate=False)
            break
    await pilot.pause(0.1)
    await pilot.click(selector)
    await pilot.pause(0.05)


async def _wait_for_static(pilot, app: NetPulseApp, selector: str, expected_substr: str, timeout: float = 10.0) -> str:
    steps = max(1, int(timeout / 0.1))
    last_text = ""
    for _ in range(steps):
        await pilot.pause(0.1)
        last_text = str(app.query_one(selector, Static).render())
        if expected_substr in last_text:
            return last_text
    return last_text


def test_cli_tui_dispatch_and_backward_compatibility(monkeypatch, capsys) -> None:
    called: dict[str, object] = {}

    def _fake_run_tui(config_path=None, debug=False) -> int:
        called["config_path"] = config_path
        called["debug"] = debug
        return 0

    monkeypatch.setattr("netpulse.ui.run_tui", _fake_run_tui)
    assert main([]) == 0
    assert called == {"config_path": None, "debug": False}

    assert main(["--tui", "--config", "configs/netpulse.example.yaml", "--debug"]) == 0
    assert called == {"config_path": "configs/netpulse.example.yaml", "debug": True}

    # Verify subcommands remain intact
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    assert "train-baseline" in capsys.readouterr().out


def test_tui_startup_navigation_resize_and_ctrl_c() -> None:
    async def _run() -> None:
        app = NetPulseApp(config_path="configs/netpulse.example.yaml")
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            switcher = app.query_one("#content-switcher", ContentSwitcher)
            assert switcher.current == "dashboard"
            assert "NETPULSE" in str(app.query_one("#banner-title", Static).render())
            header_meta = str(app.query_one("#header-meta", Static).render())
            assert "DETECTION: READY" in header_meta
            assert "PCAP: READY" in header_meta
            assert "OFFLINE: YES" in header_meta
            assert "LIVE:" in header_meta

            # Keyboard shortcuts 2..9 then back to 1
            for key, expected in [
                ("2", "live"),
                ("3", "pcap"),
                ("4", "baseline"),
                ("5", "alerts"),
                ("6", "evaluation"),
                ("7", "settings"),
                ("8", "help"),
                ("9", "protection"),
                ("1", "dashboard"),
            ]:
                await pilot.press(key)
                await pilot.pause()
                assert switcher.current == expected

            # Ctrl+C clean exit
            await pilot.press("ctrl+c")

        # Small terminal window should render cleanly without crashing
        small_app = NetPulseApp(config_path="configs/netpulse.example.yaml")
        async with small_app.run_test(size=(76, 22)) as small_pilot:
            await small_pilot.pause()
            assert small_app.query_one("#content-switcher", ContentSwitcher).current == "dashboard"

    asyncio.run(_run())


def test_tui_pcap_baseline_alerts_evaluation_and_error_handling(tmp_path: Path) -> None:
    from netpulse.protection import ProtectionManager
    from netpulse.protection.audit import ProtectionStore

    async def _run() -> None:
        app = NetPulseApp(config_path="configs/netpulse.example.yaml")
        app.state.protection = ProtectionManager(
            store=ProtectionStore(
                sqlite_path=tmp_path / "tui_test.db",
                audit_jsonl_path=tmp_path / "tui_audit.jsonl",
            )
        )
        async with app.run_test(size=(130, 40)) as pilot:
            await pilot.pause()

            # 1. Baseline loading + missing file error handling
            await pilot.press("4")
            await pilot.pause(0.05)
            app.query_one("#base-load-path", Input).value = "data/baselines/does_not_exist.json"
            await _click_visible(pilot, app, "#base-load-btn")
            base_msg = await _wait_for_static(pilot, app, "#base-status", "Missing baseline file")
            assert "Missing baseline file" in base_msg

            app.query_one("#base-load-path", Input).value = "data/baselines/normal_baseline.json"
            await _click_visible(pilot, app, "#base-load-btn")
            base_ok = await _wait_for_static(pilot, app, "#base-status", "Loaded baseline")
            assert "Loaded baseline" in base_ok
            assert app.query_one("#base-features-table", DataTable).row_count > 0

            # 2. PCAP analysis integration + invalid input / missing file checks
            await pilot.press("3")
            await pilot.pause(0.05)

            app.query_one("#pcap-z-threshold", Input).value = "-5"
            await _click_visible(pilot, app, "#pcap-run")
            pcap_err = await _wait_for_static(pilot, app, "#pcap-status", "Invalid Z-score threshold")
            assert "Invalid Z-score threshold" in pcap_err

            app.query_one("#pcap-z-threshold", Input).value = "3.0"
            app.query_one("#pcap-path", Input).value = "data/sample_pcaps/missing_file.pcap"
            await _click_visible(pilot, app, "#pcap-run")
            pcap_missing = await _wait_for_static(pilot, app, "#pcap-status", "Missing PCAP file")
            assert "Missing PCAP file" in pcap_missing

            app.query_one("#pcap-path", Input).value = "data/sample_pcaps/exp_02_port_scan_syn.pcap"
            await _click_visible(pilot, app, "#pcap-run")
            pcap_done = await _wait_for_static(pilot, app, "#pcap-status", "Completed:")
            assert "Completed:" in pcap_done
            assert app.query_one("#pcap-alerts-table", DataTable).row_count >= 1
            assert app.query_one("#pcap-src-table", DataTable).row_count >= 1

            # 3. Friendly Security Alerts screen, review without trusting, and protection screen
            await pilot.press("5")
            await pilot.pause(0.05)
            alerts_table = app.query_one("#alerts-table", DataTable)
            assert alerts_table.row_count >= 1
            detail_txt = str(app.query_one("#alerts-detail-box", Static).render())
            assert "WHAT HAPPENED?" in detail_txt
            assert "WHERE DID IT COME FROM?" in detail_txt
            assert "WHAT SHOULD I DO?" in detail_txt

            await _click_visible(pilot, app, "#alert-review-btn")
            assert "did not add the IP to Trusted Devices" in str(
                app.query_one("#alert-action-status", Static).render()
            )
            assert app.state.protection.trusted_ips() == set()

            app.query_one("#alerts-cat-filter", Select).value = "port_scan"
            await pilot.pause(0.1)
            assert alerts_table.row_count >= 1

            # Block button opens confirmation dialog; Cancel must NOT apply any block
            await _click_visible(pilot, app, "#alert-block-btn")
            await pilot.pause(0.1)
            assert app.screen.__class__.__name__ == "ConfirmBlockModal"
            await pilot.click("#confirm-cancel")
            await pilot.pause(0.1)
            assert "Block cancelled" in str(app.query_one("#alert-action-status", Static).render())
            assert app.state.protection.store.list_blocked_rules() == []

            # 3b. Protection screen [9] trust device add/remove
            await pilot.press("9")
            await pilot.pause(0.05)
            assert "Protection Mode: MONITOR ONLY" in str(
                app.query_one("#prot-status-banner", Static).render()
            )
            app.query_one("#prot-trust-ip", Input).value = "198.51.100.55"
            app.query_one("#prot-trust-label", Input).value = "Lab Peer"
            await _click_visible(pilot, app, "#prot-trust-add")
            assert "198.51.100.55" in app.state.protection.trusted_ips()

            # 4. Evaluation screen display
            await pilot.press("6")
            await pilot.pause(0.05)
            await _click_visible(pilot, app, "#eval-load")
            await pilot.pause(0.1)
            assert app.query_one("#eval-exp-table", DataTable).row_count == 5
            assert app.query_one("#eval-thresh-table", DataTable).row_count == 8

            # 5. Live monitoring UI status, refresh, backend check, and invalid input guard
            await pilot.press("2")
            await pilot.pause(0.05)
            await _click_visible(pilot, app, "#live-refresh-ifaces")
            assert "Refreshed" in str(app.query_one("#live-status", Static).render())

            await _click_visible(pilot, app, "#live-check-backend")
            check_msg = await _wait_for_static(pilot, app, "#live-status", "Backend check")
            assert "Backend check" in check_msg

            app.query_one("#live-count", Input).value = "0"
            await _click_visible(pilot, app, "#live-start")
            live_err = await _wait_for_static(pilot, app, "#live-status", "Invalid input")
            assert "Invalid input" in live_err

    assert Path("data/sample_pcaps/exp_02_port_scan_syn.pcap").exists()
    asyncio.run(_run())


def test_tui_live_monitor_windows_npcap_setup_and_recheck(monkeypatch) -> None:
    from netpulse.capture import CaptureBackendDiagnostic
    import netpulse.ui.screens.live_monitor as lm_mod
    import netpulse.ui.app as app_mod

    missing_diag = CaptureBackendDiagnostic(
        os_name="Windows",
        os_release="11",
        scapy_version="2.8.0",
        capture_backend="Unavailable (_NotAvailableSocket)",
        npcap_installed=False,
        npcap_service_status="NOT_INSTALLED",
        scapy_use_pcap=False,
        scapy_use_npcap=False,
        interfaces=[r"\Device\NPF_{TEST}"],
        layer2_available=False,
        permission_issue=False,
        status_code="npcap_not_installed",
        status_label="SETUP REQUIRED",
        headline="Windows Packet Capture Driver Missing",
        explanation="NetPulse can analyse existing PCAP files, but live network capture requires Npcap on Windows.",
        recommended_action="Download Npcap from https://npcap.com/#download",
        details="mocked missing npcap",
    )
    ready_diag = CaptureBackendDiagnostic(
        os_name="Windows",
        os_release="11",
        scapy_version="2.8.0",
        capture_backend="Npcap (Scapy libpcap/L2listen)",
        npcap_installed=True,
        npcap_service_status="RUNNING",
        scapy_use_pcap=True,
        scapy_use_npcap=True,
        interfaces=[r"\Device\NPF_{TEST}"],
        layer2_available=True,
        permission_issue=False,
        status_code="ready",
        status_label="READY",
        headline="Windows Live Capture Ready",
        explanation="Npcap driver and Scapy Layer-2 capture backend are ready.",
        recommended_action="Select a network adapter and click 'Start Capture'.",
        details="mocked ready npcap",
    )

    state_holder = {"diag": missing_diag}

    def _fake_status(probe_socket=False, refresh_windows_backend=False, interface=None):
        return state_holder["diag"]

    monkeypatch.setattr(app_mod, "get_backend_status", _fake_status)
    monkeypatch.setattr(lm_mod, "get_backend_status", _fake_status)

    async def _run() -> None:
        app = NetPulseApp(config_path="configs/netpulse.example.yaml")
        async with app.run_test(size=(130, 40)) as pilot:
            await pilot.pause()
            assert "LIVE: SETUP REQUIRED" in str(app.query_one("#header-meta", Static).render())

            await pilot.press("2")
            await pilot.pause()
            panel_text = str(app.query_one("#live-backend-box", Static).render())
            assert "STATUS: SETUP REQUIRED" in panel_text
            assert "Windows Packet Capture Driver Missing" in panel_text
            assert "https://npcap.com/#download" in panel_text

            # Simulate user installing Npcap and clicking Check Capture Backend Again
            state_holder["diag"] = ready_diag
            await _click_visible(pilot, app, "#live-check-backend")
            ok_msg = await _wait_for_static(pilot, app, "#live-status", "Backend check passed")
            assert "Backend check passed" in ok_msg
            assert "LIVE: READY" in str(app.query_one("#header-meta", Static).render())

    asyncio.run(_run())
