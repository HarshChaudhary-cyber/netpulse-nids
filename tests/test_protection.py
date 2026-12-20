"""Tests for firewall protection policy, Windows/Linux mocked backends, allowlist, and audit."""

from __future__ import annotations

from pathlib import Path
import subprocess

from netpulse.explanations import explain_alert
from netpulse.models import Alert
from netpulse.protection import ProtectionManager, ProtectionPolicyConfig
from netpulse.protection.audit import ProtectionStore
import netpulse.protection.linux_firewall as lfw
from netpulse.protection.models import FirewallBackendStatus
from netpulse.protection.policy import (
    classify_ip_address,
    evaluate_auto_block_policy,
    evaluate_manual_block_policy,
)
import netpulse.protection.windows_firewall as wfw


def test_address_classification_and_protected_exclusions() -> None:
    local_ips = {"192.168.56.10"}
    gw_ips = {"192.168.56.1"}
    dns_ips = {"8.8.8.8"}

    assert classify_ip_address("127.0.0.1", local_ips, gw_ips, dns_ips).is_protected is True
    assert classify_ip_address("::1", local_ips, gw_ips, dns_ips).is_protected is True
    assert classify_ip_address("192.168.56.10", local_ips, gw_ips, dns_ips).category == "local_host"
    assert classify_ip_address("192.168.56.1", local_ips, gw_ips, dns_ips).category == "gateway"
    assert classify_ip_address("8.8.8.8", local_ips, gw_ips, dns_ips).category == "dns_infrastructure"
    assert classify_ip_address("224.0.0.1", local_ips, gw_ips, dns_ips).category == "multicast"
    assert classify_ip_address("255.255.255.255", local_ips, gw_ips, dns_ips).category == "broadcast"

    lan = classify_ip_address("192.168.56.50", local_ips, gw_ips, dns_ips)
    assert lan.category == "private_lan"
    assert lan.is_protected is False
    assert lan.is_private_lan is True

    pub = classify_ip_address("93.184.216.34", local_ips, gw_ips, dns_ips)
    assert pub.category == "public"
    assert pub.is_protected is False
    assert pub.is_private_lan is False


def test_manual_and_auto_protection_policies() -> None:
    cfg = ProtectionPolicyConfig()
    assert cfg.mode == "monitor_only"  # Disabled by default

    # Protected, allowlisted, ARP, and outgoing refusals
    d_gw = evaluate_manual_block_policy("192.168.56.1", gateway_ips={"192.168.56.1"})
    assert d_gw.allowed is False

    d_trust = evaluate_manual_block_policy("93.184.216.34", trusted_ips={"93.184.216.34"}, local_ips=set(), gateway_ips=set(), dns_ips=set())
    assert d_trust.allowed is False

    d_arp = evaluate_manual_block_policy("192.168.56.50", category="arp_spoofing_indicator", local_ips=set(), gateway_ips=set(), dns_ips=set())
    assert d_arp.allowed is False

    d_out = evaluate_manual_block_policy("93.184.216.34", direction="inbound", traffic_direction="outgoing", local_ips=set(), gateway_ips=set(), dns_ips=set())
    assert d_out.allowed is False

    # Auto protection policy checks
    live_scan = Alert(
        alert_id="np-auto1",
        timestamp=1700000010.0,
        window_start=1700000000.0,
        window_end=1700000010.0,
        src_ip="93.184.216.34",
        category="port_scan",
        severity="high",
        reasons=["45 ports probed"],
        confidence_note="Port scan",
        metadata={
            "unique_dst_ports": 45,
            "tcp_syn_count": 45,
            "tcp_completion_ratio": 0.0,
            "capture_location": "live:enp0s8",
            "is_historical": False,
            "traffic_direction": "incoming",
        },
    )
    exp_live = explain_alert(live_scan)

    # Default monitor_only refuses auto-block
    assert evaluate_auto_block_policy(live_scan, exp_live, cfg).allowed is False

    # Opted-in automatic mode blocks verified incoming public high-confidence attack
    auto_cfg = ProtectionPolicyConfig(mode="automatic", allow_private_lan_auto_block=False)
    assert evaluate_auto_block_policy(
        live_scan, exp_live, auto_cfg, local_ips=set(), gateway_ips=set(), dns_ips=set()
    ).allowed is True

    # Historical PCAP must NEVER be auto-blocked
    hist_scan = Alert(
        alert_id="np-hist",
        timestamp=1700000010.0,
        window_start=1700000000.0,
        window_end=1700000010.0,
        src_ip="93.184.216.34",
        category="port_scan",
        severity="high",
        reasons=["45 ports"],
        confidence_note="Port scan",
        metadata={
            "unique_dst_ports": 45,
            "tcp_syn_count": 45,
            "tcp_completion_ratio": 0.0,
            "capture_location": "data/sample_pcaps/exp_02_port_scan_syn.pcap",
            "is_historical": True,
            "traffic_direction": "incoming",
        },
    )
    assert evaluate_auto_block_policy(
        hist_scan, explain_alert(hist_scan), auto_cfg, local_ips=set(), gateway_ips=set(), dns_ips=set()
    ).allowed is False

    # Private LAN refused by auto-block unless explicitly opted in
    lan_scan = Alert(
        alert_id="np-lan",
        timestamp=1700000010.0,
        window_start=1700000000.0,
        window_end=1700000010.0,
        src_ip="192.168.56.50",
        category="port_scan",
        severity="high",
        reasons=["45 ports"],
        confidence_note="Port scan",
        metadata={
            "unique_dst_ports": 45,
            "tcp_syn_count": 45,
            "tcp_completion_ratio": 0.0,
            "capture_location": "live:enp0s8",
            "is_historical": False,
            "traffic_direction": "incoming",
        },
    )
    assert evaluate_auto_block_policy(
        lan_scan, explain_alert(lan_scan), auto_cfg, local_ips=set(), gateway_ips=set(), dns_ips=set()
    ).allowed is False


def test_windows_firewall_mock_create_verify_unblock_and_audit(tmp_path: Path, monkeypatch) -> None:
    store = ProtectionStore(
        sqlite_path=tmp_path / "netpulse.db",
        audit_jsonl_path=tmp_path / "protection_audit.jsonl",
    )
    pm = ProtectionManager(store=store)

    monkeypatch.setattr("netpulse.protection.manager.platform.system", lambda: "Windows")
    monkeypatch.setattr(wfw, "is_windows_admin", lambda: True)

    active_rules: set[str] = set()

    def _fake_ps(ps_script: str, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
        if "Get-NetFirewallProfile" in ps_script:
            return subprocess.CompletedProcess(["powershell"], 0, "True\nTrue\nTrue\n", "")
        if "New-NetFirewallRule" in ps_script:
            rname = wfw.build_windows_rule_name("198.51.100.77", "inbound")
            active_rules.add(rname)
            return subprocess.CompletedProcess(["powershell"], 0, f"{rname}|True\n", "")
        if "Remove-NetFirewallRule" in ps_script:
            rname = wfw.build_windows_rule_name("198.51.100.77", "inbound")
            active_rules.discard(rname)
            return subprocess.CompletedProcess(["powershell"], 0, "REMOVED\n", "")
        if "Write-Output 'MISSING'" in ps_script:
            rname = wfw.build_windows_rule_name("198.51.100.77", "inbound")
            state = "ACTIVE" if rname in active_rules else "MISSING"
            return subprocess.CompletedProcess(["powershell"], 0, f"{state}\n", "")
        return subprocess.CompletedProcess(["powershell"], 1, "", "unexpected cmd")

    monkeypatch.setattr(wfw, "_run_ps", _fake_ps)

    # Without confirmation must be refused and audited
    ok_unconf, _, _ = pm.block_ip("198.51.100.77", alert_id="a1", user_confirmed=False)
    assert ok_unconf is False

    # With confirmation creates and verifies rule
    ok_blk, msg_blk, rule = pm.block_ip(
        "198.51.100.77",
        alert_id="a1",
        category="port_scan",
        user_confirmed=True,
    )
    assert ok_blk is True
    assert rule is not None
    assert rule.rule_name in active_rules
    assert "Verified active" in msg_blk

    # External deletion detection
    active_rules.clear()
    refreshed = pm.refresh_rules_status()
    assert refreshed[0].status == "missing_external"

    # Unblock verifies removal
    ok_unblk, _ = pm.unblock_rule(rule.rule_id)
    assert ok_unblk is True
    assert store.get_blocked_rule(rule.rule_id).status == "unblocked"  # type: ignore[union-attr]

    # Audit log persisted to SQLite & JSONL
    audits = store.list_audit_entries()
    assert len(audits) >= 3
    assert (tmp_path / "protection_audit.jsonl").exists()


def test_windows_permission_denied_and_linux_ufw_mocks(tmp_path: Path, monkeypatch) -> None:
    store = ProtectionStore(
        sqlite_path=tmp_path / "netpulse2.db",
        audit_jsonl_path=tmp_path / "audit2.jsonl",
    )
    pm = ProtectionManager(store=store)

    # Windows non-admin permission denial
    monkeypatch.setattr("netpulse.protection.manager.platform.system", lambda: "Windows")
    monkeypatch.setattr(wfw, "is_windows_admin", lambda: False)
    monkeypatch.setattr(
        wfw,
        "_run_ps",
        lambda *_a, **_kw: subprocess.CompletedProcess(["powershell"], 0, "True\n", ""),
    )
    ok_perm, msg_perm, _ = pm.block_ip("198.51.100.88", category="port_scan", user_confirmed=True)
    assert ok_perm is False
    assert "Administrator" in msg_perm

    # Linux UFW missing / inactive / active
    monkeypatch.setattr("netpulse.protection.manager.platform.system", lambda: "Linux")
    monkeypatch.setattr(lfw.shutil, "which", lambda _cmd: None)
    assert pm.check_backend().status_label == "UNAVAILABLE"

    monkeypatch.setattr(lfw.shutil, "which", lambda _cmd: "/usr/sbin/ufw")
    monkeypatch.setattr(lfw, "_is_root", lambda: True)
    monkeypatch.setattr(
        lfw,
        "_run_ufw",
        lambda args, timeout=10.0: subprocess.CompletedProcess(["ufw"], 0, "Status: inactive\n", ""),
    )
    assert pm.check_backend().available is True
    assert pm.check_backend().enabled is False

    ufw_rules: list[str] = []

    def _fake_ufw(args: list[str], timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
        if args == ["status"]:
            return subprocess.CompletedProcess(["ufw"], 0, "Status: active\n", "")
        if args[:2] == ["insert", "1"]:
            ufw_rules.append(f"Anywhere DENY IN {args[4]} # {args[-1]}")
            return subprocess.CompletedProcess(["ufw"], 0, "Rule inserted\n", "")
        if args == ["status", "numbered"]:
            lines = [f"[{i}] {r}" for i, r in enumerate(ufw_rules, start=1)]
            return subprocess.CompletedProcess(["ufw"], 0, "\n".join(lines), "")
        if args[:2] == ["--force", "delete"]:
            idx = int(args[2]) - 1
            ufw_rules.pop(idx)
            return subprocess.CompletedProcess(["ufw"], 0, "Rule deleted\n", "")
        return subprocess.CompletedProcess(["ufw"], 1, "", "unknown")

    monkeypatch.setattr(lfw, "_run_ufw", _fake_ufw)
    ok_ufw, _, u_rule = pm.block_ip("198.51.100.88", category="port_scan", user_confirmed=True)
    assert ok_ufw is True
    assert u_rule is not None and u_rule.backend == "ubuntu_ufw"
    ok_ufw_rm, _ = pm.unblock_rule(u_rule.rule_id)
    assert ok_ufw_rm is True
    assert ufw_rules == []

    # Unsupported OS backend
    monkeypatch.setattr("netpulse.protection.manager.platform.system", lambda: "Plan9")
    assert pm.check_backend().status_label == "UNAVAILABLE"
