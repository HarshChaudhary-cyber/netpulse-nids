"""SQLite and JSONL persistence for blocked rules, allowlist, and protection audit log."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Optional

from netpulse.protection.models import (
    BlockedRuleRecord,
    ProtectionAuditEntry,
    TrustedDeviceRecord,
)


class ProtectionStore:
    """Persists NetPulse-managed firewall rules, allowlist, and audit entries locally."""

    def __init__(
        self,
        sqlite_path: str | Path = "outputs/netpulse.db",
        audit_jsonl_path: str | Path = "outputs/protection_audit.jsonl",
    ) -> None:
        self.sqlite_path = Path(sqlite_path)
        self.audit_jsonl_path = Path(audit_jsonl_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        return sqlite3.connect(self.sqlite_path)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_rules (
                    rule_id TEXT PRIMARY KEY,
                    rule_name TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    ip_version INTEGER NOT NULL,
                    direction TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    category TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    alert_id TEXT NOT NULL,
                    backend TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    expires_at TEXT,
                    unblocked_at TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trusted_devices (
                    ip_address TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    added_at TEXT NOT NULL,
                    note TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS protection_audit (
                    audit_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    action TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    alert_id TEXT NOT NULL,
                    user_confirmed INTEGER NOT NULL,
                    backend TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    result TEXT NOT NULL,
                    error_detail TEXT NOT NULL,
                    unblock_timestamp TEXT
                )
                """
            )
            conn.commit()

    def upsert_blocked_rule(self, rule: BlockedRuleRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO blocked_rules (
                    rule_id, rule_name, ip_address, ip_version, direction, scope,
                    category, reason, alert_id, backend, created_at, status,
                    expires_at, unblocked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule.rule_id,
                    rule.rule_name,
                    rule.ip_address,
                    rule.ip_version,
                    rule.direction,
                    rule.scope,
                    rule.category,
                    rule.reason,
                    rule.alert_id,
                    rule.backend,
                    rule.created_at,
                    rule.status,
                    rule.expires_at,
                    rule.unblocked_at,
                ),
            )
            conn.commit()

    def list_blocked_rules(self) -> list[BlockedRuleRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT rule_id, rule_name, ip_address, ip_version, direction, scope,
                       category, reason, alert_id, backend, created_at, status,
                       expires_at, unblocked_at
                FROM blocked_rules
                ORDER BY created_at DESC
                """
            ).fetchall()
        return [BlockedRuleRecord(*row) for row in rows]

    def get_blocked_rule(self, rule_id: str) -> Optional[BlockedRuleRecord]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT rule_id, rule_name, ip_address, ip_version, direction, scope,
                       category, reason, alert_id, backend, created_at, status,
                       expires_at, unblocked_at
                FROM blocked_rules WHERE rule_id = ?
                """,
                (rule_id,),
            ).fetchone()
        return BlockedRuleRecord(*row) if row else None

    def upsert_trusted_device(self, device: TrustedDeviceRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO trusted_devices (ip_address, label, added_at, note) VALUES (?, ?, ?, ?)",
                (device.ip_address, device.label, device.added_at, device.note),
            )
            conn.commit()

    def remove_trusted_device(self, ip_address: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM trusted_devices WHERE ip_address = ?", (ip_address,))
            conn.commit()

    def list_trusted_devices(self) -> list[TrustedDeviceRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT ip_address, label, added_at, note FROM trusted_devices ORDER BY added_at DESC"
            ).fetchall()
        return [TrustedDeviceRecord(*row) for row in rows]

    def record_audit(self, entry: ProtectionAuditEntry) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO protection_audit (
                    audit_id, timestamp, action, ip_address, alert_id,
                    user_confirmed, backend, rule_name, result,
                    error_detail, unblock_timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.audit_id,
                    entry.timestamp,
                    entry.action,
                    entry.ip_address,
                    entry.alert_id,
                    1 if entry.user_confirmed else 0,
                    entry.backend,
                    entry.rule_name,
                    entry.result,
                    entry.error_detail,
                    entry.unblock_timestamp,
                ),
            )
            conn.commit()

        self.audit_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry.to_dict()) + "\n")

    def list_audit_entries(self, limit: int = 200) -> list[ProtectionAuditEntry]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT audit_id, timestamp, action, ip_address, alert_id,
                       user_confirmed, backend, rule_name, result,
                       error_detail, unblock_timestamp
                FROM protection_audit
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            ProtectionAuditEntry(
                audit_id=r[0],
                timestamp=r[1],
                action=r[2],
                ip_address=r[3],
                alert_id=r[4],
                user_confirmed=bool(r[5]),
                backend=r[6],
                rule_name=r[7],
                result=r[8],
                error_detail=r[9],
                unblock_timestamp=r[10],
            )
            for r in rows
        ]
