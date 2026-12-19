"""Explainable alert persistence (JSONL + SQLite) and formatting."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable, Optional

from netpulse.models import Alert


def format_alert_summary(alert: Alert) -> str:
    """Render a concise single-block human-readable summary of an alert."""
    reasons_text = "; ".join(alert.reasons)
    return (
        f"[{alert.severity.upper()}] {alert.category} | src={alert.src_ip} | "
        f"window=[{alert.window_start:.2f}, {alert.window_end:.2f}] | "
        f"reasons: {reasons_text}"
    )


class AlertStore:
    """Persists alerts to JSON Lines and SQLite for auditability and evaluation."""

    def __init__(
        self,
        jsonl_path: Optional[str | Path] = None,
        sqlite_path: Optional[str | Path] = None,
    ) -> None:
        self.jsonl_path = Path(jsonl_path) if jsonl_path else None
        self.sqlite_path = Path(sqlite_path) if sqlite_path else None

    def save_jsonl(self, alerts: Iterable[Alert], append: bool = True) -> Optional[Path]:
        if self.jsonl_path is None:
            return None
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if append else "w"
        with self.jsonl_path.open(mode, encoding="utf-8") as fh:
            for alert in alerts:
                fh.write(json.dumps(alert.to_dict()) + "\n")
        return self.jsonl_path

    def save_sqlite(
        self,
        alerts: Iterable[Alert],
        run_label: str = "analysis",
        metadata: Optional[dict[str, Any]] = None,
    ) -> Optional[Path]:
        if self.sqlite_path is None:
            return None
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        alert_list = list(alerts)
        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    run_label TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    run_id INTEGER NOT NULL,
                    timestamp REAL NOT NULL,
                    window_start REAL NOT NULL,
                    window_end REAL NOT NULL,
                    src_ip TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence_note TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    feature_scores_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    FOREIGN KEY(run_id) REFERENCES runs(id)
                )
                """
            )
            cur = conn.execute(
                "INSERT INTO runs (created_at, run_label, metadata_json) VALUES (?, ?, ?)",
                (
                    datetime.now(timezone.utc).isoformat(),
                    run_label,
                    json.dumps(metadata or {}),
                ),
            )
            run_id = cur.lastrowid
            for alert in alert_list:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO alerts (
                        alert_id, run_id, timestamp, window_start, window_end,
                        src_ip, category, severity, confidence_note,
                        reasons_json, feature_scores_json, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert.alert_id,
                        run_id,
                        alert.timestamp,
                        alert.window_start,
                        alert.window_end,
                        alert.src_ip,
                        alert.category,
                        alert.severity,
                        alert.confidence_note,
                        json.dumps(alert.reasons),
                        json.dumps(alert.feature_scores),
                        json.dumps(alert.metadata),
                    ),
                )
            conn.commit()
        return self.sqlite_path

    def persist(
        self,
        alerts: Iterable[Alert],
        run_label: str = "analysis",
        metadata: Optional[dict[str, Any]] = None,
        append_jsonl: bool = True,
    ) -> dict[str, Optional[str]]:
        alert_list = list(alerts)
        jsonl = self.save_jsonl(alert_list, append=append_jsonl)
        sqlite = self.save_sqlite(alert_list, run_label=run_label, metadata=metadata)
        return {
            "jsonl_path": str(jsonl) if jsonl else None,
            "sqlite_path": str(sqlite) if sqlite else None,
        }
