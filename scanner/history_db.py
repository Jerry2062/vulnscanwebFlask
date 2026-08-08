import sqlite3
import json
from typing import List, Dict
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "scan_history.db"


class ScanHistoryDB:
    def __init__(self):
        self._init_db()

    def _connect(self):
        return sqlite3.connect(DB_PATH)

    def _init_db(self):
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    host_up INTEGER NOT NULL,
                    open_ports INTEGER NOT NULL,
                    high_count INTEGER NOT NULL,
                    medium_count INTEGER NOT NULL,
                    low_count INTEGER NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save_scan(self, report: Dict):
        meta = report["meta"]
        summary = report["summary"]
        sev = summary["severity_counts"]

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    id, target, generated_at, host_up,
                    open_ports, high_count, medium_count, low_count,
                    report_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    meta["report_id"],
                    meta["target"],
                    meta["generated_at"],
                    int(meta["host_up"]),
                    summary["open_ports"],
                    sev.get("High", 0),
                    sev.get("Medium", 0),
                    sev.get("Low", 0),
                    json.dumps(report),
                ),
            )
            conn.commit()

    def list_scans(self) -> List[Dict]:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                SELECT
                    id, target, generated_at,
                    open_ports, high_count, medium_count, low_count
                FROM scans
                ORDER BY generated_at DESC
                """
            )
            rows = cursor.fetchall()

        return [
            {
                "id": r[0],
                "target": r[1],
                "generated_at": r[2],
                "open_ports": r[3],
                "high": r[4],
                "medium": r[5],
                "low": r[6],
            }
            for r in rows
        ]

    def get_report(self, report_id: str) -> Dict | None:
        with self._connect() as conn:
            cursor = conn.execute(
                "SELECT report_json FROM scans WHERE id = ?",
                (report_id,),
            )
            row = cursor.fetchone()

        if not row:
            return None

        return json.loads(row[0])
