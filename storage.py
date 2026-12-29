#!/usr/bin/env python3
"""Persistent SQLite Audit Ledger (survives Fly.io Sprite sleep/wake & checkpoints)."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Iterator


def default_db_path() -> Path:
    env_p = os.getenv("VAULTGUARD_DB_PATH", "").strip()
    if env_p:
        return Path(env_p)
    return Path(__file__).resolve().parent / "data" / "vaultguard.db"


class AuditStore:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    audited_at_utc TEXT NOT NULL,
                    full_name TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    grade TEXT NOT NULL,
                    passed_checks INTEGER NOT NULL,
                    total_checks INTEGER NOT NULL,
                    gateway_mode TEXT NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS canaries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    checked_at_utc TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    zero_secrets INTEGER NOT NULL,
                    gateway_login TEXT,
                    detail_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save_audit(self, report: dict[str, Any]) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audits (audited_at_utc, full_name, score, grade, passed_checks, total_checks, gateway_mode, report_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report["audited_at_utc"],
                    report["full_name"],
                    int(report["score"]),
                    report["grade"],
                    int(report["passed_checks"]),
                    int(report["total_checks"]),
                    report.get("gateway_mode", "unknown"),
                    json.dumps(report, ensure_ascii=False),
                ),
            )
            conn.commit()
            return int(cur.lastrowid or 0)

    def list_audits(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, audited_at_utc, full_name, score, grade, passed_checks, total_checks, gateway_mode
                FROM audits ORDER BY id DESC LIMIT ?
                """,
                (max(1, min(100, int(limit))),),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_audit(self, audit_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT report_json FROM audits WHERE id = ?", (int(audit_id),)).fetchone()
            return json.loads(row["report_json"]) if row else None

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            a_cnt = conn.execute("SELECT COUNT(*) FROM audits").fetchone()[0]
            c_cnt = conn.execute("SELECT COUNT(*) FROM canaries").fetchone()[0]
            return {"total_audits": int(a_cnt), "total_canaries": int(c_cnt), "db_path": str(self.db_path)}

    def save_canary(self, checked_at_utc: str, canary: dict[str, Any]) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO canaries (checked_at_utc, verdict, zero_secrets, gateway_login, detail_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    checked_at_utc,
                    str(canary.get("verdict", "")),
                    1 if canary.get("zero_secrets_verified") else 0,
                    canary.get("gateway_identity_login"),
                    json.dumps(canary, ensure_ascii=False),
                ),
            )
            conn.commit()
            return int(cur.lastrowid or 0)
