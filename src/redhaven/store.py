"""SQLite engagement store (standard library only)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import EngagementResult


class EngagementStore:
    def __init__(self, path: str | Path = "redhaven.db") -> None:
        self.path = Path(path)
        self._conn = sqlite3.connect(self.path)
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS engagements (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   engagement TEXT, target TEXT, mode TEXT,
                   started_at TEXT, finished_at TEXT,
                   posture_score INTEGER, result_json TEXT)"""
        )
        self._conn.commit()

    def save(self, result: EngagementResult) -> int:
        cursor = self._conn.execute(
            "INSERT INTO engagements (engagement, target, mode, started_at,"
            " finished_at, posture_score, result_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (result.engagement, result.target, result.mode, result.started_at,
             result.finished_at, result.posture_score, result.to_json()),
        )
        self._conn.commit()
        return int(cursor.lastrowid)

    def list(self, limit: int = 20) -> list[dict]:
        rows = self._conn.execute(
            "SELECT id, engagement, target, mode, finished_at, posture_score"
            " FROM engagements ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        keys = ["id", "engagement", "target", "mode", "finished_at", "posture_score"]
        return [dict(zip(keys, row)) for row in rows]

    def get(self, engagement_id: int) -> dict | None:
        row = self._conn.execute(
            "SELECT result_json FROM engagements WHERE id = ?", (engagement_id,)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def latest_for_target(self, target: str) -> dict | None:
        row = self._conn.execute(
            "SELECT result_json FROM engagements WHERE target = ?"
            " ORDER BY id DESC LIMIT 1", (target,)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def all_results(self, limit: int = 500) -> list[dict]:
        """Full engagement dicts, oldest first (graph/diff input)."""
        rows = self._conn.execute(
            "SELECT result_json FROM engagements ORDER BY id ASC LIMIT ?",
            (limit,)).fetchall()
        return [json.loads(row[0]) for row in rows]

    def close(self) -> None:
        self._conn.close()
