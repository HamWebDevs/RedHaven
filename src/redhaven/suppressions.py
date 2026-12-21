"""Accepted-risk suppressions with expiry — never silent, never forever.

A suppression file lists finding titles the operator has accepted,
with a reason and an expiry date. Expired suppressions stop
applying and the finding comes back. Suppressed findings are
reported in the summary, not hidden.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path


def load_suppressions(path: str | Path) -> list[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data.get("suppressions", data) if isinstance(data, dict) else data
    for item in items:
        for field in ("title", "reason", "expires"):
            if not item.get(field):
                raise ValueError(
                    f"suppression missing {field}: {item!r} — accepted "
                    "risks need a reason and an expiry, always")
        date.fromisoformat(item["expires"])
    return items


def apply_suppressions(findings, suppressions: list[dict],
                       today: date | None = None):
    today = today or date.today()
    active = {s["title"]: s for s in suppressions
              if date.fromisoformat(s["expires"]) >= today}
    expired = [s["title"] for s in suppressions
               if date.fromisoformat(s["expires"]) < today]
    kept, suppressed = [], []
    for f in findings:
        if f.title in active:
            suppressed.append({"title": f.title,
                               "reason": active[f.title]["reason"],
                               "expires": active[f.title]["expires"]})
        else:
            kept.append(f)
    return kept, suppressed, expired
