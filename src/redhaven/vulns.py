"""Vulnerable-version dataset matching.

Deliberately conservative: a finding is only raised when a detected version
is strictly below an entry's fixed version, and every entry carries a source
note. No entry means "not in this dataset", never "safe".
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

DATASET_PATH = Path(__file__).parent / "data" / "vuln_dataset.json"


@dataclass
class VulnEntry:
    type: str
    slug: str
    name: str
    affected_below: str
    fixed_in: str
    severity: str
    title: str
    remediation: str
    cve: str = ""
    source_note: str = ""


def parse_version(value: str) -> tuple[int, ...]:
    parts = []
    for chunk in re.split(r"[.\-+_]", value.strip()):
        match = re.match(r"\d+", chunk)
        parts.append(int(match.group()) if match else 0)
    return tuple(parts) or (0,)


def version_below(version: str, fixed_in: str) -> bool:
    detected = parse_version(version)
    fixed = parse_version(fixed_in)
    width = max(len(detected), len(fixed))
    detected += (0,) * (width - len(detected))
    fixed += (0,) * (width - len(fixed))
    return detected < fixed


def load_dataset(path: Path = DATASET_PATH) -> list[VulnEntry]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [VulnEntry(**{k: str(v) for k, v in entry.items()})
            for entry in data.get("entries", [])]


def match_vulnerability(entry_type: str, slug: str, version: str,
                        entries: list[VulnEntry] | None = None) -> VulnEntry | None:
    if not version:
        return None
    for entry in entries if entries is not None else load_dataset():
        if (entry.type == entry_type and entry.slug == slug
                and version_below(version, entry.affected_below)):
            return entry
    return None


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
REQUIRED_FIELDS = ("type", "slug", "name", "affected_below", "fixed_in",
                   "severity", "title", "remediation", "source_note")


def match_vulnerabilities(entry_type: str, slug: str, version: str,
                          entries: list[VulnEntry] | None = None) -> list[VulnEntry]:
    """All dataset entries a detected version falls below, worst first."""
    if not version:
        return []
    hits = [entry for entry in (entries if entries is not None else load_dataset())
            if entry.type == entry_type and entry.slug == slug
            and version_below(version, entry.affected_below)]
    return sorted(hits, key=lambda e: SEVERITY_ORDER.get(e.severity, 9))


def validate_dataset(data: dict) -> list[str]:
    """Structural checks every dataset (bundled or merged-in) must pass."""
    problems = []
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        return ["Dataset must be an object with an 'entries' list."]
    seen = set()
    for index, entry in enumerate(data["entries"]):
        label = f"entry {index} ({entry.get('slug', '?')})"
        for field_name in REQUIRED_FIELDS:
            if not str(entry.get(field_name, "")).strip():
                problems.append(f"{label}: missing {field_name} "
                                "(every claim needs its source note).")
        if entry.get("severity") not in SEVERITY_ORDER:
            problems.append(f"{label}: unknown severity {entry.get('severity')!r}.")
        if entry.get("type") not in {"plugin", "theme", "core"}:
            problems.append(f"{label}: unknown type {entry.get('type')!r}.")
        for version_field in ("affected_below", "fixed_in"):
            value = str(entry.get(version_field, ""))
            if value and not re.fullmatch(r"[\d][\d.\-+_a-zA-Z]*", value):
                problems.append(f"{label}: unparseable {version_field} {value!r}.")
        key = (entry.get("type"), entry.get("slug"),
               entry.get("cve") or entry.get("title"))
        if key in seen:
            problems.append(f"{label}: duplicate of an earlier entry.")
        seen.add(key)
    return problems


def dataset_stats(data: dict) -> dict:
    entries = data.get("entries", [])
    by_severity: dict[str, int] = {}
    slugs = set()
    for entry in entries:
        by_severity[entry.get("severity", "?")] = \
            by_severity.get(entry.get("severity", "?"), 0) + 1
        slugs.add(entry.get("slug"))
    return {"dataset_version": data.get("dataset_version", ""),
            "entries": len(entries), "components": len(slugs),
            "by_severity": by_severity}


def merge_datasets(base: dict, incoming: dict) -> tuple[dict, int, int]:
    """Merge a refreshed dataset in. Returns (merged, added, updated).

    Identity is (type, slug, CVE-or-title): an incoming entry replaces the
    matching base entry (fresher source note wins), new ones are appended.
    """
    problems = validate_dataset(incoming)
    if problems:
        raise ValueError("Incoming dataset failed validation: "
                         + "; ".join(problems[:5]))
    merged = json.loads(json.dumps(base))
    index = {(e["type"], e["slug"], e.get("cve") or e["title"]): i
             for i, e in enumerate(merged["entries"])}
    added = updated = 0
    for entry in incoming["entries"]:
        key = (entry["type"], entry["slug"], entry.get("cve") or entry["title"])
        if key in index:
            merged["entries"][index[key]] = entry
            updated += 1
        else:
            index[key] = len(merged["entries"])
            merged["entries"].append(entry)
            added += 1
    if incoming.get("dataset_version"):
        merged["dataset_version"] = incoming["dataset_version"]
    return merged, added, updated
