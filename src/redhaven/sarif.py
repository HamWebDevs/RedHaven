"""SARIF 2.1.0 export: findings into GitHub code scanning / CI."""

from __future__ import annotations

import json
import re

from . import __version__

LEVELS = {"critical": "error", "high": "error", "medium": "warning",
          "low": "note", "info": "note"}


def _rule_id(title: str) -> str:
    return "redhaven/" + re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")


def export_sarif(result) -> str:
    rules, seen = [], set()
    results = []
    for f in result.findings:
        rid = _rule_id(f.title)
        if rid not in seen:
            seen.add(rid)
            rules.append({
                "id": rid, "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.remediation},
                "defaultConfiguration": {"level": LEVELS[f.severity]},
                "properties": {"severity": f.severity,
                               "tags": ["security", f.agent]}})
        results.append({
            "ruleId": rid, "level": LEVELS[f.severity],
            "message": {"text": f"{f.title}. Evidence: {f.evidence} "
                                f"Fix: {f.remediation}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.target or result.target}}}],
            "partialFingerprints": {"redhavenFindingId": f.id}})
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "version": "2.1.0",
           "runs": [{"tool": {"driver": {
               "name": "Redhaven", "version": __version__,
               "informationUri": "https://github.com/HamWebDevs/RedHaven",
               "rules": rules}}, "results": results}]}
    return json.dumps(doc, indent=2)
