"""CycloneDX SBOM from detected components (supply-chain table stakes)."""

from __future__ import annotations

import json
import re

from . import __version__


def components_from_report(data: dict) -> list[dict]:
    seen = {}
    for obs in data.get("observations", []):
        label = str(obs.get("label", ""))
        m = re.match(r"(Plugin|Theme|Component):\s*(.+)", label)
        if m:
            name = m.group(2).strip()
            seen[name] = {"type": "library", "name": name,
                          "version": str(obs.get("value", "")) or "unknown"}
    for f in data.get("findings", []):
        m = re.search(r"Detected (.+?) ([\d.]+), below fixed",
                      str(f.get("evidence", "")))
        if m:
            seen[m.group(1)] = {"type": "library", "name": m.group(1),
                                "version": m.group(2)}
    return sorted(seen.values(), key=lambda c: c["name"])


def export_sbom(data: dict) -> str:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "version": 1,
           "metadata": {"tools": [{"vendor": "Redhaven",
                                   "name": "redhaven",
                                   "version": __version__}],
                        "component": {"type": "application",
                                      "name": data.get("target", "")}},
           "components": components_from_report(data)}
    return json.dumps(doc, indent=2)
