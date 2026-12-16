"""Knowledge graph of assets and findings, built from engagement history.

Nodes: targets, components (plugins/themes/core), findings, CVEs.
Edges: target -> runs -> component, target -> has_finding -> finding,
finding -> references -> CVE, CVE -> affects -> component (where the
finding evidence names the component).

A finding is "current" when it appears in the latest scan of its target,
"historical" when later scans no longer show it — with the same caveat as
diffing: a mode change can make a finding disappear without a fix, so the
graph records the modes seen rather than claiming remediation.
"""

from __future__ import annotations

import re
from collections import defaultdict

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
COMPONENT_OBS_RE = re.compile(r"^(plugin|theme):\s*([a-z0-9][a-z0-9\-_]*)$")
DETECTED_RE = re.compile(r"Detected (.+?) ([\d][\d.\-+_a-zA-Z]*), below fixed version")


def build_graph(results: list[dict]) -> dict:
    """results: engagement dicts, oldest first (as stored)."""
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}
    latest_by_target: dict[str, int] = {}
    for index, result in enumerate(results):
        latest_by_target[result.get("target", "")] = index

    def node(node_id: str, kind: str, label: str, **attrs) -> dict:
        existing = nodes.setdefault(
            node_id, {"id": node_id, "kind": kind, "label": label})
        existing.update({k: v for k, v in attrs.items() if v not in (None, "")})
        return existing

    def edge(source: str, relation: str, target: str) -> None:
        key = (source, relation, target)
        record = edges.setdefault(key, {"source": source, "relation": relation,
                                        "target": target, "seen": 0})
        record["seen"] += 1

    finding_seen: dict[str, dict] = defaultdict(
        lambda: {"first_seen": "", "last_seen": "", "scans": 0, "modes": set()})

    for index, result in enumerate(results):
        target = result.get("target", "")
        if not target:
            continue
        target_id = f"target:{target}"
        is_latest = latest_by_target[target] == index
        node(target_id, "target", target,
             posture_score=result.get("posture_score") if is_latest else None,
             last_scan=result.get("finished_at", "") if is_latest else None,
             engagement=result.get("engagement", ""))

        for observation in result.get("observations", []):
            match = COMPONENT_OBS_RE.match(observation.get("label", ""))
            if match:
                kind, slug = match.groups()
                component_id = f"component:{kind}:{slug}"
                version = observation.get("value", "").replace("version ", "")
                node(component_id, "component", slug,
                     component_type=kind,
                     version=version if version != "unknown" else "")
                edge(target_id, "runs", component_id)
            elif observation.get("label") == "WordPress version (generator meta)":
                node("component:core:wordpress", "component", "wordpress",
                     component_type="core", version=observation.get("value", ""))
                edge(target_id, "runs", "component:core:wordpress")

        for finding in result.get("findings", []):
            title = finding.get("title", "")
            finding_id = f"finding:{target}|{title}"
            record = finding_seen[finding_id]
            stamp = result.get("finished_at", "")
            record["first_seen"] = record["first_seen"] or stamp
            record["last_seen"] = stamp
            record["scans"] += 1
            record["modes"].add(result.get("mode", ""))
            node(finding_id, "finding", title,
                 severity=finding.get("severity", ""),
                 status="current" if is_latest else None,
                 first_seen=record["first_seen"], last_seen=stamp,
                 scans=record["scans"])
            edge(target_id, "has_finding", finding_id)

            evidence = finding.get("evidence", "")
            for cve in CVE_RE.findall(evidence):
                cve_id = f"cve:{cve}"
                node(cve_id, "cve", cve)
                edge(finding_id, "references", cve_id)
                detected = DETECTED_RE.search(evidence)
                if detected:
                    # Link CVE to the component node whose slug matches the
                    # dataset name loosely (contact-form-7 ~ Contact Form 7).
                    name_key = re.sub(r"[^a-z0-9]", "", detected.group(1).lower())
                    for candidate_id, candidate in list(nodes.items()):
                        if candidate["kind"] != "component":
                            continue
                        slug_key = re.sub(r"[^a-z0-9]", "",
                                          candidate["label"].lower())
                        if slug_key and slug_key in name_key:
                            edge(cve_id, "affects", candidate_id)

    for finding_id, record in finding_seen.items():
        entry = nodes[finding_id]
        entry.setdefault("status", "historical")
        entry["modes_seen"] = sorted(record["modes"])

    return {
        "nodes": sorted(nodes.values(), key=lambda n: (n["kind"], n["label"])),
        "edges": sorted(edges.values(),
                        key=lambda e: (e["source"], e["relation"], e["target"])),
        "stats": {
            "targets": sum(1 for n in nodes.values() if n["kind"] == "target"),
            "components": sum(1 for n in nodes.values()
                              if n["kind"] == "component"),
            "findings_current": sum(
                1 for n in nodes.values()
                if n["kind"] == "finding" and n.get("status") == "current"),
            "findings_historical": sum(
                1 for n in nodes.values()
                if n["kind"] == "finding" and n.get("status") == "historical"),
            "cves": sum(1 for n in nodes.values() if n["kind"] == "cve"),
            "engagements": len(results),
        },
    }


def graph_to_dot(graph: dict) -> str:
    colours = {"target": "#1f6feb", "component": "#8250df",
               "finding": "#d1242f", "cve": "#bf8700"}
    lines = ["digraph redhaven {", '  rankdir="LR";',
             '  node [shape=box, style="rounded,filled", fillcolor="#f6f8fa"];']
    for entry in graph["nodes"]:
        label = entry["label"].replace('"', "'")
        if entry["kind"] == "finding":
            label = f"[{entry.get('severity', '').upper()}] {label}"
            if entry.get("status") == "historical":
                label += " (historical)"
        colour = colours.get(entry["kind"], "#57606a")
        lines.append(f'  "{entry["id"]}" [label="{label}", color="{colour}"];')
    for edge in graph["edges"]:
        lines.append(f'  "{edge["source"]}" -> "{edge["target"]}" '
                     f'[label="{edge["relation"]}"];')
    lines.append("}")
    return "\n".join(lines) + "\n"


def graph_summary(graph: dict) -> str:
    stats = graph["stats"]
    lines = [
        f"Knowledge graph: {stats['targets']} target(s), "
        f"{stats['components']} component(s), "
        f"{stats['findings_current']} current finding(s), "
        f"{stats['findings_historical']} historical, "
        f"{stats['cves']} CVE(s), from {stats['engagements']} engagement(s).",
    ]
    for entry in graph["nodes"]:
        if entry["kind"] == "target":
            lines.append(f"\n{entry['label']} — score "
                         f"{entry.get('posture_score', '?')}/100 "
                         f"(last scan {entry.get('last_scan', '?')})")
            runs = [e["target"] for e in graph["edges"]
                    if e["source"] == entry["id"] and e["relation"] == "runs"]
            by_id = {n["id"]: n for n in graph["nodes"]}
            for component_id in runs:
                component = by_id[component_id]
                version = f" {component['version']}" if component.get("version") else ""
                lines.append(f"  runs {component['label']}{version}")
            for edge in graph["edges"]:
                if edge["source"] == entry["id"] and edge["relation"] == "has_finding":
                    finding = by_id[edge["target"]]
                    lines.append(
                        f"  [{finding.get('severity', '').upper()}] "
                        f"{finding['label']} ({finding.get('status')}, "
                        f"seen in {finding.get('scans', 1)} scan(s))")
    return "\n".join(lines)
