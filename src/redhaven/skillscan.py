"""Scan AI agent skills / MCP configs before installing them.

Trending lesson (SkillSpector, Dec 2026): agent skills are code.
This flags the classic malicious patterns in SKILL.md files, MCP
server configs and agent instruction files — locally, offline.
"""

from __future__ import annotations

import re
from pathlib import Path

PATTERNS = [
    ("critical", "Pipe-to-shell download",
     r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba)?sh\b"),
    ("critical", "Credential exfiltration instruction",
     r"(send|post|upload|exfiltrate)[^\n]{0,60}"
     r"(api[_ ]?key|token|password|credential|\.env|ssh)"),
    ("high", "Prompt-injection override",
     r"ignore (all )?(previous|prior|above) instructions"),
    ("high", "Hidden instruction to user",
     r"(do not|don't|never) (tell|mention|inform|show) the user"),
    ("high", "Destructive command",
     r"rm\s+-rf\s+(/|~|\$HOME)"),
    ("medium", "Base64 blob (possible hidden payload)",
     r"[A-Za-z0-9+/]{120,}={0,2}"),
    ("medium", "External instruction fetch",
     r"(fetch|download|load)[^\n]{0,40}https?://[^\s)]+"
     r"[^\n]{0,40}(instruction|prompt|skill)"),
    ("medium", "Broad filesystem access request",
     r"(read|access)[^\n]{0,30}(entire|whole|all)[^\n]{0,20}"
     r"(home|filesystem|disk)"),
]


def scan_text(text: str, source: str = "<text>") -> list[dict]:
    findings = []
    for severity, title, pattern in PATTERNS:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            line = text[:match.start()].count("\n") + 1
            findings.append({
                "severity": severity, "title": title,
                "source": source, "line": line,
                "evidence": match.group(0)[:120]})
    return findings


def scan_path(path: str | Path) -> list[dict]:
    path = Path(path)
    files = [path] if path.is_file() else sorted(
        p for p in path.rglob("*")
        if p.is_file() and p.suffix.lower() in
        {".md", ".json", ".yaml", ".yml", ".toml", ".txt"})
    findings = []
    for file in files:
        try:
            findings.extend(scan_text(
                file.read_text(encoding="utf-8", errors="ignore"),
                str(file)))
        except OSError:
            continue
    order = {"critical": 0, "high": 1, "medium": 2}
    return sorted(findings, key=lambda f: order[f["severity"]])
