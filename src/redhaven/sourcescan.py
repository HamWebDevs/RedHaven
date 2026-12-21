"""White-box-lite source scan (the Shannon lesson, offline).

Point it at your own codebase: flags dangerous sinks and hardcoded
secrets in PHP/JS/Python with file:line, before they ship.
"""

from __future__ import annotations

import re
from pathlib import Path

from .jsscan import scan_js

SINKS = [
    ("high", "eval() on possible user input",
     r"\beval\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)"),
    ("high", "Shell command with user input",
     r"\b(shell_exec|passthru|system|exec|popen)\s*\([^)]*\$_(GET|POST|REQUEST)"),
    ("high", "Unserialize of user input",
     r"\bunserialize\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)"),
    ("medium", "SQL built by string concatenation",
     r"(\"SELECT[^\"]*\"\s*\.\s*\$|'SELECT[^']*'\s*\.\s*\$|"
     r"f\"SELECT[^\"]*\{|\"SELECT[^\"]*\"\s*\+)"),
    ("medium", "Dangerous JS sink (innerHTML assignment)",
     r"\.innerHTML\s*=\s*[^\"'`\s]"),
    ("medium", "Python shell=True",
     r"subprocess\.[a-z]+\([^)]*shell\s*=\s*True"),
    ("medium", "Unsafe YAML load",
     r"yaml\.load\s*\((?![^)]*SafeLoader)"),
    ("medium", "Prototype pollution surface (unsafe merge/assign)",
     r"\b(merge|extend|assign|defaultsDeep)\s*\([^)]*(req\.|request|body|query|params)"),
    ("medium", "Object spread of user input",
     r"\.\.\.(req\.(body|query|params)|request\.(json|form|args))"),
    ("low", "Debug output left in code",
     r"\b(var_dump|print_r)\s*\(|console\.log\s*\([^)]*(token|password|secret)"),
]
EXTS = {".php", ".js", ".ts", ".py", ".jsx", ".tsx"}


def scan_source(path: str | Path) -> list[dict]:
    path = Path(path)
    files = [path] if path.is_file() else sorted(
        p for p in path.rglob("*")
        if p.is_file() and p.suffix.lower() in EXTS
        and "node_modules" not in p.parts)
    findings = []
    for file in files:
        try:
            text = file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for severity, title, pattern in SINKS:
            for m in re.finditer(pattern, text, re.IGNORECASE):
                findings.append({
                    "severity": severity, "title": title,
                    "source": str(file),
                    "line": text[:m.start()].count("\n") + 1,
                    "evidence": m.group(0)[:100]})
        for f in scan_js(str(file), text):
            findings.append({
                "severity": f["severity"], "title": f["title"],
                "source": str(file), "line": 0,
                "evidence": f["evidence"][:100]})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(findings, key=lambda f: order.get(f["severity"], 9))
