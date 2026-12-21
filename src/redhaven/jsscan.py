"""JavaScript bundle secrets + supply-chain checks (passive).

Fetches the site's own scripts (same host, capped) and looks for
leaked credentials with gitleaks-style patterns. Matches are always
redacted — a report must never become the leak. Also flags external
scripts without Subresource Integrity and known-old libraries.
"""

from __future__ import annotations

import re

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Stripe live secret key", re.compile(r"sk_live_[0-9a-zA-Z]{16,}")),
    ("GitHub token", re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}")),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("Private key block",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Generic API secret assignment",
     re.compile(r"(?i)(?:api[_-]?secret|client[_-]?secret|"
                r"private[_-]?key)\s*[:=]\s*['\"][0-9A-Za-z_\-]{16,}['\"]")),
]

OLD_LIBRARIES = [
    ("jQuery", re.compile(r"jquery[-/.]([0-9]+\.[0-9]+\.[0-9]+)", re.I),
     (3, 5, 0), "jQuery before 3.5.0 has known XSS flaws (CVE-2020-11022/11023)."),
    ("AngularJS", re.compile(r"angular(?:\.min)?\.js|angularjs[/-]([0-9.]+)", re.I),
     None, "AngularJS is end-of-life (since Dec 2021) and unpatched."),
]


def redact(match: str) -> str:
    return match[:4] + "…" + f"({len(match)} chars, redacted)"


def scan_js(url: str, body: str) -> list[dict]:
    """Findings as dicts: title/severity/evidence/remediation."""
    out = []
    for label, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(body):
            out.append({
                "title": f"Leaked secret in JavaScript: {label}",
                "severity": "critical",
                "evidence": f"{label} pattern in {url}: "
                            f"{redact(m.group(0))}. Anything in browser "
                            "JS is public to every visitor.",
                "remediation": "Revoke/rotate the credential now and "
                               "move it server-side."})
            break  # one per pattern per file
    for name, pattern, fixed, note in OLD_LIBRARIES:
        m = pattern.search(url) or pattern.search(body[:2000])
        if not m:
            continue
        version = m.group(1) if m.groups() and m.group(1) else ""
        if fixed and version:
            try:
                parts = tuple(int(x) for x in version.split("."))
            except ValueError:
                continue
            if parts >= fixed:
                continue
        out.append({
            "title": f"Outdated JavaScript library: {name}"
                     + (f" {version}" if version else ""),
            "severity": "medium",
            "evidence": f"{name} {version} loaded from {url}. {note}",
            "remediation": f"Update {name} to a supported release."})
    return out
