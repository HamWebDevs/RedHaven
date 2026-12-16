"""Safe proof packs: submission-ready evidence bundles per finding.

Each pack states what was observed, how to reproduce it with a
harmless request, the conservative impact, the fix, and how to
re-test. Proof means evidence, not exploitation: nothing here
extracts data, runs payloads or takes anything over.
"""

from __future__ import annotations

import re
from pathlib import Path

from .brain import risk_ranking

IMPACT_BY_KEYWORD = [
    ("file upload", "Unauthenticated file upload can lead to remote "
                    "code execution on the server."),
    (".env", "Leaked environment secrets (database credentials, API "
             "keys) can compromise the site and connected services."),
    ("cors reflects", "A hostile website may read authenticated "
                      "responses in a victim's browser."),
    ("open redirect", "Trusted-domain redirects enable convincing "
                      "phishing and can bypass redirect allowlists."),
    ("database error", "Error disclosure suggests unsanitised input "
                       "reaching a database query; treat as a "
                       "potential injection point until reviewed."),
    ("path traversal", "Files outside the web root may be readable, "
                       "including configuration and credentials."),
    ("enumerable", "Known usernames focus password-guessing and "
                   "phishing on real accounts."),
    ("password form", "Credentials may be intercepted or sent to an "
                      "unintended host."),
    ("host header", "Forged hosts can poison caches and "
                    "password-reset links."),
    ("xml-rpc", "XML-RPC is a common brute-force and pingback-abuse "
                "vector."),
]


def _slug(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60]


def _impact(finding) -> str:
    title = finding.title.lower()
    for keyword, impact in IMPACT_BY_KEYWORD:
        if keyword in title:
            return impact
    return ("Assessed from the evidence below only. Confirm "
            "real-world impact before submitting or prioritising.")


def proof_markdown(result, finding, risk_score: int | None = None) -> str:
    lines = [
        f"# [{finding.severity.upper()}] {finding.title}",
        "",
        f"- Engagement: {result.engagement}",
        f"- Target: {result.target}",
        f"- Found by: {finding.agent}",
    ]
    if risk_score is not None:
        lines.append(f"- Local-brain risk score: {risk_score}")
    if getattr(finding, "reference", ""):
        lines.append(f"- Reference: {finding.reference}")
    lines += [
        "",
        "## Evidence (observed, not exploited)",
        "",
        finding.evidence,
        "",
        "## Reproduce safely",
        "",
        f"1. Using an account/session you are authorised to use, "
        f"request the affected URL on {result.target}.",
        "2. Repeat the harmless probe described in the evidence "
        "(marker, quote, forged header or version check).",
        "3. Observe the same response signature. Do not extract "
        "data, upload files or attempt takeover.",
        "",
        "## Impact",
        "",
        _impact(finding),
        "",
        "## Fix",
        "",
        finding.remediation or "See vendor guidance.",
        "",
        "## Re-test",
        "",
        "```bash",
        "python3 -m redhaven scan <scope.json> "
        f"--target {result.target} --mode active --approve-active",
        "```",
        "",
        "Confirm this finding no longer appears, then check the "
        "diff section against the previous scan.",
        "",
    ]
    return "\n".join(lines)


def write_proof_pack(result, out_dir: str | Path) -> list[Path]:
    """Write index.md plus one proof file per finding. Returns paths."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    risks = {r["title"]: r["risk_score"] for r in risk_ranking(result.findings)}
    written: list[Path] = []
    index = [f"# Proof pack — {result.engagement}", "",
             f"Target: {result.target} · Posture score: "
             f"{result.posture_score}/100", "",
             "Evidence bundles, worst first. Verify before submitting; "
             "proof means observed evidence, not exploitation.", ""]
    ordered = sorted(result.findings,
                     key=lambda f: -risks.get(f.title, 0))
    for i, finding in enumerate(ordered, 1):
        name = f"{i:02d}-{finding.severity}-{_slug(finding.title)}.md"
        path = out / name
        path.write_text(
            proof_markdown(result, finding, risks.get(finding.title)),
            encoding="utf-8")
        written.append(path)
        index.append(f"- [{finding.severity.upper()}] "
                     f"[{finding.title}]({name})")
    index_path = out / "index.md"
    index_path.write_text("\n".join(index) + "\n", encoding="utf-8")
    return [index_path, *written]
