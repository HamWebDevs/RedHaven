"""CI gate, report validation and Markdown summary (v2.5.0).

SARIF (v2.4.0) puts findings into code scanning; this closes the CI
loop around it:

- ``validate_report`` — a report that cannot be trusted cannot gate a
  build, so shape problems are named before any verdict.
- ``evaluate_gate`` — pass/fail with reasons: severity ceiling, minimum
  posture score, and (against a baseline report) no new findings and
  no score drop beyond an allowance. Incomplete coverage never passes
  silently: a scan that did not finish is not a clean scan.
- ``render_markdown_summary`` — a PR-comment-ready summary grouped by
  the same urgency tiers as the HTML report. Suppressed (accepted-risk)
  findings stay visible, never hidden.
"""

from __future__ import annotations

from .diff import compare_results
from .models import SEVERITY_ORDER

URGENCY = {"critical": "Fix today", "high": "Fix today",
           "medium": "Fix this week", "low": "Routine", "info": "Routine"}
TIERS = ["Fix today", "Fix this week", "Routine"]


def validate_report(data) -> list[str]:
    """Return shape problems with a report dict; empty means usable."""
    if not isinstance(data, dict):
        return ["report is not a JSON object"]
    problems = []
    for field in ("engagement", "target", "mode"):
        if not isinstance(data.get(field), str) or not data[field]:
            problems.append(f"missing or empty '{field}'")
    score = data.get("posture_score")
    if isinstance(score, bool) or not isinstance(score, int) \
            or not 0 <= score <= 100:
        problems.append("'posture_score' must be an integer 0-100")
    findings = data.get("findings")
    if not isinstance(findings, list):
        problems.append("'findings' must be a list")
        findings = []
    for i, finding in enumerate(findings):
        if not isinstance(finding, dict):
            problems.append(f"findings[{i}] is not an object")
            continue
        for field in ("title", "agent", "target", "evidence",
                      "remediation"):
            if not isinstance(finding.get(field), str) \
                    or not finding[field]:
                problems.append(f"findings[{i}] missing '{field}'")
        if str(finding.get("severity", "")).lower() not in SEVERITY_ORDER:
            problems.append(
                f"findings[{i}] has unknown severity "
                f"{finding.get('severity')!r}")
    if "summary" in data and not isinstance(data["summary"], dict):
        problems.append("'summary' must be an object")
    return problems


def severity_counts(data: dict) -> dict:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in data.get("findings", []):
        sev = str(finding.get("severity", "")).lower()
        if sev in counts:
            counts[sev] += 1
    return counts


def evaluate_gate(data: dict, fail_on: str = "high",
                  min_score: int | None = None,
                  baseline: dict | None = None,
                  max_score_drop: int = 0,
                  allow_incomplete: bool = False) -> dict:
    """Verdict for CI. Returns {passed, reasons, counts, score}."""
    if fail_on not in SEVERITY_ORDER:
        raise ValueError(f"unknown severity: {fail_on}")
    reasons = []
    counts = severity_counts(data)
    ceiling = SEVERITY_ORDER[fail_on]
    blocking = [f for f in data.get("findings", [])
                if SEVERITY_ORDER.get(
                    str(f.get("severity", "")).lower(), 99) <= ceiling]
    if blocking:
        reasons.append(
            f"{len(blocking)} finding(s) at or above '{fail_on}': "
            + "; ".join(f"[{f['severity'].upper()}] {f['title']}"
                        for f in blocking[:5])
            + ("; …" if len(blocking) > 5 else ""))
    score = data.get("posture_score")
    if min_score is not None and isinstance(score, int) \
            and score < min_score:
        reasons.append(f"posture score {score}/100 is below the "
                       f"minimum {min_score}/100")
    summary = data.get("summary") or {}
    if summary.get("incomplete") and not allow_incomplete:
        reasons.append("coverage was incomplete — a scan that did not "
                       "finish cannot pass the gate "
                       "(--allow-incomplete overrides)")
    diff = None
    if baseline is not None:
        diff = compare_results(baseline, data)
        if diff["new_findings"]:
            reasons.append(
                f"{len(diff['new_findings'])} new finding(s) since "
                "baseline: " + "; ".join(diff["new_findings"][:5])
                + ("; …" if len(diff["new_findings"]) > 5 else ""))
        delta = diff.get("score_delta")
        if isinstance(delta, int) and delta < -abs(max_score_drop):
            reasons.append(
                f"posture score dropped {-delta} point(s) since "
                f"baseline (allowance {abs(max_score_drop)})")
        if diff.get("mode_note"):
            reasons.append("baseline comparison is unreliable: "
                           + diff["mode_note"])
    return {"passed": not reasons, "reasons": reasons,
            "counts": counts, "score": score, "diff": diff}


def _escape(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown_summary(data: dict) -> str:
    """PR-comment-ready Markdown: score, tiers, fixes, suppressions."""
    counts = severity_counts(data)
    summary = data.get("summary") or {}
    lines = [
        f"## Redhaven — {_escape(data.get('target', 'target'))}",
        "",
        f"**Posture score: {data.get('posture_score', '?')}/100** · "
        + " · ".join(f"{sev} {counts[sev]}" for sev in SEVERITY_ORDER),
    ]
    if summary.get("incomplete"):
        lines += ["", "> ⚠️ Coverage was incomplete — this is not a "
                      "clean bill of health."]
    findings = sorted(
        data.get("findings", []),
        key=lambda f: SEVERITY_ORDER.get(
            str(f.get("severity", "")).lower(), 99))
    if not findings:
        lines += ["", "No findings. Re-scan after changes to prove it "
                      "stays that way."]
    for tier in TIERS:
        in_tier = [f for f in findings
                   if URGENCY.get(str(f.get("severity", "")).lower())
                   == tier]
        if not in_tier:
            continue
        lines += ["", f"### {tier} ({len(in_tier)})", ""]
        for f in in_tier:
            lines.append(
                f"- **[{str(f.get('severity', '?')).upper()}] "
                f"{_escape(f.get('title', ''))}** — "
                f"{_escape(f.get('remediation', ''))}")
    suppressed = summary.get("suppressed") or []
    if suppressed:
        lines += ["", f"### Accepted risks ({len(suppressed)})", ""]
        for item in suppressed:
            lines.append(
                f"- {_escape(item.get('title', ''))} — "
                f"{_escape(item.get('reason', ''))} "
                f"(expires {_escape(item.get('expires', '?'))})")
    lines += ["", "_Find. Fix. Prove. — apply a fix, re-scan, and the "
                  "diff proves it._", ""]
    return "\n".join(lines)


def evidence_quality(data: dict) -> dict:
    """Anti-slop score: bounty programmes now reject AI junk reports.

    Every finding should carry concrete evidence and a fix. Returns
    {score 0-100, weak: [titles]} — a report below 70 is not ready
    to submit anywhere.
    """
    findings = data.get("findings", [])
    if not findings:
        return {"score": 100, "weak": []}
    weak, points = [], 0
    for f in findings:
        ev = str(f.get("evidence", ""))
        fix = str(f.get("remediation", ""))
        score = 0
        if len(ev) >= 30:
            score += 50
        elif ev:
            score += 20
        if len(fix) >= 25:
            score += 50
        elif fix:
            score += 20
        points += score
        if score < 70:
            weak.append(f.get("title", "?"))
    return {"score": points // len(findings), "weak": weak}
