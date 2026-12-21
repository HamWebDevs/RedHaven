"""Self-contained HTML report rendering (no external assets)."""

from __future__ import annotations

import html

from .models import EngagementResult

SEVERITY_COLOURS = {
    "critical": "#b91c1c", "high": "#ea580c", "medium": "#d97706",
    "low": "#2563eb", "info": "#64748b",
}


def render_html(result: EngagementResult) -> str:
    counts = result.summary.get("counts", {})
    findings_html = "\n".join(_finding_html(f) for f in result.findings) or \
        "<p>No findings. That is a result, not a guarantee — re-scan after changes.</p>"
    observations_html = "\n".join(
        f"<tr><td>{html.escape(o.agent)}</td><td>{html.escape(o.label)}</td>"
        f"<td>{html.escape(o.value)}</td></tr>"
        for o in result.observations) or "<tr><td colspan='3'>None recorded.</td></tr>"
    plan_html = "\n".join(
        f"<li><strong>{html.escape(p.agent)}</strong> ({html.escape(p.mode)}): "
        f"{html.escape(p.objective)}</li>" for p in result.plan)
    objectives_html = "\n".join(
        f"<tr><td><code>{html.escape(o.id)}</code></td>"
        f"<td>{html.escape(o.agent)}</td>"
        f"<td>{html.escape(o.status)}"
        + (f"<br>{html.escape(o.error)}" if o.error else "") + "</td>"
        f"<td>{html.escape(', '.join(o.depends_on) or '—')}</td>"
        f"<td>{o.findings}</td><td>{o.observations}</td>"
        f"<td>{o.requests_used}</td></tr>"
        for o in result.objectives)
    objectives_section = f"""
  <h2>Objectives</h2>
  <p class="meta">Each objective ran with a fresh context, receiving only
  its declared inputs. A failed objective skips its dependents; analysis
  still scores whatever was collected.</p>
  <table><tr><th>Objective</th><th>Agent</th><th>Status</th>
  <th>After</th><th>Findings</th><th>Observations</th><th>Requests</th></tr>
  {objectives_html}</table>""" if result.objectives else ""
    next_steps_html = "\n".join(
        f"<li>{html.escape(step)}</li>" for step in result.summary.get("next_steps", []))
    llm = result.summary.get("llm_summary") or {}
    if llm.get("text"):
        paragraphs = "".join(
            f"<p>{html.escape(part)}</p>"
            for part in llm["text"].split("\n\n") if part.strip())
        llm_html = f"""
  <h2>Executive summary <span class="meta">(AI-drafted by
  {html.escape(str(llm.get('provider', '')))} /
  {html.escape(str(llm.get('model', '')))} from the findings below;
  verify against them)</span></h2>
  {paragraphs}"""
    elif llm.get("error"):
        llm_html = f"""
  <h2>Executive summary</h2>
  <p class="meta">AI summary unavailable: {html.escape(str(llm['error']))}</p>"""
    else:
        llm_html = ""
    diff = result.summary.get("diff_vs_previous")
    if diff:
        def _items(key: str) -> str:
            items = diff.get(key, [])
            return "".join(f"<li>{html.escape(i)}</li>" for i in items) or "<li>None</li>"
        diff_html = f"""
  <h2>Since the previous scan</h2>
  <p>Previous scan {html.escape(str(diff.get('previous_finished_at', '')))} ·
     score {diff.get('score_before')} → {diff.get('score_after')}
     ({diff.get('score_delta'):+d})</p>
  <h3>New findings</h3><ul>{_items('new_findings')}</ul>
  <h3>Fixed since last scan</h3><ul>{_items('fixed_findings')}</ul>
  <h3>Still present</h3><ul>{_items('persisting_findings')}</ul>"""
    else:
        diff_html = ""
    brain = result.summary.get("brain") or {}
    if brain.get("hypotheses") or brain.get("attack_paths"):
        hyp = "".join(
            f"<li><strong>{html.escape(h['title'])}</strong> "
            f"({h['confidence']:.0%} confidence) — "
            f"{html.escape(h['evidence'])}. Verify: "
            f"{html.escape(h['verify'])}.</li>"
            for h in brain.get("hypotheses", []))
        paths = "".join(
            f"<li><strong>{html.escape(p['name'])}</strong>"
            f"{' (complete chain)' if p['complete'] else ' (partial)'}"
            f" — {html.escape(p['advice'])}</li>"
            for p in brain.get("attack_paths", []))
        brain_html = f"""
  <h2>Local brain analysis <span class="meta">(built-in deterministic
  reasoning, no model; hypotheses until verified)</span></h2>
  <h3>Hypotheses</h3><ul>{hyp or '<li>None</li>'}</ul>
  <h3>Attack paths</h3><ul>{paths or '<li>None</li>'}</ul>"""
    else:
        brain_html = ""
    chain = result.summary.get("redirect_chain") or []
    if chain:
        hops = "".join(
            f"<tr><td>{hop.get('status')}</td>"
            f"<td>{html.escape(str(hop.get('from_url', '')))}</td>"
            f"<td>{html.escape(str(hop.get('to_url', '')))}</td></tr>"
            for hop in chain)
        chain_html = f"""
  <h2>Homepage redirect chain</h2>
  <table><tr><th>Status</th><th>From</th><th>To</th></tr>{hops}</table>"""
    elif "redirect_chain" in result.summary:
        chain_html = """
  <h2>Homepage redirect chain</h2>
  <p>No redirects — the homepage was served directly.</p>"""
    else:
        chain_html = ""
    tls = result.summary.get("tls") or {}
    if tls:
        version_rows = "".join(
            f"<tr><td>{html.escape(label)}</td>"
            f"<td>{html.escape(str(info.get('status', '')).replace('untestable', 'could not be tested').replace('_', ' '))}</td>"
            f"<td>{html.escape(str(info.get('detail', '')))}</td></tr>"
            for label, info in (tls.get("versions") or {}).items())
        tls_html = f"""
  <h2>TLS configuration</h2>
  <p>Grade (Redhaven rubric): <strong>{html.escape(str(tls.get('grade', 'unknown')))}</strong>
     · Protocol: {html.escape(str(tls.get('protocol') or '—'))}
     · Cipher: {html.escape(str(tls.get('cipher') or '—'))}
     · Certificate expires: {html.escape(str(tls.get('certificate_expires') or '—'))}</p>
  <table><tr><th>Version</th><th>Result</th><th>Detail</th></tr>{version_rows}</table>
  <p class="meta">“Could not be tested” means this client could not determine
  acceptance; it is not evidence the version is disabled.</p>"""
    else:
        tls_html = ""
    audit_html = "\n".join(
        f"<tr><td>{html.escape(a.at)}</td><td>{html.escape(a.agent)}</td>"
        f"<td>{html.escape(a.action)}</td><td>{html.escape(a.detail)}</td></tr>"
        for a in result.audit)

    return f"""<!DOCTYPE html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Redhaven report — {html.escape(result.target)}</title>
<style>
  body {{ font-family: Georgia, 'Times New Roman', serif; margin: 0; background: #f7f3ea; color: #17233b; }}
  main {{ max-width: 880px; margin: 0 auto; padding: 32px 20px 64px; }}
  h1 {{ font-size: 2rem; margin-bottom: 4px; }}
  h2 {{ border-top: 2px solid #17233b; padding-top: 18px; margin-top: 36px; }}
  .meta {{ color: #475569; }}
  .score {{ display: inline-block; background: #17233b; color: #f5c451; font-size: 1.6rem;
           padding: 10px 18px; border-radius: 6px; margin: 14px 0; }}
  .finding {{ background: #fffdf7; border: 1px solid #ddd3bd; border-left: 6px solid #64748b;
             padding: 14px 18px; margin: 12px 0; border-radius: 4px; }}
  .sev {{ color: #fff; padding: 2px 8px; border-radius: 3px; font-size: .8rem;
         text-transform: uppercase; letter-spacing: .05em; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .92rem; }}
  td, th {{ border-bottom: 1px solid #ddd3bd; padding: 7px 8px; text-align: left; vertical-align: top; }}
  code {{ background: #efe8d8; padding: 1px 5px; border-radius: 3px; }}
</style>
</head>
<body>
<main>
  <div style="background:linear-gradient(150deg,#0b1220 60%,#3d0a14);
       color:#f6f1e7;border-radius:10px;padding:28px 30px;margin-bottom:22px">
  <p style="letter-spacing:.28em;text-transform:uppercase;color:#e8b33d;
       font-size:.75rem;margin:0">Redhaven · Find. Fix. Prove.</p>
  <h1 style="margin:.2em 0">Engagement report</h1>
  <p style="color:#e9e2d0;margin:0">Fix today: {result.summary.get('urgency',{}).get('fix_today',0)}
   · Fix this week: {result.summary.get('urgency',{}).get('fix_this_week',0)}
   · Routine: {result.summary.get('urgency',{}).get('routine',0)}.
   Generate concrete fixes with
   <code>export --format fixpack</code>, apply, re-scan — the diff proves it.</p>
  </div>
  <p class="meta">{html.escape(result.engagement)}<br>
  Target: <code>{html.escape(result.target)}</code> · Mode: {html.escape(result.mode)}<br>
  {html.escape(result.started_at)} → {html.escape(result.finished_at)}</p>
  <div class="score">Posture score: {result.posture_score}/100</div>
  <p>Critical {counts.get('critical', 0)} · High {counts.get('high', 0)} ·
     Medium {counts.get('medium', 0)} · Low {counts.get('low', 0)} ·
     Info {counts.get('info', 0)} · Requests made {result.summary.get('requests_made', 0)}</p>
  {llm_html}

  <h2>Operation plan</h2>
  <ol>{plan_html}</ol>
  {objectives_section}

  <h2>Findings</h2>
  {findings_html}

  <h2>Prioritised next steps</h2>
  <ol>{next_steps_html}</ol>
  {diff_html}
  {brain_html}

  {chain_html}
  {tls_html}

  <h2>Observations</h2>
  <table><tr><th>Agent</th><th>Label</th><th>Value</th></tr>{observations_html}</table>

  <h2>Audit log</h2>
  <table><tr><th>Time (UTC)</th><th>Agent</th><th>Action</th><th>Detail</th></tr>{audit_html}</table>

  <p class="meta">Generated by Redhaven. Authorised testing only — see SECURITY.md.</p>
</main>
</body>
</html>
"""


def _finding_html(finding) -> str:  # noqa: ANN001
    colour = SEVERITY_COLOURS[finding.severity]
    reference = (f'<p>Reference: <a href="{html.escape(finding.reference)}">'
                 f'{html.escape(finding.reference)}</a></p>') if finding.reference else ""
    return f"""<article class="finding" style="border-left-color:{colour}">
  <h3><span class="sev" style="background:{colour}">{html.escape(finding.severity)}</span>
      {html.escape(finding.title)}</h3>
  <p><strong>Agent:</strong> {html.escape(finding.agent)} · <strong>ID:</strong> {html.escape(finding.id)}</p>
  <p><strong>Evidence:</strong> {html.escape(finding.evidence)}</p>
  <p><strong>Fix:</strong> {html.escape(finding.remediation)}</p>
  {reference}
</article>"""
