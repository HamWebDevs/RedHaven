"""Local web workspace.

Standard-library only. Binds to 127.0.0.1 by default and has no login, so
treat it as a local operator console: do not expose it to a network you do
not trust. Scan submissions are CSRF-token protected, and every scan still
goes through the same scope/authorisation enforcement as the CLI.
"""

from __future__ import annotations

import html
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__
from .diff import compare_results
from .orchestrator import Orchestrator
from .scope import Scope, ScopeError
from .store import EngagementStore

STYLE = """
:root { color-scheme: light dark; }
body { font-family: Georgia, 'Times New Roman', serif; margin: 0;
       background: #f7f3ea; color: #17233b; }
@media (prefers-color-scheme: dark) {
  body { background: #101827; color: #e8e2d4; }
  .card { background: #182238 !important; border-color: #33415e !important; }
  input, select { background: #101827; color: #e8e2d4; }
}
main { max-width: 920px; margin: 0 auto; padding: 28px 18px 64px; }
h1 { margin-bottom: 4px; } .meta { opacity: .75; }
.card { background: #fffdf7; border: 1px solid #ddd3bd; border-radius: 6px;
        padding: 16px 20px; margin: 14px 0; }
table { width: 100%; border-collapse: collapse; font-size: .95rem; }
td, th { border-bottom: 1px solid #ddd3bd55; padding: 8px; text-align: left;
         overflow-wrap: anywhere; vertical-align: top; }
@media (max-width: 560px) { .card { padding: 14px; }
  table { font-size: .88rem; } td, th { padding: 6px 4px; } }
.score { font-weight: bold; color: #b45309; }
a { color: #1d4ed8; } @media (prefers-color-scheme: dark) { a { color: #93c5fd; } }
label { display: block; margin: 14px 0 4px; font-weight: bold; }
input[type=text], select { width: 100%; padding: 10px; font-size: 1rem;
  border: 1px solid #999; border-radius: 4px; box-sizing: border-box; }
button, .btn { display: inline-block; background: #17233b; color: #f5c451;
  border: 0; padding: 11px 20px; border-radius: 5px; font-size: 1rem;
  cursor: pointer; text-decoration: none; margin-top: 16px; }
.error { border-left: 6px solid #b91c1c; }
.sev-critical { color: #b91c1c; font-weight: bold; } .sev-high { color: #ea580c; font-weight: bold; }
.sev-medium { color: #d97706; font-weight: bold; } .sev-low { color: #2563eb; }
"""


def _page(title: str, body: str) -> bytes:
    return f"""<!DOCTYPE html>
<html lang="en-GB"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} — Redhaven</title><style>{STYLE}</style></head>
<body><main>
<p class="meta"><a href="/">Redhaven workspace</a> · v{__version__} · local operator console</p>
{body}
</main></body></html>""".encode()


class ScanJob:
    """One background scan with a replayable live-event log for SSE."""

    def __init__(self, target: str, mode: str) -> None:
        self.target = target
        self.mode = mode
        self.events: list[dict] = []
        self.done = False
        self.engagement_id: int | None = None
        self.error = ""
        self.cond = threading.Condition()

    def publish(self, event: dict) -> None:
        with self.cond:
            self.events.append(event)
            self.cond.notify_all()

    def finish(self, engagement_id: int | None = None, error: str = "") -> None:
        with self.cond:
            self.done = True
            self.engagement_id = engagement_id
            self.error = error
            self.events.append({
                "kind": "error" if error else "done",
                "agent": "orchestrator",
                "message": error or f"Saved as engagement #{engagement_id}.",
                "engagement_id": engagement_id,
            })
            self.cond.notify_all()


def make_handler(db_path: str, csrf_token: str):
    jobs: dict[str, ScanJob] = {}
    jobs_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        server_version = f"Redhaven/{__version__}"

        def log_message(self, *args) -> None:
            pass

        # -- helpers -----------------------------------------------------
        def _send(self, status: int, body: bytes,
                  content_type: str = "text/html; charset=utf-8",
                  extra: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload) -> None:
            self._send(status, json.dumps(payload).encode(),
                       "application/json")

        def _store(self) -> EngagementStore:
            return EngagementStore(db_path)

        # -- routes ------------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/healthz":
                return self._json(200, {"ok": True, "version": __version__})
            if path == "/":
                return self._dashboard()
            if path == "/scan":
                return self._scan_form()
            if path == "/graph":
                return self._graph_page()
            if path == "/api/graph":
                from .graph import build_graph
                store = self._store()
                graph = build_graph(store.all_results())
                store.close()
                return self._json(200, graph)
            if path == "/api/engagements":
                store = self._store()
                rows = store.list(limit=50)
                store.close()
                return self._json(200, rows)
            if path.startswith("/api/engagements/"):
                return self._api_engagement(path.rsplit("/", 1)[-1])
            if path.startswith("/engagement/"):
                return self._engagement(path.rsplit("/", 1)[-1])
            if path.startswith("/job/") and path.endswith("/events"):
                return self._job_events(path.split("/")[2])
            if path.startswith("/job/"):
                return self._job_page(path.rsplit("/", 1)[-1])
            return self._send(404, _page("Not found", "<h1>Not found</h1>"))

        def do_POST(self) -> None:  # noqa: N802
            if urlparse(self.path).path not in {"/scan", "/scan/start"}:
                return self._send(404, _page("Not found", "<h1>Not found</h1>"))
            length = int(self.headers.get("Content-Length", 0))
            form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
            if not secrets.compare_digest(form.get("csrf", [""])[0], csrf_token):
                return self._send(403, _page(
                    "Forbidden",
                    "<div class='card error'><h1>CSRF check failed</h1>"
                    "<p>Reload the scan form and try again.</p></div>"))
            scope_path = form.get("scope_path", [""])[0].strip()
            target = form.get("target", [""])[0].strip()
            mode = form.get("mode", ["passive"])[0]
            approve = form.get("approve_active", [""])[0] == "yes"
            if urlparse(self.path).path == "/scan/start":
                return self._scan_start(scope_path, target, mode, approve)
            try:
                scope = Scope.load(scope_path)
                result = Orchestrator(scope).run(
                    target, mode=mode, approve_active=approve)
            except (ScopeError, FileNotFoundError, json.JSONDecodeError) as exc:
                return self._send(400, _page(
                    "Scan refused",
                    f"<div class='card error'><h1>Scan refused</h1>"
                    f"<p>{html.escape(str(exc))}</p>"
                    f"<p><a href='/scan'>Back to the scan form</a></p></div>"))
            store = self._store()
            previous = store.latest_for_target(target)
            if previous:
                result.summary["diff_vs_previous"] = compare_results(
                    previous, result.to_dict())
            engagement_id = store.save(result)
            store.close()
            return self._send(303, b"", extra={"Location": f"/engagement/{engagement_id}"})

        # -- live scan jobs ----------------------------------------------
        def _scan_start(self, scope_path, target, mode, approve) -> None:
            try:
                scope = Scope.load(scope_path)
                scope.require_target(target)
                scope.check_mode(mode, approve_active=approve)
            except (ScopeError, FileNotFoundError, json.JSONDecodeError) as exc:
                return self._send(400, _page(
                    "Scan refused",
                    f"<div class='card error'><h1>Scan refused</h1>"
                    f"<p>{html.escape(str(exc))}</p>"
                    f"<p><a href='/scan'>Back to the scan form</a></p></div>"))
            job = ScanJob(target, mode)
            job_id = secrets.token_hex(8)
            with jobs_lock:
                jobs[job_id] = job

            def work() -> None:
                try:
                    result = Orchestrator(scope).run(
                        target, mode=mode, approve_active=approve,
                        on_event=job.publish)
                    store = self._store()
                    previous = store.latest_for_target(target)
                    if previous:
                        result.summary["diff_vs_previous"] = compare_results(
                            previous, result.to_dict())
                    engagement_id = store.save(result)
                    store.close()
                    job.finish(engagement_id=engagement_id)
                except Exception as exc:  # surfaced to the operator, not hidden
                    job.finish(error=f"{type(exc).__name__}: {exc}")

            threading.Thread(target=work, daemon=True).start()
            return self._send(303, b"", extra={"Location": f"/job/{job_id}"})

        def _job_page(self, job_id: str) -> None:
            with jobs_lock:
                job = jobs.get(job_id)
            if not job:
                return self._send(404, _page("Not found", "<h1>Job not found</h1>"))
            body = f"""<h1>Live scan</h1>
<p class="meta">{html.escape(job.target)} · {html.escape(job.mode)} mode ·
agent activity streams below as it happens.</p>
<div class="card"><div id="log" aria-live="polite"></div>
<p id="status">Running…</p></div>
<script>
const log = document.getElementById('log');
const status = document.getElementById('status');
const source = new EventSource('/job/{job_id}/events');
source.onmessage = (msg) => {{
  const event = JSON.parse(msg.data);
  const row = document.createElement('p');
  row.textContent = '[' + event.agent + '] ' + event.message;
  if (event.kind === 'finding') row.className = 'sev-' + (event.severity || 'info');
  log.appendChild(row);
  if (event.kind === 'done') {{
    source.close();
    status.innerHTML = 'Complete. <a href="/engagement/' +
      event.engagement_id + '">View engagement #' + event.engagement_id + '</a>';
  }}
  if (event.kind === 'error') {{ source.close(); status.textContent = 'Failed.'; }}
}};
source.onerror = () => {{ status.textContent = 'Stream interrupted — reload to replay.'; }};
</script>"""
            self._send(200, _page("Live scan", body))

        def _job_events(self, job_id: str) -> None:
            with jobs_lock:
                job = jobs.get(job_id)
            if not job:
                return self._send(404, _page("Not found", "<h1>Job not found</h1>"))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            index = 0
            try:
                while True:
                    with job.cond:
                        while index >= len(job.events) and not job.done:
                            job.cond.wait(timeout=15)
                            if index >= len(job.events) and not job.done:
                                self.wfile.write(b": heartbeat\n\n")
                                self.wfile.flush()
                        batch = job.events[index:]
                        index = len(job.events)
                        finished = job.done and index >= len(job.events)
                    for event in batch:
                        payload = json.dumps(event).encode()
                        self.wfile.write(b"data: " + payload + b"\n\n")
                    self.wfile.flush()
                    if finished:
                        return
            except (BrokenPipeError, ConnectionResetError):
                return

        # -- pages -------------------------------------------------------
        def _graph_page(self) -> None:
            from .graph import build_graph
            store = self._store()
            graph = build_graph(store.all_results())
            store.close()
            stats = graph["stats"]
            by_id = {n["id"]: n for n in graph["nodes"]}
            sections = []
            for entry in graph["nodes"]:
                if entry["kind"] != "target":
                    continue
                rows = []
                for edge in graph["edges"]:
                    if edge["source"] != entry["id"]:
                        continue
                    other = by_id[edge["target"]]
                    if edge["relation"] == "runs":
                        version = (f" {html.escape(other['version'])}"
                                   if other.get("version") else "")
                        rows.append(f"<li>runs <strong>"
                                    f"{html.escape(other['label'])}</strong>"
                                    f"{version}</li>")
                    elif edge["relation"] == "has_finding":
                        rows.append(
                            f"<li class='sev-{html.escape(other.get('severity', 'info'))}'>"
                            f"[{html.escape(other.get('severity', '').upper())}] "
                            f"{html.escape(other['label'])} "
                            f"<span class='meta'>({html.escape(other.get('status', ''))}, "
                            f"seen in {other.get('scans', 1)} scan(s))</span></li>")
                sections.append(
                    f"<div class='card'><h2>{html.escape(entry['label'])}</h2>"
                    f"<p class='meta'>Score {entry.get('posture_score', '?')}/100 · "
                    f"last scan {html.escape(str(entry.get('last_scan', '?')))}</p>"
                    f"<ul>{''.join(rows) or '<li>No components or findings yet.</li>'}</ul></div>")
            body = f"""<h1>Knowledge graph</h1>
<p class="meta">{stats['targets']} target(s) · {stats['components']} component(s) ·
{stats['findings_current']} current finding(s) · {stats['findings_historical']} historical ·
{stats['cves']} CVE(s) · from {stats['engagements']} engagement(s).
Raw data: <a href="/api/graph">/api/graph</a></p>
{''.join(sections) or '<div class="card"><p>No engagements yet — run a scan first.</p></div>'}"""
            self._send(200, _page("Knowledge graph", body))

        def _dashboard(self) -> None:
            store = self._store()
            rows = store.list(limit=50)
            store.close()
            if rows:
                table_rows = "\n".join(
                    f"<tr><td><a href='/engagement/{r['id']}'>#{r['id']}</a></td>"
                    f"<td>{html.escape(str(r['target']))}</td>"
                    f"<td>{html.escape(str(r['mode']))}</td>"
                    f"<td class='score'>{r['posture_score']}/100</td>"
                    f"<td>{html.escape(str(r['finished_at']))}</td></tr>"
                    for r in rows)
                listing = (f"<div class='card'><table><tr><th>ID</th><th>Target</th>"
                           f"<th>Mode</th><th>Score</th><th>Finished (UTC)</th></tr>"
                           f"{table_rows}</table></div>")
            else:
                listing = ("<div class='card'><p>No engagements yet. "
                           "Run your first authorised scan.</p></div>")
            body = f"""<h1>Engagements</h1>
<p class="meta">Authorised web &amp; WordPress red-team agent. Every scan is
scope-checked before traffic is sent.</p>
{listing}
<a class="btn" href="/scan">New scan</a> <a class="btn" href="/graph">Knowledge graph</a>"""
            self._send(200, _page("Engagements", body))

        def _scan_form(self) -> None:
            body = f"""<h1>New scan</h1>
<div class="card">
<form method="post" action="/scan/start">
<input type="hidden" name="csrf" value="{csrf_token}">
<label for="scope_path">Scope file path</label>
<input type="text" id="scope_path" name="scope_path"
       placeholder="examples/scope.lab.json" required>
<label for="target">Target URL (must be allowlisted in the scope)</label>
<input type="text" id="target" name="target"
       placeholder="http://127.0.0.1:8765" required>
<label for="mode">Mode</label>
<select id="mode" name="mode">
  <option value="passive">Passive (default)</option>
  <option value="active">Active exposure probes</option>
</select>
<label><input type="checkbox" name="approve_active" value="yes">
 I approve active probes for this run (required for active mode)</label>
<button type="submit">Run scan</button>
</form>
<p class="meta">Only test systems you own or have explicit written
permission to test. The scope file must confirm that authorisation.</p>
</div>"""
            self._send(200, _page("New scan", body))

        def _engagement(self, raw_id: str) -> None:
            store = self._store()
            data = store.get(int(raw_id)) if raw_id.isdigit() else None
            store.close()
            if not data:
                return self._send(404, _page("Not found", "<h1>Engagement not found</h1>"))
            findings = "\n".join(
                f"<tr><td class='sev-{html.escape(f['severity'])}'>"
                f"{html.escape(f['severity'].upper())}</td>"
                f"<td><strong>{html.escape(f['title'])}</strong><br>"
                f"{html.escape(f['evidence'])}<br><em>Fix:</em> "
                f"{html.escape(f['remediation'])}</td></tr>"
                for f in data.get("findings", [])) or \
                "<tr><td colspan='2'>No findings.</td></tr>"
            plan = "\n".join(
                f"<li><strong>{html.escape(p['agent'])}</strong> "
                f"({html.escape(p['mode'])}): {html.escape(p['objective'])}</li>"
                for p in data.get("plan", []))
            objectives = "\n".join(
                f"<tr><td><code>{html.escape(o.get('id', ''))}</code></td>"
                f"<td>{html.escape(o.get('agent', ''))}</td>"
                f"<td>{html.escape(o.get('status', ''))}"
                + (f"<br>{html.escape(o['error'])}" if o.get("error") else "")
                + f"</td><td>{o.get('findings', 0)}</td>"
                f"<td>{o.get('requests_used', 0)}</td></tr>"
                for o in data.get("objectives", []))
            objectives_html = (
                "<div class='card'><h2>Objectives</h2><table>"
                "<tr><th>Objective</th><th>Agent</th><th>Status</th>"
                "<th>Findings</th><th>Requests</th></tr>"
                f"{objectives}</table></div>") if objectives else ""
            diff = data.get("summary", {}).get("diff_vs_previous")
            diff_html = ""
            if diff:
                diff_html = (
                    f"<div class='card'><h2>Since the previous scan</h2>"
                    f"<p>Score {diff.get('score_before')} → {diff.get('score_after')} · "
                    f"new {len(diff.get('new_findings', []))} · "
                    f"fixed {len(diff.get('fixed_findings', []))} · "
                    f"still present {len(diff.get('persisting_findings', []))}</p>"
                    + (f"<p>{html.escape(diff['mode_note'])}</p>"
                       if diff.get("mode_note") else "")
                    + "</div>")
            brain = data.get("summary", {}).get("brain") or {}
            brain_html = ""
            if brain.get("hypotheses") or brain.get("attack_paths"):
                hyp = "".join(
                    f"<li><strong>{html.escape(h.get('title', ''))}</strong> "
                    f"({h.get('confidence', 0):.0%} confidence) — "
                    f"{html.escape(h.get('evidence', ''))}. Verify: "
                    f"{html.escape(h.get('verify', ''))}.</li>"
                    for h in brain.get("hypotheses", []))
                paths = "".join(
                    f"<li><strong>{html.escape(p.get('name', ''))}</strong>"
                    f"{' (complete chain)' if p.get('complete') else ' (partial)'}"
                    f" — {html.escape(p.get('advice', ''))}</li>"
                    for p in brain.get("attack_paths", []))
                ranked = "".join(
                    f"<li>{html.escape(r.get('title', ''))} "
                    f"({html.escape(r.get('severity', ''))}, "
                    f"risk {r.get('risk_score', '')})</li>"
                    for r in brain.get("risk_ranking", [])[:5])
                brain_html = (
                    "<div class='card'><h2>Local brain analysis</h2>"
                    "<p class='meta'>Built-in deterministic reasoning, "
                    "no model; hypotheses until verified.</p>"
                    f"<h3>Hypotheses</h3><ul>{hyp or '<li>None</li>'}</ul>"
                    f"<h3>Attack paths</h3><ul>{paths or '<li>None</li>'}</ul>"
                    + (f"<h3>Top risks</h3><ol>{ranked}</ol>"
                       if ranked else "")
                    + "</div>")
            body = f"""<h1>Engagement #{html.escape(raw_id)}</h1>
<p class="meta">{html.escape(data.get('engagement', ''))} ·
{html.escape(data.get('target', ''))} · {html.escape(data.get('mode', ''))} mode ·
{html.escape(data.get('finished_at', ''))}</p>
<div class="card"><p class="score" style="font-size:1.5rem">
Posture score: {data.get('posture_score')}/100</p></div>
{diff_html}
<div class="card"><h2>Operation plan</h2><ol>{plan}</ol></div>
{objectives_html}
{brain_html}
<div class="card"><h2>Findings</h2><table>{findings}</table></div>
<p><a href="/api/engagements/{html.escape(raw_id)}">Raw JSON</a> ·
<a href="/">All engagements</a></p>"""
            self._send(200, _page(f"Engagement #{raw_id}", body))

        def _api_engagement(self, raw_id: str) -> None:
            store = self._store()
            data = store.get(int(raw_id)) if raw_id.isdigit() else None
            store.close()
            if not data:
                return self._json(404, {"error": "engagement not found"})
            return self._json(200, data)

    return Handler


def serve(db_path: str = "redhaven.db", host: str = "127.0.0.1",
          port: int = 8766) -> ThreadingHTTPServer:
    """Create (but do not start) the workspace server. Caller serve_forever()s."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True) \
        if str(Path(db_path).parent) not in {"", "."} else None
    token = secrets.token_hex(16)
    return ThreadingHTTPServer((host, port), make_handler(db_path, token))
