# Redhaven roadmap

## Phase 1 — MVP scaffold (this build)

- Scope/RoE enforcement, passive + approved-active modes, request budget
- Recon, Web/WordPress and Analyst agents; posture score; HTML/JSON reports
- SQLite engagement history; local lab target; Docker lab profile; tests + CI

## Phase 2 — Depth on the web/WordPress surface (in progress, v0.3.0)

- [x] Plugin/theme version fingerprinting with an evidence-linked
  vulnerable-version dataset (9 evidence-linked entries at v0.8.0;
  validate/merge refresh tooling via `redhaven dataset`)
- [x] Mixed-content, HSTS strength and security.txt checks
- [x] Re-scan diffing: fixed / new / regressed findings between engagements
- [x] TLS configuration grading (accepted versions probed per-version,
  cipher grading, honest “could not be tested” states) and
  redirect-chain analysis (downgrade/loop/length/cross-host/permanence)
- [x] Authenticated checks with owner-supplied test account (session cookie
  flags, role exposure, 2FA presence; credentials from environment only,
  never in scope files or reports; v1.0.0)
- [x] Scheduled monitoring with change alerts for site owners
  (watch config, baseline-silent, new-finding/score-drop rules,
  console + JSONL + webhook sinks; v0.5.0)

## Phase 3 — Agent platform (in progress, v0.7.0)

- [x] Objective-based orchestration with fresh context per objective
  (dependency graph, declared handoffs, failure isolation with honest
  incomplete-coverage flagging, selective `--objective` runs; v0.7.0)
- [x] Optional LLM provider (Ollama / OpenAI-compatible incl. LiteLLM)
  drafting a labelled AI executive summary from finished findings only,
  behind the deterministic checks; failure recorded, never fatal (v1.1.0)
- [x] Web workspace: dashboard, scan form, plan/findings/diff pages, JSON API
  (localhost operator console; live agent-activity streaming over SSE
  with replayable job pages, plus CLI `scan --live`; v0.6.0)
- [x] Knowledge graph of assets/findings (SQLite history; CLI summary/
  JSON/DOT export, workspace /graph + /api/graph; v0.9.0)
- [x] MCP server so coding agents can drive authorised engagements

## Phase 4 — Wider authorised surface (only with equivalent guardrails)

- Isolated sandbox network + tool runner with approval gates and full audit
- Additional specialists (cloud configuration, AD lab, reversing) against lab
  or explicitly authorised targets only
- Benchmark harness against public lab challenges with published results

## Product shape

Free open-source core; paid value in monitoring, history, alerts, verified-fix
re-scans and owner-friendly reporting — the time saved, not the findings
themselves.
