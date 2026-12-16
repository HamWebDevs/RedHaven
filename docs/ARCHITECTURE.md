# Redhaven architecture

## Design principles

1. **Authorisation is code, not a disclaimer.** The scope file is the rules of
   engagement. The HTTP client validates every URL — including redirect
   targets — against the allowlist before sending, enforces a request budget,
   and active probes need both scope permission and a per-run approval flag.
2. **Deterministic core, optional model.** Findings come from checks that can
   be unit-tested against a lab target. An LLM may later draft plans and
   write-ups; it never decides scope or executes anything.
3. **Evidence over claims.** Every finding carries the observation that
   produced it, a severity, a fix, and an audit trail of agent actions.
4. **Standard library first.** The MVP runs anywhere Python 3.10+ runs,
   including Termux, with zero installs. Heavy dependencies (LangGraph,
   Neo4j, BloodHound-style graph tooling) are phase-2 decisions, not defaults.

## Components

```
scope.json ──► Orchestrator ──► ReconAgent ───────┐
                    │           WebWordPressAgent ─┤─► AnalystAgent ─► HTML/JSON report
                    │                              │                 └► SQLite history
                    └─ SafeHttpClient (allowlist, budget, redirect guard)
```

- `scope.py` — rules of engagement: targets, authorisation, modes, expiry,
  request budget. Refuses unconfirmed or expired scopes.
- `http_client.py` — GET-only client; scope-checks initial URL and every
  redirect (recording the full chain, blocking out-of-scope hops without
  following them); caps response size; identifies itself in the User-Agent.
  Also holds the TLS version prober/grader and the redirect-chain analyser
  as pure, unit-testable functions. Budget: one unit per request, redirect
  hop and TLS handshake.
- `agents.py` — specialist agents writing observations, findings and audit
  events into the context they are given. Analyst dedupes, scores and
  prioritises.
- `orchestrator.py` — objective-based execution. An engagement is a
  dependency graph (`validate-scope` → `map-surface` →
  `assess-wordpress` → `analyse`); each objective runs with a fresh
  context and receives only its declared inputs, audit-logged as a
  handoff. Scope, the budget-enforcing client and the live-event
  sequence are shared guardrails, not working state. A failed objective
  skips its dependents, analysis still scores what collected, and the
  summary flags incomplete coverage. Selective runs
  (`scan --objective <id>`) pull in dependencies plus analysis.
- `report.py` — self-contained HTML (no external assets, works offline).
- `store.py` — SQLite engagement history for re-scan comparison.
- `llm.py` — provider configuration seam (disabled by default).

## Modes

- **Passive** (default): homepage + redirect chain, headers, cookies,
  DNS/TLS grading, robots/sitemap,
  WordPress fingerprint, REST namespaces, XML-RPC/readme/login presence.
  Non-destructive GETs only.
- **Active** (scope + `--approve-active`): additionally probes for exposed
  `.env`, `.git/HEAD`, wp-config backups, backup archives and REST user
  enumeration, with content-signature matching to avoid false positives from
  catch-all 200 responses.

## What is deliberately not in the MVP

Exploitation, credential attacks, persistence, C2, lateral movement and
evasion. Those belong to authorised professional engagements with far heavier
controls; Redhaven's niche is the owner-side web/WordPress attack surface,
verified fixes and re-scan proof. The roadmap revisits scope only with
equivalent guardrails (isolated sandbox network, approval gates, full audit).
