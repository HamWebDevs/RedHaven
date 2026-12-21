# Redhaven build checklist

## MVP scaffold

- [x] Scope file with authorisation confirmation, allowlist, modes, expiry, request budget
- [x] Redirect-to-out-of-scope blocking and request-budget enforcement
- [x] Orchestrator with operation plan
- [x] Recon agent (DNS, TLS, headers, cookies, robots/sitemap)
- [x] Web/WordPress agent (fingerprint, REST, XML-RPC, readme, login)
- [x] Active exposure probes behind scope + per-run approval
- [x] Analyst agent (dedupe, posture score, prioritised fixes)
- [x] HTML + JSON reports, audit log, SQLite history
- [x] Local lab target and Docker lab profile
- [x] Unit/integration tests and CI workflow
- [x] README, SECURITY, architecture and roadmap docs

## Next

- [x] Create the GitHub repo (Anthony created private HamWebDevs/RedHaven on 2026-12-16)
- [x] Phase 2 batch: plugin/theme fingerprinting, vulnerable-version dataset, re-scan diffing, mixed-content/HSTS/security.txt checks (v0.2.0, 21 tests)
- [x] Phase 2 batch: TLS configuration grading + redirect-chain analysis (v0.3.0, 37 tests)
- [ ] Initial push to HamWebDevs/RedHaven (private) — README landed 2026-12-16 (commit 13fbd7b) via the contents API; snapshot push fails 403 on git-tree creation, so the remaining 34 files need file-by-file upload or a web upload of the zip contents
- [ ] Run the lab demo on Anthony's Windows laptop and eyeball the report
- [x] Grow/refresh the vulnerable-version dataset (9 entries, validate/merge
  tooling; v0.8.0, 64 tests) — keep refreshing as advisories land
- [x] Knowledge graph of assets/findings (v0.9.0, 69 tests)
- [x] Authenticated checks with an owner-supplied test account
  (env-only credentials, never recorded; v1.0.0, 72 tests)
- [x] Optional LLM executive summary (Ollama / OpenAI-compatible,
  AI-drafted label, findings unchanged; v1.1.0, 77 tests)
- [x] Pushed to GitHub HamWebDevs/RedHaven (46 files; ci.yml blocked by
  the app's missing workflows permission — add via web or grant it)
- [x] Bug-bounty pack: program scope generator, out-of-scope exclusions,
  rate limiting, identifying headers, crt.sh subdomain discovery filtered
  through scope, HackerOne/CSV draft exports (v1.2.0, 85 tests)
- [x] Old-device profile: --low-resource, Termux instructions (v1.2.0)
- [x] Surface mining (links/params/forms/scripts/API paths, password-form
  findings) + active CORS reflection and HTTP methods checks; score
  floor of 10 (v1.3.0, 89 tests)
- [x] Built-in local brain + autonomous agent objective: hypotheses with
  confidence, attack-path chaining, risk ranking, safe verification
  probes (open redirect, reflected marker, host header), offline
  `brain` command (v1.4.0, 94 tests)
- [x] Deeper verification (DB error disclosure, path traversal,
  X-Forwarded-Host) + safe proof packs per finding (v1.5.0, 98 tests)
- [x] Campaign mode: multi-target sweep, shared weaknesses,
  weakest target, wildcards never auto-expanded (v1.6.0, 100 tests)
- [x] TLS false-positive fix from first real-site test: direct-socket
  failure with healthy HTTPS homepage is inconclusive, not high
  (v1.6.1, 101 tests)
- [x] SSRF verification via operator-owned callback listener
  (local or REDHAVEN_CALLBACK_BASE; no-hit = inconclusive)
  (v1.7.0, 104 tests)
- [x] Two-account IDOR/BOLA check (REDHAVEN_TEST_USER2/PASSWORD2,
  cross-account private-profile read) (v1.8.0, 105 tests)
- [x] Workspace engagement page: brain hypotheses, attack paths,
  top risks; phone-width table wrapping (v1.9.0, 105 tests)
- [x] v2.0.0 rework: Find/Fix/Prove positioning, fix packs with
  verify-by-rescan, JS secrets/supply-chain scan, subdomain
  takeover checks, public landing page docs/index.html
  (113 tests)
- [x] Check template engine (GET-only, local-path, scope-enforced;
  7 built-ins, custom JSON dirs) (v2.1.0, 115 tests)
- [x] GraphQL introspection + OpenAPI schema discovery (v2.2.0, 116 tests)
- [x] Urgency tiers, report hero redesign, MCP templates/fixpack tools (v2.3.0, 117 tests)
- [x] SARIF export, expiring accepted-risk suppressions, doctor (v2.4.0, 119 tests)
- [x] CI gate (severity/min-score/baseline, incomplete coverage never passes), report validation, Markdown PR summary (v2.5.0, 130 tests)
- [x] Scheduled monitoring with change alerts (v0.5.0, 52 tests)
- [x] Web workspace (dashboard, scan form, JSON API) and MCP server (v0.4.0, 44 tests)
- [x] Live agent-activity streaming in the workspace (v0.6.0, 55 tests)
- [x] Objective-based orchestration with fresh context per objective (v0.7.0, 59 tests)
- [ ] Name/domain/trademark check before any public launch
- [x] Skill/MCP scanner, SSTI + CRLF probes, evidence-quality score (v2.6.0, 132 tests)
- [x] White-box source scan, JWT audit, AI-surface discovery (v2.7.0, 133 tests)
- [x] CycloneDX SBOM, cache-poisoning probe, prototype-pollution checks (v2.8.0, 134 tests)
- [x] CSP depth, cookie prefixes, cache rules, OIDC discovery audit (v2.9.0)
- [x] SPF/DMARC email-auth posture + DNS fix records (v3.0.0, 148 tests)
