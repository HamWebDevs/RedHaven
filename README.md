# Redhaven — Find. Fix. Prove.

**The authorised web & WordPress security agent that closes the loop — v3.0.0.**

Every scanner gives you a list of problems. Redhaven gives you the actual
fix — server config, WordPress snippet, the file to publish — then re-scans
to **prove** it worked. A fix only counts as verified when the finding
disappears from the diff.

- **Find** — specialist agents + a built-in local brain verify weaknesses
  safely (SSRF proof lands on a callback *you* own; secrets are redacted).
- **Fix** — `export --format fixpack` writes a concrete fix per finding.
- **Prove** — re-scan diff stamps each fix verified or still present.

Python standard library only: no Docker stack, no model download, no API
key. Runs on old hardware and in Termux. Landing page: `docs/index.html`
(GitHub Pages-ready).

One rule: **nothing is touched unless it is allowlisted in a scope file
with confirmed authorisation.** Active probes need explicit approval per
run. No exploitation — no payloads, shells, credential attacks, persistence
or data extraction, even on your own sites.

> Only test systems you own or have explicit written permission to test.
> Unauthorised access to computer systems is illegal. See [SECURITY.md](SECURITY.md).

## CI gate, Markdown summary, report validation (v2.5.0)

SARIF puts findings into code scanning; the gate decides whether a
build may ship with them:

    python3 -m redhaven gate report.json --fail-on high --min-score 70
    python3 -m redhaven gate report.json --baseline last-good.json
    python3 -m redhaven validate-report report.json
    python3 -m redhaven export report.json --format markdown

- `gate` exits 1 with named reasons: findings at/above the severity
  ceiling, score below the minimum, new findings or a score drop
  beyond allowance versus a baseline. Incomplete coverage never
  passes silently — a scan that did not finish is not a clean scan.
- `validate-report` names shape problems before any verdict is
  trusted (exit 2).
- `export --format markdown` is a PR-comment-ready summary grouped
  by urgency tier, accepted risks still visible.

## Email-auth posture (v3.0.0)

Your site can be hardened while anyone spoofs its domain by email.

- SPF + DMARC audit in every scan (passive TXT lookups): +all,
  ?all, multiple SPF records, >10-lookup permerror, missing
  DMARC, p=none monitor-only, partial pct, no reports.
- `redhaven email-auth your-domain.co.uk` standalone.
- Platform/deep subdomains are skipped rather than false-flagged;
  lookup failure is inconclusive, never "safe". DKIM is not
  checked — selectors are unguessable, and guessing is noise.
- Fix pack emits the exact DNS TXT records to publish.

## Browser & identity posture (v2.9.0)

- CSP depth: a present-but-weak policy is graded — 'unsafe-inline'
  without nonce/hash, 'unsafe-eval', wildcard script-src,
  data:/blob: scripts, missing object-src/base-uri.
  `redhaven csp "<policy>"` standalone.
- Cookie prefixes (__Host-/__Secure- rules), SameSite=None
  without Secure, >400-day lifetimes.
- Publicly cacheable login pages / cookie-setting responses.
- OIDC/OAuth discovery audit: implicit flow, password grant,
  alg=none ID tokens, missing PKCE S256, plain-HTTP endpoints.

## SBOM, cache poisoning, prototype pollution (v2.8.0)

- `export --format sbom` — CycloneDX 1.5 SBOM from detected
  plugins/themes/components.
- Cache-poisoning probe (active): unkeyed X-Forwarded-Host
  reflected in a cacheable response = high finding.
- Source scan: prototype-pollution surfaces (unsafe merge/spread
  of request input).

## White-box, JWT, AI surface (v2.7.0)

- `redhaven sourcescan <path>` — white-box-lite (the Shannon
  lesson, offline): dangerous sinks in PHP/JS/Python
  (eval/shell/unserialize of user input, SQL concatenation,
  innerHTML, shell=True, unsafe yaml) plus hardcoded secrets,
  file:line, exit 1 on high.
- `redhaven jwt <token>` — decode-only audit: alg=none,
  never-expiring, >30-day lifetime, sensitive claims, kid surface.
  Never forges or cracks.
- AI-surface discovery in scans: ai-plugin.json, llms.txt and
  MCP endpoints; public MCP = medium finding.

## Trending-tricks batch (v2.6.0, Dec 2026)

Built from what is trending right now: Decepticon/ARTEX/
Claude-BugHunter agent wave, SkillSpector (scan agent skills
before installing), the $75k Google Formbox SSTI, PortSwigger
CRLF desync, and bounty programmes cracking down on AI-slop
reports.

- `redhaven skillscan <path>` — scans SKILL.md / MCP configs for
  pipe-to-shell, credential exfiltration, prompt-injection
  overrides, hidden instructions and destructive commands.
  Exit 1 on critical/high. Skills are code.
- SSTI probe: harmless `{{913*7}}` arithmetic (active mode);
  evaluation = high finding, no further payload.
- CRLF probe: encoded CRLF becoming a real response header =
  high finding (desync/cache-poisoning primitive).
- `evidence_quality()` anti-slop score: findings need concrete
  evidence and a real fix; below 70 is not submittable.

## SARIF, accepted risks, doctor (v2.4.0)

- `export --format sarif` — SARIF 2.1.0 for GitHub code scanning/CI.
- `scan --suppressions accepted.json` — accepted risks with a
  mandatory reason and expiry; expired suppressions stop applying
  and the finding returns. Suppressed findings stay listed in the
  summary, never hidden. See `examples/suppressions.example.json`.
- `redhaven doctor` — install sanity check.

## Urgency tiers, report hero, MCP fix tools (v2.3.0)

Findings now triage as **Fix today** (critical/high), **Fix this
week** (medium) and **Routine** (low/info) in next steps, summary
and the redesigned HTML report hero (Find. Fix. Prove. branding,
fix-pack hint). MCP gains `redhaven_templates` and
`redhaven_fixpack` so coding agents can drive the whole loop.

## API surface discovery (v2.2.0)

GraphQL endpoints (`/graphql`, `/api/graphql`, `/wp-json/graphql`)
are probed passively; unauthenticated schema introspection is a
medium finding. Public OpenAPI/Swagger schemas are flagged low.
Schema reads only — never data extraction.

## Check templates (v2.1.0)

Grow coverage without code changes: a template is one JSON object
(GET a local path, match status/body/header, raise a finding).
Templates run through the same scope-enforcing client as every
other check and are GET-only with local paths enforced — a template
cannot widen scope or touch another host, which is what makes
community templates safe to share.

    python3 -m redhaven templates            # list/validate built-ins
    python3 -m redhaven scan scope.json --target https://site.example --templates builtin
    python3 -m redhaven scan scope.json --target https://site.example --templates my-templates/

Seven built-ins ship (phpinfo, debug.log, composer/package.json,
server-status, .env.bak…).

## v2.0.0 rework

- **Fix-it loop** (`src/redhaven/fixes.py`): per-finding concrete fixes —
  Apache/nginx header config, WordPress hardening snippet, ready
  security.txt, update/rotate/remove steps — exported as a fix pack with
  a verify-by-rescan step for each.
- **JS secrets & supply chain** (`jsscan.py`): same-host scripts scanned
  for leaked keys/tokens (gitleaks-style patterns, always redacted),
  outdated jQuery/AngularJS, third-party script inventory.
- **Subdomain takeover** (`takeover.py`): stdlib DNS CNAME lookup +
  claimable-service fingerprints (GitHub Pages, Heroku, S3, Azure,
  Netlify, Vercel, Pages…); DNS failure is inconclusive, never "safe".
- **Public landing page** (`docs/index.html`): self-contained, no external
  assets, phone-friendly.

## What it does


| Agent | Job |
| --- | --- |
| `orchestrator` | Validates scope/authorisation/mode, runs the objective graph, enforces the request budget |
| `recon` | DNS, TLS certificate/expiry, TLS version + cipher grading, homepage redirect-chain analysis, security headers, cookie flags, robots.txt, sitemap, version disclosure |
| `web-wordpress` | WordPress fingerprint, plugin/theme versions matched against an evidence-linked vulnerable-version dataset, REST API namespaces, XML-RPC, exposed readme, login surface |
| `web-wordpress` (active, approved) | Exposure probes for `.env`, `.git/HEAD`, wp-config backups and archives; REST user-enumeration check |
| `analyst` | Deduplicates findings, posture score out of 100, prioritised remediation steps |

TLS grading probes which of TLS 1.0/1.1/1.2/1.3 the server actually accepts
(one pinned handshake each, audit-logged) and grades the negotiated cipher.
If this machine's OpenSSL build cannot even offer an old version, the report
says “could not be tested” — never that the server has it disabled. The
homepage redirect chain is captured hop by hop and checked for HTTPS
downgrades, loops, long chains, cross-host hops and temporary (rather than
permanent) HTTP-to-HTTPS upgrades. Every redirect hop and TLS handshake
costs one unit of the scope's request budget, so the budget caps traffic
sent, not just fetches started.

Engagements run as an **objective graph** (`validate-scope` →
`map-surface` → `assess-wordpress` → `analyse`). Each objective gets a
fresh context and only its declared inputs — the WordPress objective
receives the homepage recon fetched, analysis receives the collected
findings — with every handoff audit-logged. If an objective fails, its
dependents are skipped, analysis still scores what ran, and the report
flags the coverage as incomplete rather than clean. Run a subset with
`scan --objective map-surface` (dependencies and analysis are pulled in
automatically); `plan` prints the graph with dependencies and success
criteria.

Output: a self-contained HTML report, a JSON report, a full audit log of every
action each agent took, and an SQLite engagement history. Re-scans of the same
target automatically diff against the previous engagement (new / fixed / still
present, with score movement); `redhaven diff old.json new.json` does the same
for any two reports. Python standard
library only — no pip dependencies, no API key, runs on Windows, Linux, macOS
and Termux.

## Quick start: the local lab

The repo ships a deliberately weak fake WordPress site so you can see a full
engagement without touching anything real.

```bash
# Terminal 1 — start the lab target on 127.0.0.1:8765
python3 examples/lab_server.py

# Terminal 2 — plan, then scan (passive)
PYTHONPATH=src python3 -m redhaven plan examples/scope.lab.json --target http://127.0.0.1:8765
PYTHONPATH=src python3 -m redhaven scan examples/scope.lab.json --target http://127.0.0.1:8765

# Active mode (exposure probes) needs scope permission AND per-run approval
PYTHONPATH=src python3 -m redhaven scan examples/scope.lab.json \
  --target http://127.0.0.1:8765 --mode active --approve-active
```

Reports land in `reports/`, history in `redhaven.db`
(`python3 -m redhaven history`).

## Scanning your own site

```bash
PYTHONPATH=src python3 -m redhaven init-scope --name "My site" \
  --target example.co.uk --out scope.json
# Edit scope.json: record who authorised the test, set
# "authorisation_confirmed": true, choose allowed_modes and an expiry.
PYTHONPATH=src python3 -m redhaven validate-scope scope.json
PYTHONPATH=src python3 -m redhaven scan scope.json --target https://example.co.uk
```

Scope targets can be a host (`example.co.uk`), a wildcard (`*.example.co.uk`),
a host and port (`127.0.0.1:8765`) or a URL. Anything else is refused before
traffic is sent, and redirects off the allowlist are blocked mid-flight.

## Docker lab

```bash
docker compose --profile lab up --build
```

This builds Redhaven, starts the lab target on an isolated internal network,
runs an approved active scan against it and writes reports to `./reports`.
The scanner container has no route to the internet in this profile.

## Web workspace

```bash
PYTHONPATH=src python3 -m redhaven serve            # http://127.0.0.1:8766
```

Dashboard of past engagements with posture scores, a scan form (scope file +
allowlisted target + mode, CSRF-protected), per-engagement plan/findings/diff
pages and a JSON API (`/api/engagements`). Starting a scan opens a **live
job page**: agent activity — plan, observations, findings as they land —
streams in over server-sent events (`/job/<id>/events`, replayable if you
reload), then links to the saved engagement. The CLI has the same stream
with `scan --live`. It binds to localhost by default and has no login —
treat it as a local operator console and do not expose it to a network you
do not trust.

## MCP server (for coding agents)

```bash
PYTHONPATH=src python3 -m redhaven mcp
# e.g. claude mcp add redhaven -- python -m redhaven mcp
```

Exposes `redhaven_agents`, `redhaven_plan`, `redhaven_scan` and
`redhaven_history` over stdio. The same scope/authorisation rules apply: a
calling agent cannot widen scope or run active probes without
`approve_active=true` on that call.

## Scheduled monitoring and alerts

```bash
PYTHONPATH=src python3 -m redhaven watch examples/watch.lab.json --once
PYTHONPATH=src python3 -m redhaven watch watch.json   # loop until Ctrl+C
```

A watch config lists authorised targets to re-scan on an interval. Alerts
fire only on change — new findings, or a posture-score drop at or beyond
`alert_score_drop` — never on every run. The first scan is a silent
baseline. Alerts go to the console, an optional JSONL alert log, and an
optional HTTPS webhook (Slack/Discord-style `{"text": ...}` payload).
Fixed findings stay quiet unless `alert_on_fixed` is set.

## Vulnerability dataset

```bash
PYTHONPATH=src python3 -m redhaven dataset                 # list + stats
PYTHONPATH=src python3 -m redhaven dataset --validate refresh.json
PYTHONPATH=src python3 -m redhaven dataset --merge refresh.json
```

Nine evidence-linked entries (Contact Form 7, LiteSpeed Cache, PPOM,
Yoast SEO, Elementor, WooCommerce, Customer Reviews for WooCommerce,
Google Site Kit, WordPress core), each with its CVE, fixed version and a
source note recording where the claim came from and when it was checked.
A detected version below several entries raises a finding per entry,
worst first. Merging a refreshed dataset validates it first — entries
without a source note are refused — and reports added/updated counts.
Absence from the dataset never means a version is safe.

## Knowledge graph

```bash
PYTHONPATH=src python3 -m redhaven graph                    # summary
PYTHONPATH=src python3 -m redhaven graph --format json
PYTHONPATH=src python3 -m redhaven graph --format dot       # Graphviz
```

Built from engagement history in SQLite: targets, the components they run
(plugins/themes/core with versions), findings and the CVEs they reference.
A finding is *current* when it appears in the latest scan of its target
and *historical* when later scans no longer show it — with modes recorded,
since a passive re-scan can hide an active-only finding without fixing it.
The workspace serves the same graph at `/graph` (raw JSON at `/api/graph`).

## Authenticated checks

```bash
REDHAVEN_TEST_USER=redhaven-test REDHAVEN_TEST_PASSWORD='…' \
  PYTHONPATH=src python3 -m redhaven scan scope.json \
  --target https://example.co.uk --auth-checks
```

With `--auth-checks`, an extra objective logs in **once** with an
owner-supplied test account (use a dedicated low-privilege subscriber,
never a real administrator) and checks session-cookie flags, the
account's role/capabilities via `users/me`, whether a low-privilege
account can reach admin settings, and 2FA presence on the profile page.
Credentials come from the environment only, live in memory for the run,
and are never logged, stored or written into reports — a test asserts
they do not appear in the engagement JSON.

## Optional LLM summary (v1.1.0)

Redhaven is deterministic and needs no model. If you configure one, it may
draft an executive summary from the finished findings — nothing more. It
never decides scope, never runs commands and never adds findings; its
output is labelled AI-drafted in the report, and a provider failure is
recorded while the engagement completes without it.

```bash
export REDHAVEN_LLM_PROVIDER=ollama            # or openai-compatible
export REDHAVEN_LLM_MODEL=llama3.1             # your model name
# export REDHAVEN_LLM_BASE_URL=http://127.0.0.1:11434   # default for ollama
# export REDHAVEN_LLM_API_KEY=...              # openai-compatible only
python3 -m redhaven scan scope.json --target https://example.co.uk --llm-summary
```

OpenAI-compatible covers OpenAI, a LiteLLM proxy, LM Studio and similar
(`REDHAVEN_LLM_BASE_URL` defaults to `https://api.openai.com/v1`). See
`.env.example`.

## Workspace brain view (v1.9.0)

The web workspace engagement page now shows the local brain's work:
confidence-scored hypotheses with their verify steps, complete vs
partial attack paths, and the top-five risk ranking — the same
analysis as the HTML report, where you steer scans from. Tables wrap
cleanly on narrow (phone-width) screens in light and dark themes.

## Two-account IDOR/BOLA check (v1.8.0)

Supply a second owner test account via `REDHAVEN_TEST_USER2` /
`REDHAVEN_TEST_PASSWORD2` alongside `--auth-checks` and Redhaven
logs in as both (one attempt each, memory only) and tests whether
account A can read account B's private profile fields
(`users/<id>?context=edit`: email/roles). Cross-account private
data is a high IDOR/BOLA finding; a contained response is recorded
as an observation. Both accounts should be dedicated low-privilege
test accounts you created for the purpose.

## SSRF callback verification (v1.7.0)

URL-fetching parameters (`url`, `callback`, `webhook`, `fetch`, …)
now raise an SSRF hypothesis in the local brain. In approved active
mode the autonomous agent points them at an operator-owned callback
listener with an unguessable token path: a server-side hit confirms
SSRF with evidence gathered on your own infrastructure, no data
extracted. A local listener proves it for local/LAN targets; for
remote targets set `REDHAVEN_CALLBACK_BASE` to a public listener you
control. No hit is reported as inconclusive, never as safe.

## Campaign mode (v1.6.0)

Assess every concrete target in a scope in one command — all your
sites, or a bounty program's named hosts — and reason across them:
weakest target, severity totals, and shared weaknesses where one fix
lifts several sites. Wildcard entries are never auto-expanded;
discovered hosts still need an operator decision first. One failing
target never kills the sweep.

```bash
python3 -m redhaven campaign scope.json --out campaign.json
python3 -m redhaven campaign scope.json --mode active --approve-active
```

## Deeper verification and proof packs (v1.5.0)

The autonomous agent's verification suite grew: database-error
disclosure detection (one quote, error-signature check, no data
extracted), path-traversal signature checks, and X-Forwarded-Host
reflection (cache / password-reset poisoning surface), alongside the
existing open-redirect, reflected-marker and Host-header probes. The
local brain forms matching hypotheses from parameter names before any
probe runs.

Every finding can now ship with a safe proof pack — evidence,
harmless reproduction steps, conservative impact, fix and re-test
command, worst first:

```bash
python3 -m redhaven export reports/redhaven-....json \
  --format proofpack --out proof-pack/
```

Proof means observed evidence, not exploitation.

## Built-in local brain and autonomous agent (v1.4.0)

Redhaven now ships its own local brain — a deterministic reasoning
engine inside the tool, no model download, no API key, light enough
for old hardware. A new `assess-autonomous` objective adapts to what
earlier agents found:

- **Hypotheses with confidence** from the surface map (open redirect,
  reflected input, API surface, session-cookie risk), each with the
  exact verification step.
- **Attack-path chaining**: findings are linked into paths such as
  credential attack (enumerated usernames + public login), session
  theft (credentialed CORS + weak cookies) and secrets-to-compromise
  (exposed .env + XML-RPC), marked complete or partial.
- **Risk ranking** by exploitability x impact, worst first.
- **Safe verification probes** in approved active mode: open-redirect
  parameters are pointed at a probe domain, input parameters get a
  harmless unique marker to test reflection, and a forged Host header
  checks for host-header reflection. Non-destructive, budget-charged,
  rate-limited like everything else.

The brain also runs offline over any past report:

```bash
python3 -m redhaven brain reports/redhaven-....json
```

The optional Ollama/OpenAI-compatible LLM remains available for
drafting summaries on top; the brain itself never needs one. Scope
enforcement stays — that is what makes testing your own sites and
bounty programs legitimate — but within your authorised scope the
agent now reasons, adapts and verifies on its own.

## Attack-surface mining and CORS (v1.3.0)

Every scan now maps the surface from the homepage it already fetched —
no extra requests, so it stays light on old devices: internal/external
links, query parameters, scripts, API-ish paths (including inline
`fetch("/api/...")` hints) and forms. Password forms submitting over
HTTP (high) or posting to another host (medium) are findings.

Approved active runs add two classic bounty checks for any site, not
just WordPress: a CORS probe (foreign `Origin` reflected back, worse
with credentials — high) and an `OPTIONS` check for dangerous methods
(PUT/DELETE/TRACE advertised — medium). The posture score now floors
at 10 so re-scan improvements stay visible even on very weak sites.

## Bug bounties (v1.2.0)

Shaped for programs like HackerOne and Bugcrowd, with the program's rules
enforced by the scope file rather than your memory:

```bash
# 1. Generate a program scope (wildcards, exclusions, rate limit, handle)
python3 -m redhaven bounty init --program "Example Co" --platform HackerOne \
  --target "*.example.com" --target example.com \
  --out-of-scope admin.example.com --handle yourhandle

# 2. Read the policy, fill in authorisation_note, confirm, validate
python3 -m redhaven validate-scope bounty-scope.json

# 3. Passive subdomain discovery, filtered through your scope
python3 -m redhaven bounty subdomains bounty-scope.json --domain example.com

# 4. Assess one in-scope target at a time
python3 -m redhaven scan bounty-scope.json --target https://www.example.com

# 5. Export submission-ready drafts (verify and reproduce before submitting)
python3 -m redhaven export reports/redhaven-....json --format hackerone
python3 -m redhaven export reports/redhaven-....json --format csv
```

Scope files now support `out_of_scope` exclusions (they win over wildcard
targets), `requests_per_minute` rate limiting, and `identifying_headers`
such as `X-Bug-Bounty: yourhandle` sent on every request. Active probes
stay off unless the policy allows them (`--allow-active` at init, plus
`--approve-active` per run). Discovered subdomains are never scanned
automatically.

## Old devices and Termux

Redhaven is Python standard library only — no pip installs, no build step,
sequential requests, small memory footprint. It runs on old laptops,
Raspberry Pi-class hardware and non-rooted Android via Termux:

```bash
pkg install python git        # Termux
git clone https://github.com/HamWebDevs/RedHaven
cd RedHaven
PYTHONPATH=src python3 -m redhaven scan scope.json \
  --target https://example.co.uk --low-resource
```

`--low-resource` uses 15-second timeouts for slow connections, caps the
request budget at 40 and disables the LLM summary. The web workspace and
knowledge graph are optional extras; the CLI alone is the full scanner.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md) and the build checklist in
[docs/CHECKLIST.md](docs/CHECKLIST.md). Architecture notes:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Licence

MIT — see [LICENSE](LICENSE).
