# Redhaven

**Authorised web & WordPress red-team agent — v0.3.0.**

Redhaven takes the architecture that makes tools like Decepticon interesting —
an orchestrator, specialist agents, an operation plan, evidence and reporting —
and scopes it to the surface website owners actually worry about: their public
website and WordPress install.

It is built around one rule: **nothing is touched unless it is allowlisted in a
scope file with confirmed authorisation.** Every request, including redirects,
is checked against that allowlist before it is sent. Active exposure probes
additionally need an explicit approval flag for each run.

> Only test systems you own or have explicit written permission to test.
> Unauthorised access to computer systems is illegal. See [SECURITY.md](SECURITY.md).

## What the MVP does

| Agent | Job |
| --- | --- |
| `orchestrator` | Validates scope/authorisation/mode, builds the operation plan, enforces the request budget |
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

## Optional LLM

The MVP is deterministic and needs no model. `src/redhaven/llm.py` is the seam
for a later Ollama / LiteLLM / OpenAI-compatible provider used for plan
drafting and write-ups. The model will never decide scope and never run
commands. See `.env.example`.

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
