# Redhaven — Find. Fix. Prove.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Stdlib only](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-brightgreen)](#)
[![Tests 148 passing](https://img.shields.io/badge/tests-148%20passing-brightgreen)](#)
[![Version 3.0.0](https://img.shields.io/badge/version-3.0.0-e8b33d)](#)
[![WordPress](https://img.shields.io/badge/WordPress-security-21759B?logo=wordpress&logoColor=white)](#)
[![MCP](https://img.shields.io/badge/MCP-server-6e40c9)](#)
[![SARIF](https://img.shields.io/badge/SARIF-CI%20gate-blue)](#)
[![Authorised only](https://img.shields.io/badge/authorised--only-no%20exploitation-red)](SECURITY.md)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-lightgrey)](LICENSE)

**Scanners give you a list of problems. Redhaven gives you the fix — then proves it worked.**

Redhaven is a security agent for websites you own or have permission to
test. It finds weaknesses, writes the actual fix (server config,
WordPress snippet, DNS record, the file to publish), and re-scans so the
diff proves each fix landed. No Docker stack, no API key, no model
download — Python standard library only, so it runs on old hardware
and in Termux on a phone.

```bash
git clone https://github.com/HamWebDevs/RedHaven
cd RedHaven
PYTHONPATH=src python3 -m redhaven doctor   # check the install
```

## Try it in 60 seconds (safe local lab)

```bash
python3 examples/lab_server.py &            # deliberately weak fake site
PYTHONPATH=src python3 -m redhaven scan examples/scope.lab.json \
    --target http://127.0.0.1:8765 --mode active --approve-active
```

You get a posture score, findings ranked **Fix today / Fix this week /
Routine**, and an HTML report. Then:

```bash
PYTHONPATH=src python3 -m redhaven export reports/redhaven-*.json \
    --format fixpack --out fix-pack/
```

…writes one concrete fix file per finding. Apply a fix, re-scan, and
the diff stamps it verified. That loop is the whole point.

## Scan your own site

1. Copy `examples/scope.example.json`, put your domain in `targets`,
   set `authorisation_confirmed: true` and say why you're allowed.
2. Run it passive first (no probes):

```bash
PYTHONPATH=src python3 -m redhaven scan my-scope.json --target https://example.com
```

3. Active verification probes need `--mode active --approve-active`
   on top of a scope that allows them. Nothing outside the allowlist
   is ever touched — redirects included.

## What it checks

| Area | Examples |
|---|---|
| WordPress | vulnerable plugin/theme versions (evidence-linked dataset), REST user enumeration, XML-RPC |
| Web basics | security headers, CSP depth, cookies, TLS, mixed content, exposed `.env`/`.git`/backups |
| APIs & identity | GraphQL introspection, OpenAPI schemas, OIDC/OAuth settings, JWT audit |
| Email & DNS | SPF/DMARC posture, subdomain takeover, security.txt |
| Code & supply chain | leaked secrets in JS (always redacted), old libraries, SBOM export, source scan, agent-skill scan |
| Verified probes (active) | SSRF, SSTI, CRLF, open redirect, IDOR with your own test accounts, cache poisoning |

Full detail: [docs/FEATURES.md](docs/FEATURES.md).

## Who it's for

- **Site owners** — "is my WordPress site safe, and what exactly do I change?"
- **Bug-bounty hunters** — program scopes with rate limits and
  identifying headers, HackerOne-ready drafts, proof packs.
- **Developers** — SARIF + CI gate, MCP server for coding agents,
  check templates you write in JSON.
- **Old hardware** — `--low-resource` profile; sequential and light.

## The rules (non-negotiable)

- **Authorised only.** A scope file with confirmed authorisation and
  an allowlist gates every request. Only test systems you own or have
  explicit written permission to test.
- **No exploitation.** No payloads, shells, credential attacks,
  persistence or data extraction — even on your own sites. Findings
  are verified safely (an SSRF proof lands on a callback *you* own)
  and secrets are always redacted.
- **Honest results.** Inconclusive checks say so. Absence of a finding
  is never sold as proof of safety.

See [SECURITY.md](SECURITY.md).

## Docs

- [Feature reference](docs/FEATURES.md) — every command, in detail
- [Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) ·
  [Checklist](docs/CHECKLIST.md)
- Landing page: `docs/index.html` (GitHub Pages-ready)

Built in Whitehaven, Cumbria. Find what the tide left exposed, fix
it, prove it.
