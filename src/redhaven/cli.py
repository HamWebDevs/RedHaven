"""Redhaven command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .agents import AGENT_ROSTER
from .diff import compare_results
from .llm import LlmConfig
from .orchestrator import Orchestrator
from .report import render_html
from .scope import Scope, ScopeError, scope_template
from .store import EngagementStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redhaven",
        description="Authorised web & WordPress red-team agent. "
                    "Only test systems you own or have written permission to test.")
    parser.add_argument("--version", action="version", version=f"Redhaven {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init-scope", help="Create a scope template (authorisation unconfirmed).")
    p.add_argument("--name", default="My engagement")
    p.add_argument("--target", required=True, help="Allowlisted host, host:port or URL.")
    p.add_argument("--out", default="scope.json")

    p = sub.add_parser("validate-scope", help="Validate a scope file without sending traffic.")
    p.add_argument("scope")

    p = sub.add_parser("plan", help="Print the operation plan for a target.")
    p.add_argument("scope")
    p.add_argument("--target", required=True)
    p.add_argument("--mode", choices=["passive", "active"], default="passive")
    p.add_argument("--objective", action="append", dest="objectives",
                   metavar="ID",
                   help="Only run this objective (repeatable; dependencies "
                        "and analysis are included automatically).")

    p = sub.add_parser("scan", help="Run an engagement and write HTML + JSON reports.")
    p.add_argument("scope")
    p.add_argument("--target", required=True)
    p.add_argument("--mode", choices=["passive", "active"], default="passive")
    p.add_argument("--approve-active", action="store_true",
                   help="Explicitly approve active exposure probes for this run.")
    p.add_argument("--out-dir", default="reports")
    p.add_argument("--db", default="redhaven.db", help="SQLite store path ('' to disable).")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--live", action="store_true",
                   help="Stream agent activity to the terminal as it happens.")
    p.add_argument("--objective", action="append", dest="objectives",
                   metavar="ID",
                   help="Only run this objective (repeatable; dependencies "
                        "and analysis are included automatically).")
    p.add_argument("--llm-summary", action="store_true",
                   help="Draft an AI executive summary with the configured "
                        "LLM provider (REDHAVEN_LLM_* env). Labelled "
                        "AI-drafted; deterministic findings unchanged.")
    p.add_argument("--low-resource", action="store_true",
                   help="Old-device profile: 15s timeouts, request budget "
                        "capped at 40, no LLM summary. Sequential and "
                        "light enough for Termux / old laptops.")
    p.add_argument("--templates", default="",
                   help="Run check templates: 'builtin' for the bundled "
                        "set, or a JSON file/directory of your own. "
                        "GET-only, scope-enforced.")
    p.add_argument("--suppressions", default="",
                   help="Accepted-risk file (JSON): title + reason + "
                        "expiry per suppression. Expired ones stop "
                        "applying; suppressed findings stay listed.")
    p.add_argument("--auth-checks", action="store_true",
                   help="Also run authenticated checks with an owner-supplied "
                        "test account from REDHAVEN_TEST_USER / "
                        "REDHAVEN_TEST_PASSWORD environment variables "
                        "(never stored or recorded).")

    p = sub.add_parser("skillscan",
                       help="Scan AI agent skills / MCP configs for "
                            "malicious patterns before installing.")
    p.add_argument("path", help="SKILL.md file or directory.")
    p = sub.add_parser("sourcescan",
                       help="White-box-lite scan of your own code.")
    p.add_argument("path")
    p = sub.add_parser("jwt", help="Audit a JWT you own (decode-only).")
    p.add_argument("token")
    p = sub.add_parser("csp", help="Grade a Content-Security-Policy.")
    p.add_argument("policy", help="The CSP header value, quoted.")
    p = sub.add_parser("email-auth",
                       help="Check SPF/DMARC for a domain you own.")
    p.add_argument("domain")
    sub.add_parser("doctor",
                   help="Check this install: Python, dataset, templates.")
    p = sub.add_parser("templates",
                       help="List/validate check templates.")
    p.add_argument("path", nargs="?", default="builtin",
                   help="'builtin' or a JSON file/directory.")

    p = sub.add_parser("campaign",
                       help="Assess every concrete target in a scope "
                            "and reason across them.")
    p.add_argument("scope")
    p.add_argument("--mode", choices=["passive", "active"],
                   default="passive")
    p.add_argument("--approve-active", action="store_true",
                   help="Explicitly approve active probes for this run.")
    p.add_argument("--out", default="",
                   help="Write campaign JSON summary here.")
    p.add_argument("--timeout", type=float, default=8.0)

    sub.add_parser("agents", help="List the specialist agent roster.")

    p = sub.add_parser("history", help="List stored engagements.")
    p.add_argument("--db", default="redhaven.db")

    p = sub.add_parser("diff", help="Compare two JSON reports (old, then new).")
    p.add_argument("old_report")
    p.add_argument("new_report")

    p = sub.add_parser("validate-report",
                       help="Check a JSON report's shape before trusting it.")
    p.add_argument("report")

    p = sub.add_parser("gate",
                       help="CI gate over a JSON report: exit 1 on failure.")
    p.add_argument("report")
    p.add_argument("--fail-on", choices=["critical", "high", "medium",
                                         "low", "info"], default="high",
                   help="Fail on findings at or above this severity.")
    p.add_argument("--min-score", type=int, default=None,
                   help="Fail below this posture score (0-100).")
    p.add_argument("--baseline", default="",
                   help="Baseline JSON report: fail on new findings "
                        "or a score drop beyond the allowance.")
    p.add_argument("--max-score-drop", type=int, default=0)
    p.add_argument("--allow-incomplete", action="store_true",
                   help="Pass even if coverage was incomplete "
                        "(not recommended).")

    p = sub.add_parser("serve", help="Run the local web workspace.")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8766)
    p.add_argument("--db", default="redhaven.db")

    sub.add_parser("mcp", help="Run the MCP server on stdio for coding agents.")

    p = sub.add_parser("watch", help="Monitor targets on an interval; alert on change.")
    p.add_argument("config", help="Watch config JSON (see examples/watch.lab.json).")
    p.add_argument("--once", action="store_true", help="Run one cycle and exit.")
    p.add_argument("--max-cycles", type=int, default=0,
                   help="Stop after N cycles (0 = run until Ctrl+C).")

    p = sub.add_parser("dataset",
                       help="Inspect, validate or refresh the vulnerability dataset.")
    p.add_argument("--validate", metavar="FILE",
                   help="Validate a dataset JSON file instead of the bundled one.")
    p.add_argument("--merge", metavar="FILE",
                   help="Merge a refreshed dataset JSON into the bundled one.")
    p.add_argument("--out", metavar="FILE",
                   help="Write the merged dataset here (default: bundled path).")

    p = sub.add_parser("bounty",
                       help="Bug-bounty helpers: program scope, subdomains.")
    bounty_sub = p.add_subparsers(dest="bounty_command", required=True)
    bp = bounty_sub.add_parser(
        "init", help="Generate a scope file shaped for a bounty program.")
    bp.add_argument("--program", required=True)
    bp.add_argument("--target", action="append", required=True,
                    help="In-scope target, repeatable. Wildcards allowed, "
                         "e.g. '*.example.com'.")
    bp.add_argument("--out-of-scope", action="append", default=[],
                    help="Excluded target, repeatable. Exclusions win.")
    bp.add_argument("--platform", default="")
    bp.add_argument("--program-url", default="")
    bp.add_argument("--handle", default="",
                    help="Researcher handle, sent as X-Bug-Bounty header.")
    bp.add_argument("--requests-per-minute", type=int, default=30)
    bp.add_argument("--allow-active", action="store_true",
                    help="Only if the program policy allows active testing.")
    bp.add_argument("--out", default="bounty-scope.json")
    bp = bounty_sub.add_parser(
        "subdomains",
        help="Passive subdomain discovery (certificate transparency), "
             "filtered through the scope. Nothing is scanned.")
    bp.add_argument("scope")
    bp.add_argument("--domain", required=True)

    p = sub.add_parser("export",
                       help="Export a JSON report as bounty-ready drafts.")
    p.add_argument("report", help="A Redhaven JSON report file.")
    p.add_argument("--format", choices=["hackerone", "csv", "proofpack", "fixpack", "sarif", "markdown", "sbom"],
                   default="hackerone")
    p.add_argument("--out", default="",
                   help="Write here instead of stdout "
                        "(proofpack/fixpack: output directory).")

    p = sub.add_parser("brain",
                       help="Run the built-in local brain over a JSON "
                            "report (offline, no model).")
    p.add_argument("report", help="A Redhaven JSON report file.")

    p = sub.add_parser("graph",
                       help="Knowledge graph of targets, components and findings.")
    p.add_argument("--db", default="redhaven.db")
    p.add_argument("--format", choices=["summary", "json", "dot"],
                   default="summary")
    return parser


def _print_diff(diff: dict) -> None:
    delta = diff.get("score_delta")
    sign = f"{delta:+d}" if isinstance(delta, int) else "?"
    print(f"Since previous scan ({diff.get('previous_finished_at', '?')}): "
          f"score {diff.get('score_before')} -> {diff.get('score_after')} ({sign})")
    if diff.get("mode_note"):
        print(f"  Note: {diff['mode_note']}")
    for label, key in [("New", "new_findings"), ("Fixed", "fixed_findings"),
                       ("Still present", "persisting_findings")]:
        items = diff.get(key, [])
        print(f"  {label}: {len(items)}")
        for item in items:
            print(f"    - {item}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _dispatch(args)
    except ValueError as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 2
    except ScopeError as exc:
        print(f"Scope refusal: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"File not found: {exc.filename}", file=sys.stderr)
        return 2


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "init-scope":
        template = scope_template(args.name, args.target)
        Path(args.out).write_text(json.dumps(template, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.out}. Edit it: confirm authorisation in writing before scanning.")
        return 0

    if args.command == "agents":
        for agent_cls in AGENT_ROSTER:
            print(f"{agent_cls.name:16} {agent_cls.role}")
        print(LlmConfig.from_env().describe())
        return 0

    if args.command == "history":
        store = EngagementStore(args.db)
        rows = store.list()
        store.close()
        if not rows:
            print("No engagements stored yet.")
        for row in rows:
            print(f"#{row['id']}  {row['finished_at']}  {row['target']}  "
                  f"mode={row['mode']}  score={row['posture_score']}/100")
        return 0

    if args.command == "diff":
        old = json.loads(Path(args.old_report).read_text(encoding="utf-8"))
        new = json.loads(Path(args.new_report).read_text(encoding="utf-8"))
        _print_diff(compare_results(old, new))
        return 0

    if args.command in ("validate-report", "gate"):
        from .gate import evaluate_gate, validate_report
        data = json.loads(Path(args.report).read_text(encoding="utf-8"))
        problems = validate_report(data)
        if problems:
            for problem in problems:
                print(f"INVALID: {problem}")
            return 2
        if args.command == "validate-report":
            print(f"Report OK: {data['target']} "
                  f"score={data['posture_score']}/100 "
                  f"findings={len(data['findings'])}")
            return 0
        baseline = None
        if args.baseline:
            baseline = json.loads(
                Path(args.baseline).read_text(encoding="utf-8"))
            base_problems = validate_report(baseline)
            if base_problems:
                for problem in base_problems:
                    print(f"INVALID baseline: {problem}")
                return 2
        verdict = evaluate_gate(
            data, fail_on=args.fail_on, min_score=args.min_score,
            baseline=baseline, max_score_drop=args.max_score_drop,
            allow_incomplete=args.allow_incomplete)
        counts = verdict["counts"]
        print(f"Gate {'PASS' if verdict['passed'] else 'FAIL'}: "
              f"{data['target']} score={verdict['score']}/100 "
              + " ".join(f"{sev}={counts[sev]}" for sev in counts))
        for reason in verdict["reasons"]:
            print(f"  - {reason}")
        return 0 if verdict["passed"] else 1

    if args.command == "serve":
        from .web import serve as serve_web
        if args.host not in {"127.0.0.1", "localhost", "::1"}:
            print(f"WARNING: binding to {args.host} exposes an unauthenticated "
                  "operator console. Only do this on a network you trust.",
                  file=sys.stderr)
        server = serve_web(db_path=args.db, host=args.host, port=args.port)
        print(f"Redhaven workspace on http://{args.host}:{args.port} (Ctrl+C to stop)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")
        return 0

    if args.command == "mcp":
        from .mcp_server import serve_stdio
        serve_stdio()
        return 0

    if args.command == "watch":
        from .monitor import WatchConfig, run_watch_loop, run_watch_once
        config = WatchConfig.load(args.config)
        try:
            if args.once:
                for summary in run_watch_once(config):
                    state = "baseline" if summary["baseline"] else \
                        f"delta {summary['score_delta']:+d}"
                    print(f"[watch] {summary['target']} score "
                          f"{summary['posture_score']}/100 ({state})"
                          + (" ALERTED" if summary["alerted"] else ""))
            else:
                print(f"Watching {len(config.targets)} target(s) every "
                      f"{config.interval_seconds}s. Ctrl+C to stop.")
                run_watch_loop(config, max_cycles=args.max_cycles)
        except KeyboardInterrupt:
            print("\nStopped watching.")
        return 0

    if args.command == "dataset":
        from .vulns import (DATASET_PATH, dataset_stats, merge_datasets,
                            validate_dataset)
        if args.validate:
            data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
            problems = validate_dataset(data)
            if problems:
                for problem in problems:
                    print(f"INVALID: {problem}")
                return 1
            print(f"Dataset OK: {dataset_stats(data)}")
            return 0
        bundled = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
        if args.merge:
            incoming = json.loads(Path(args.merge).read_text(encoding="utf-8"))
            try:
                merged, added, updated = merge_datasets(bundled, incoming)
            except ValueError as exc:
                print(str(exc))
                return 1
            out = Path(args.out) if args.out else DATASET_PATH
            out.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
            print(f"Merged into {out}: {added} added, {updated} updated. "
                  f"{dataset_stats(merged)}")
            return 0
        stats = dataset_stats(bundled)
        print(f"Vulnerability dataset {stats['dataset_version']}: "
              f"{stats['entries']} entries across {stats['components']} "
              f"components {stats['by_severity']}")
        for entry in bundled["entries"]:
            cve = f" {entry['cve']}" if entry.get("cve") else ""
            print(f"  [{entry['severity'].upper()}] {entry['name']} "
                  f"< {entry['affected_below']}{cve}")
        print("Absence from this dataset never means a version is safe.")
        return 0

    if args.command == "graph":
        from .graph import build_graph, graph_summary, graph_to_dot
        store = EngagementStore(args.db)
        graph = build_graph(store.all_results())
        store.close()
        if args.format == "json":
            print(json.dumps(graph, indent=2))
        elif args.format == "dot":
            print(graph_to_dot(graph), end="")
        else:
            print(graph_summary(graph))
        return 0

    if args.command == "skillscan":
        from .skillscan import scan_path
        findings = scan_path(args.path)
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['title']} "
                  f"{f['source']}:{f['line']} — {f['evidence']}")
        print(f"{len(findings)} pattern(s) found. "
              "Review before installing; skills are code.")
        return 1 if any(f["severity"] in ("critical", "high")
                        for f in findings) else 0
    if args.command == "sourcescan":
        from .sourcescan import scan_source
        findings = scan_source(args.path)
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['title']} "
                  f"{f['source']}:{f['line']} — {f['evidence']}")
        print(f"{len(findings)} source finding(s).")
        return 1 if any(f["severity"] in ("critical", "high")
                        for f in findings) else 0
    if args.command == "jwt":
        from .jwtcheck import audit_jwt
        findings = audit_jwt(args.token)
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['title']} — {f['evidence']}")
        print(f"{len(findings)} JWT finding(s).")
        return 1 if any(f["severity"] in ("critical", "high")
                        for f in findings) else 0
    if args.command == "csp":
        from .posture import audit_csp
        findings = audit_csp(args.policy)
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['title']} — "
                  f"{f['evidence']}")
            print(f"    fix: {f['remediation']}")
        print(f"{len(findings)} CSP finding(s).")
        return 1 if any(f["severity"] in ("critical", "high")
                        for f in findings) else 0
    if args.command == "email-auth":
        from .emailauth import check_email_auth
        findings = check_email_auth(args.domain)
        if not findings:
            print("SPF/DMARC look sound, or this is not an email "
                  "domain Redhaven can judge (platform/deep "
                  "subdomain). DKIM not checked: selectors are "
                  "unguessable.")
            return 0
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['title']} — "
                  f"{f['evidence']}")
            print(f"    fix: {f['remediation']}")
        print(f"{len(findings)} email-auth finding(s). "
              "DKIM not checked.")
        return 1 if any(f["severity"] in ("critical", "high")
                        for f in findings) else 0
    if args.command == "doctor":
        import platform
        from . import __version__
        from .templates import builtin_templates
        from .vulns import load_dataset
        print(f"Redhaven {__version__} on Python "
              f"{platform.python_version()} ({platform.system()})")
        print(f"Vulnerability dataset: {len(load_dataset())} entries")
        print(f"Built-in templates: {len(builtin_templates())}")
        print("Standard library only: yes. Scope file required: always.")
        return 0
    if args.command == "templates":
        from .templates import builtin_templates, load_templates
        try:
            items = (builtin_templates() if args.path == "builtin"
                     else load_templates(args.path))
        except (ValueError, OSError) as exc:
            print(f"Template error: {exc}")
            return 2
        for t in items:
            print(f"  [{t['severity']}] {t['id']}: {t['title']} "
                  f"(GET {t['path']})")
        print(f"{len(items)} template(s) valid.")
        return 0

    if args.command == "bounty":
        from .bounty import bounty_scope_template, discover_subdomains
        if args.bounty_command == "init":
            template = bounty_scope_template(
                args.program, args.target, platform=args.platform,
                program_url=args.program_url, handle=args.handle,
                out_of_scope=args.out_of_scope,
                requests_per_minute=args.requests_per_minute,
                allow_active=args.allow_active)
            Path(args.out).write_text(
                json.dumps(template, indent=2) + "\n", encoding="utf-8")
            print(f"Wrote {args.out}. Read the program policy, fill in "
                  "authorisation_note and set authorisation_confirmed "
                  "before scanning.")
            return 0
        found = discover_subdomains(scope, args.domain)
        if found["error"]:
            print(found["error"])
            return 1
        print(f"In scope ({len(found['in_scope'])}):")
        for name in found["in_scope"]:
            print(f"  https://{name}")
        print(f"Excluded by scope ({len(found['excluded'])}):")
        for name in found["excluded"]:
            print(f"  {name}")
        print("Nothing was scanned. Assess targets one at a time.")
        return 0

    if args.command == "brain":
        from types import SimpleNamespace
        from .brain import analyse as brain_analyse
        data = json.loads(Path(args.report).read_text(encoding="utf-8"))
        findings = [SimpleNamespace(**f) for f in data.get("findings", [])]
        surface = {"parameters": [], "api_paths": []}
        for obs in data.get("observations", []):
            if obs.get("label") == "Surface: query parameters":
                surface["parameters"] = [p.strip() for p in
                                         obs["value"].split(",")]
            if obs.get("label") == "Surface: API-ish paths":
                surface["api_paths"] = [p.strip() for p in
                                        obs["value"].split(",")]
        brain = brain_analyse(surface, findings)
        print(f"Local brain ({brain['engine']})")
        print("\nHypotheses:")
        for h in brain["hypotheses"]:
            print(f"  [{h['confidence']:.0%}] {h['title']} — "
                  f"{h['evidence']}")
            print(f"       verify: {h['verify']}")
        print("\nAttack paths:")
        for p in brain["attack_paths"]:
            state = "complete" if p["complete"] else "partial"
            print(f"  {p['name']} ({state}): {p['advice']}")
        print("\nRisk ranking:")
        for r in brain["risk_ranking"]:
            print(f"  {r['risk_score']:>3}  [{r['severity']}] {r['title']}")
        return 0

    if args.command == "export":
        from types import SimpleNamespace
        from .bounty import export_csv, export_hackerone_markdown
        data = json.loads(Path(args.report).read_text(encoding="utf-8"))
        result = SimpleNamespace(
            engagement=data.get("engagement", ""),
            target=data.get("target", ""),
            posture_score=data.get("posture_score", 0),
            findings=[SimpleNamespace(**f) for f in data.get("findings", [])])
        if args.format == "fixpack":
            from .fixes import write_fixpack
            out_dir = args.out or "fix-pack"
            written = write_fixpack(result, out_dir)
            print(f"Wrote {len(written)} fix file(s) to {out_dir}/ "
                  "(apply a fix, re-scan, diff proves it)")
            return 0
        if args.format == "proofpack":
            from .proof import write_proof_pack
            out_dir = args.out or "proof-pack"
            written = write_proof_pack(result, out_dir)
            print(f"Wrote {len(written)} proof file(s) to {out_dir}/ "
                  f"(index: {written[0]})")
            return 0
        if args.format == "sbom":
            from .sbom import export_sbom
            text = export_sbom(data)
        elif args.format == "markdown":
            from .gate import render_markdown_summary
            text = render_markdown_summary(data)
        elif args.format == "sarif":
            from .sarif import export_sarif
            text = export_sarif(result)
        else:
            text = (export_csv(result) if args.format == "csv"
                    else export_hackerone_markdown(result))
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"Wrote {args.out}")
        else:
            print(text)
        return 0

    scope = Scope.load(args.scope)

    if args.command == "validate-scope":
        print(f"Scope OK: '{scope.name}' targets={scope.targets} "
              f"modes={scope.allowed_modes} max_requests={scope.max_requests}")
        return 0

    if args.command == "campaign":
        from .campaign import run_campaign
        campaign = run_campaign(scope, mode=args.mode,
                                approve_active=args.approve_active,
                                timeout=args.timeout)
        print(f"Campaign — {scope.name} ({args.mode})")
        for r in campaign.results:
            counts = r.summary.get("counts", {})
            print(f"  {r.posture_score:>3}/100  {r.target}  "
                  f"({len(r.findings)} findings, "
                  f"{counts.get('critical', 0)} critical, "
                  f"{counts.get('high', 0)} high)")
        for wildcard in campaign.skipped_wildcards:
            print(f"  skipped wildcard {wildcard} "
                  "(discover hosts first; never auto-expanded)")
        for error in campaign.errors:
            print(f"  error {error['target']}: {error['error']}")
        shared = campaign.shared_findings()
        if shared:
            print("\nShared weaknesses (one fix, several sites):")
            for entry in shared[:10]:
                print(f"  [{entry['severity']}] {entry['title']} "
                      f"— {entry['target_count']} targets")
        weakest = campaign.weakest
        if weakest:
            print(f"\nWeakest target: {weakest.target} "
                  f"({weakest.posture_score}/100)")
        if args.out:
            Path(args.out).write_text(
                json.dumps(campaign.to_dict(), indent=2) + "\n",
                encoding="utf-8")
            print(f"Wrote {args.out}")
        return 0 if campaign.results else 1

    orchestrator = Orchestrator(scope)

    if args.command == "plan":
        print(f"Operation plan — {scope.name} → {args.target} ({args.mode})")
        for objective in orchestrator.objectives(
                args.target, args.mode, args.objectives):
            deps = (f" (after: {', '.join(objective.depends_on)})"
                    if objective.depends_on else "")
            print(f"  [{objective.id}] [{objective.agent}] "
                  f"{objective.title}{deps}")
            print(f"      Done when: {objective.success_criteria}")
        return 0

    if args.command == "scan":
        def _live(event: dict) -> None:
            try:
                print(f"[{event['agent']}] {event['message']}", flush=True)
            except BrokenPipeError:
                # Downstream closed (e.g. piped to head): silence stdout so
                # the scan finishes cleanly instead of dying on flush.
                devnull = os.open(os.devnull, os.O_WRONLY)
                os.dup2(devnull, sys.stdout.fileno())
        on_event = _live if args.live else None
        timeout = args.timeout
        if args.low_resource:
            timeout = max(timeout, 15.0)
            scope.max_requests = min(scope.max_requests, 40)
            args.llm_summary = False
            print("Low-resource profile: 15s timeouts, budget capped at "
                  f"{scope.max_requests} requests, LLM summary off.")
        templates = None
        if args.templates:
            from .templates import builtin_templates, load_templates
            try:
                templates = (builtin_templates()
                             if args.templates == "builtin"
                             else load_templates(args.templates))
            except (ValueError, OSError) as exc:
                print(f"Template error: {exc}")
                return 2
            print(f"Running {len(templates)} check template(s).")
        suppressions = None
        if args.suppressions:
            from .suppressions import load_suppressions
            try:
                suppressions = load_suppressions(args.suppressions)
            except (ValueError, OSError) as exc:
                print(f"Suppression error: {exc}")
                return 2
            print(f"{len(suppressions)} accepted-risk suppression(s) loaded.")
        auth_credentials = None
        auth_credentials2 = None
        if args.auth_checks:
            user = os.environ.get("REDHAVEN_TEST_USER", "")
            password = os.environ.get("REDHAVEN_TEST_PASSWORD", "")
            if not user or not password:
                print("--auth-checks needs REDHAVEN_TEST_USER and "
                      "REDHAVEN_TEST_PASSWORD set in the environment "
                      "(a dedicated low-privilege test account).")
                return 2
            auth_credentials = (user, password)
            user2 = os.environ.get("REDHAVEN_TEST_USER2", "")
            password2 = os.environ.get("REDHAVEN_TEST_PASSWORD2", "")
            if user2 and password2:
                auth_credentials2 = (user2, password2)
                print("Second test account supplied: IDOR/BOLA "
                      "cross-account check enabled.")
        result = orchestrator.run(args.target, mode=args.mode,
                                  approve_active=args.approve_active,
                                  timeout=timeout, on_event=on_event,
                                  objectives=args.objectives,
                                  auth_credentials=auth_credentials,
                                  auth_credentials2=auth_credentials2,
                                  templates=templates,
                                  suppressions=suppressions)
        if args.llm_summary:
            from .llm import draft_executive_summary
            config = LlmConfig.from_env()
            if not config.enabled:
                print("--llm-summary needs REDHAVEN_LLM_PROVIDER "
                      "(ollama or openai-compatible) and REDHAVEN_LLM_MODEL "
                      "set in the environment.")
                return 2
            result.summary["llm_summary"] = draft_executive_summary(
                config, result)
            record = result.summary["llm_summary"]
            if record["error"]:
                print(f"LLM summary unavailable: {record['error']} "
                      "(engagement completed without it)")
        if args.db and Path(args.db).exists():
            store = EngagementStore(args.db)
            previous = store.latest_for_target(args.target)
            store.close()
            if previous:
                result.summary["diff_vs_previous"] = compare_results(
                    previous, result.to_dict())
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = result.finished_at.replace(":", "").replace("-", "")[:15]
        html_path = out_dir / f"redhaven-{stamp}.html"
        json_path = out_dir / f"redhaven-{stamp}.json"
        html_path.write_text(render_html(result), encoding="utf-8")
        json_path.write_text(result.to_json() + "\n", encoding="utf-8")

        counts = result.summary["counts"]
        print(f"Engagement complete: {result.target} ({result.mode})")
        print(f"Posture score: {result.posture_score}/100")
        print("Objectives: " + ", ".join(
            f"{o.id}={o.status}" for o in result.objectives))
        print(f"Findings: critical={counts['critical']} high={counts['high']} "
              f"medium={counts['medium']} low={counts['low']} info={counts['info']}")
        for finding in result.findings:
            print(f"  [{finding.severity.upper()}] {finding.title}")
        if "diff_vs_previous" in result.summary:
            _print_diff(result.summary["diff_vs_previous"])
        print(f"Reports: {html_path}  {json_path}")
        if args.db:
            store = EngagementStore(args.db)
            engagement_id = store.save(result)
            store.close()
            print(f"Stored as engagement #{engagement_id} in {args.db}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
