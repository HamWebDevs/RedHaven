"""Check templates: grow coverage without code changes.

A template is one JSON object: fetch a path on the allowlisted
target, match status/body/header, raise a finding. Templates can
only ever GET paths on the scoped target through the same
scope-enforcing client as every other check — a template cannot
widen scope, send payloads, or touch another host. That constraint
is what makes community templates safe to share.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

SEVERITIES = {"critical", "high", "medium", "low", "info"}
REQUIRED = ("id", "title", "severity", "path", "remediation")


def validate_template(t: dict) -> list[str]:
    errors = []
    for field in REQUIRED:
        if not t.get(field):
            errors.append(f"missing {field}")
    if t.get("severity") not in SEVERITIES:
        errors.append(f"unknown severity {t.get('severity')!r}")
    path = t.get("path", "")
    if not path.startswith("/") or "://" in path:
        errors.append("path must be a local path starting with /")
    if t.get("method", "GET") != "GET":
        errors.append("templates are GET-only")
    if t.get("body_regex"):
        try:
            re.compile(t["body_regex"])
        except re.error as exc:
            errors.append(f"bad body_regex: {exc}")
    if not (t.get("body_contains") or t.get("body_regex")
            or t.get("status") or t.get("header_contains")):
        errors.append("template needs a matcher (body_contains, "
                      "body_regex, status or header_contains)")
    return errors


def load_templates(path: str) -> list[dict]:
    """Load a template file or a directory of .json templates."""
    root = Path(path)
    files = sorted(root.glob("*.json")) if root.is_dir() else [root]
    templates = []
    for file in files:
        data = json.loads(file.read_text(encoding="utf-8"))
        items = data if isinstance(data, list) else [data]
        for item in items:
            errors = validate_template(item)
            if errors:
                raise ValueError(f"{file}: {'; '.join(errors)}")
            templates.append(item)
    return templates


def builtin_templates() -> list[dict]:
    here = Path(__file__).parent / "data" / "templates.json"
    return load_templates(str(here))


def run_templates(ctx, templates: list[dict]) -> int:
    """Run templates through ctx's scope-enforcing client."""
    from .agents import join_url
    hits = 0
    for t in templates:
        resp = ctx.client.fetch(join_url(ctx.target, t["path"]))
        ctx.log("templates", "fetch",
                f"GET {t['path']} (template {t['id']}) -> {resp.status}")
        matched = True
        if t.get("status") and resp.status != t["status"]:
            matched = False
        if t.get("body_contains") and \
                t["body_contains"].lower() not in resp.body.lower():
            matched = False
        if t.get("body_regex") and \
                not re.search(t["body_regex"], resp.body, re.I):
            matched = False
        if t.get("header_contains"):
            headers = " ".join(f"{k}: {v}" for k, v in
                               resp.headers.items()).lower()
            if t["header_contains"].lower() not in headers:
                matched = False
        if matched:
            hits += 1
            ctx.finding("templates", t["title"], t["severity"],
                        f"Template {t['id']}: GET {t['path']} -> "
                        f"{resp.status} matched"
                        + (f" ({t['evidence']})" if t.get("evidence")
                           else "") + ".",
                        t["remediation"])
    return hits
