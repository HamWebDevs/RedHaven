"""Bug-bounty helpers: program scope generation, passive subdomain
discovery, and submission-ready exports.

Everything here respects the same guardrails as the rest of Redhaven:
a generated scope still needs the operator to confirm authorisation,
discovered subdomains are filtered through the scope (exclusions win)
and are never scanned automatically, and exports only reformat
findings the deterministic agents already made.
"""

from __future__ import annotations

import csv
import io
import json
import urllib.error
import urllib.parse
import urllib.request

from .scope import Scope

CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def bounty_scope_template(program: str, targets: list[str],
                          platform: str = "", program_url: str = "",
                          handle: str = "", out_of_scope: list[str] | None = None,
                          requests_per_minute: int = 30,
                          allow_active: bool = False) -> dict:
    """A scope file shaped for a bug-bounty program.

    Authorisation is deliberately left unconfirmed: the operator must
    read the program policy and confirm it themselves.
    """
    headers = {}
    if handle:
        headers["X-Bug-Bounty"] = handle
    return {
        "name": f"{program} bug bounty",
        "targets": targets,
        "out_of_scope": out_of_scope or [],
        "authorisation_confirmed": False,
        "authorisation_note": (
            "TODO: read the program policy, then record the program name, "
            "policy URL and date here and set authorisation_confirmed true."),
        "allowed_modes": ["passive", "active"] if allow_active else ["passive"],
        "expires_at": "",
        "max_requests": 200,
        "requests_per_minute": requests_per_minute,
        "identifying_headers": headers,
        "program": {"platform": platform, "name": program,
                    "url": program_url, "handle": handle},
    }


def discover_subdomains(scope: Scope, domain: str, timeout: float = 20.0,
                        opener=None) -> dict:
    """Passive subdomain discovery from certificate transparency (crt.sh).

    Returns in-scope and excluded hostnames separately. Nothing is
    contacted on the target itself and nothing is scanned; the operator
    chooses what to assess next. `opener` is injectable for tests.
    """
    domain = domain.strip().lower().lstrip("*.")
    url = CRT_SH_URL.format(domain=urllib.parse.quote(domain))
    request = urllib.request.Request(
        url, headers={"User-Agent": "Redhaven (authorised assessment)",
                      "Accept": "application/json"})
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout) as response:
            entries = json.loads(response.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, TimeoutError, OSError,
            json.JSONDecodeError) as exc:
        return {"domain": domain, "in_scope": [], "excluded": [],
                "error": f"Certificate transparency lookup failed: {exc}"}
    names: set[str] = set()
    for entry in entries if isinstance(entries, list) else []:
        for field in ("name_value", "common_name"):
            for name in str(entry.get(field, "")).splitlines():
                name = name.strip().lower().lstrip("*.")
                if name == domain or name.endswith("." + domain):
                    names.add(name)
    in_scope, excluded = [], []
    for name in sorted(names):
        if scope.is_target_allowed(f"https://{name}/"):
            in_scope.append(name)
        else:
            excluded.append(name)
    return {"domain": domain, "in_scope": in_scope,
            "excluded": excluded, "error": ""}


def _sorted_findings(result) -> list:
    return sorted(result.findings,
                  key=lambda f: SEVERITY_ORDER.get(f.severity, 9))


def export_hackerone_markdown(result, program: dict | None = None) -> str:
    """One submission-ready markdown block per finding.

    Drafts only: the researcher reviews, reproduces and submits. Impact
    is stated conservatively from the evidence Redhaven actually saw.
    """
    program = program or {}
    lines = [f"# Redhaven findings — {result.engagement}", ""]
    if program.get("name"):
        lines.append(f"Program: {program['name']}"
                     + (f" ({program['platform']})" if program.get("platform") else ""))
    lines += [f"Target: {result.target}",
              f"Posture score: {result.posture_score}/100",
              "",
              "Each section below is a draft report. Verify and reproduce "
              "before submitting; do not submit automated output unchecked.",
              ""]
    for finding in _sorted_findings(result):
        lines += [
            "---", "",
            f"## [{finding.severity.upper()}] {finding.title}", "",
            "**Summary**", "",
            finding.title + (f" ({finding.reference})" if finding.reference else ""), "",
            "**Steps to reproduce**", "",
            f"1. Request the affected URL on {result.target}.",
            f"2. Observe: {finding.evidence}", "",
            "**Impact**", "",
            "Assessed from the evidence above only; no exploitation was "
            "performed. Confirm real-world impact before submitting.", "",
            "**Suggested remediation**", "",
            finding.remediation or "See program guidance.", "",
        ]
    return "\n".join(lines)


def export_csv(result) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["severity", "title", "agent", "target",
                     "evidence", "remediation"])
    for finding in _sorted_findings(result):
        writer.writerow([finding.severity, finding.title, finding.agent,
                         finding.target, finding.evidence,
                         finding.remediation])
    return buffer.getvalue()
