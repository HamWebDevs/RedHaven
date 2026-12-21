"""Redhaven's built-in local brain.

A small deterministic reasoning engine that ships inside Redhaven — no
model download, no API key, runs on old hardware. It reads the surface
map and findings, forms hypotheses with confidence scores, chains
findings into attack paths, and ranks what a researcher should verify
next. The optional LLM provider (llm.py) can draft prose on top; the
brain itself never needs one.

It reasons only about evidence already gathered. Hypotheses are
labelled as hypotheses until a verification probe confirms them.
"""

from __future__ import annotations

REDIRECT_PARAMS = {"url", "redirect", "next", "return", "returnurl",
                   "return_url", "goto", "dest", "destination", "redir",
                   "continue", "target", "link"}
REFLECT_PARAMS = {"q", "query", "search", "s", "keyword", "term", "name",
                  "input", "text", "comment", "title", "message"}
INJECTION_PARAMS = {"id", "user_id", "userid", "post", "page_id", "cat",
                    "category", "item", "product", "order", "account"}
TRAVERSAL_PARAMS = {"file", "filename", "path", "page", "template",
                    "include", "doc", "document", "download", "view"}
SSRF_PARAMS = {"url", "uri", "callback", "webhook", "fetch", "proxy",
               "image", "img", "src", "feed", "import", "remote"}

# Finding-title fragments that chain into known attack paths.
ATTACK_PATHS = [
    ("Credential attack path",
     ["usernames enumerable", "login page publicly reachable"],
     "Enumerated usernames plus a public login page enable targeted "
     "password guessing; add rate limiting, 2FA and hide usernames."),
    ("Session theft path",
     ["cors reflects any origin with credentials", "cookie"],
     "Credentialed CORS reflection can let a hostile site read "
     "authenticated responses; allowlist origins and harden cookies."),
    ("Secrets-to-compromise path",
     ["exposed .env", "xml-rpc"],
     "Leaked environment secrets plus an enabled XML-RPC endpoint "
     "shorten the path to full site compromise; rotate secrets first."),
    ("Known-vulnerability path",
     ["vulnerable to", "version disclosed"],
     "A disclosed version with a known vulnerability is the fastest "
     "route in; update the component before anything else."),
    ("Phishing path",
     ["password form submits over http", "open redirect"],
     "Clear-text credential forms plus an open redirect make "
     "convincing phishing trivial; enforce HTTPS and allowlist redirects."),
]


def form_hypotheses(surface: dict, findings: list) -> list[dict]:
    """Hypotheses worth verifying, ranked by confidence."""
    hypotheses = []
    params = set(surface.get("parameters", []))
    redirect_params = sorted(params & REDIRECT_PARAMS)
    if redirect_params:
        hypotheses.append({
            "id": "open-redirect",
            "title": "Possible open redirect",
            "confidence": 0.55,
            "evidence": f"Redirect-like parameter(s): "
                        f"{', '.join(redirect_params)}",
            "verify": "active probe: set the parameter to an external "
                      "URL and watch the Location header",
            "params": redirect_params,
        })
    ssrf_params = sorted(params & SSRF_PARAMS)
    if ssrf_params:
        hypotheses.append({
            "id": "ssrf",
            "title": "Possible server-side request forgery (SSRF)",
            "confidence": 0.4,
            "evidence": f"URL-fetching parameter(s): "
                        f"{', '.join(ssrf_params)}",
            "verify": "active probe: point the parameter at an "
                      "operator-owned callback listener and watch "
                      "for a server-side hit",
            "params": ssrf_params,
        })
    reflect_params = sorted(params & REFLECT_PARAMS)
    if reflect_params:
        hypotheses.append({
            "id": "reflected-input",
            "title": "Possible reflected input (XSS surface)",
            "confidence": 0.45,
            "evidence": f"Search/input parameter(s): "
                        f"{', '.join(reflect_params)}",
            "verify": "active probe: send a unique harmless marker and "
                      "check whether it reflects unescaped",
            "params": reflect_params,
        })
        hypotheses.append({
            "id": "ssti",
            "title": "Possible server-side template injection",
            "confidence": 0.3,
            "evidence": f"Input parameter(s) rendered server-side: "
                        f"{', '.join(reflect_params)} (Formbox-class: "
                        "form answers compiled as templates)",
            "verify": "active probe: harmless arithmetic "
                      "{{913*7}} should not evaluate to 6391",
            "params": reflect_params,
        })
    injection_params = sorted(params & INJECTION_PARAMS)
    if injection_params:
        hypotheses.append({
            "id": "error-injection",
            "title": "Possible database error disclosure (injection surface)",
            "confidence": 0.4,
            "evidence": f"Identifier parameter(s): "
                        f"{', '.join(injection_params)}",
            "verify": "active probe: a single quote in the parameter "
                      "and watch for database error signatures",
            "params": injection_params,
        })
    traversal_params = sorted(params & TRAVERSAL_PARAMS)
    if traversal_params:
        hypotheses.append({
            "id": "path-traversal",
            "title": "Possible path traversal surface",
            "confidence": 0.4,
            "evidence": f"File/path parameter(s): "
                        f"{', '.join(traversal_params)}",
            "verify": "active probe: a traversal sequence toward a "
                      "well-known marker file, signature-checked only",
            "params": traversal_params,
        })
    if surface.get("api_paths"):
        hypotheses.append({
            "id": "api-surface",
            "title": "API surface worth manual review",
            "confidence": 0.6,
            "evidence": "API-ish paths: "
                        + ", ".join(surface["api_paths"][:6]),
            "verify": "review authentication and object-level "
                      "authorisation (IDOR/BOLA) on each endpoint",
            "params": [],
        })
    titles = " | ".join(f.title.lower() for f in findings)
    if "cookie" in titles and "httponly" in titles:
        hypotheses.append({
            "id": "session-cookie",
            "title": "Session cookie may be script-readable",
            "confidence": 0.7,
            "evidence": "Cookie flag findings present",
            "verify": "confirm HttpOnly/Secure/SameSite on the session "
                      "cookie in an authenticated session",
            "params": [],
        })
    hypotheses.sort(key=lambda h: -h["confidence"])
    return hypotheses


def attack_paths(findings: list) -> list[dict]:
    titles = [f.title.lower() for f in findings]
    paths = []
    for name, fragments, advice in ATTACK_PATHS:
        matched = [frag for frag in fragments
                   if any(frag in title for title in titles)]
        if len(matched) == len(fragments):
            paths.append({"name": name, "matched": matched,
                          "advice": advice, "complete": True})
        elif matched:
            paths.append({"name": name, "matched": matched,
                          "advice": advice, "complete": False})
    paths.sort(key=lambda p: (not p["complete"], p["name"]))
    return paths


def risk_ranking(findings: list) -> list[dict]:
    """Exploitability x impact ranking, worst first."""
    severity_weight = {"critical": 5, "high": 4, "medium": 3,
                       "low": 2, "info": 1}
    ranked = []
    for finding in findings:
        title = finding.title.lower()
        exploitability = severity_weight.get(finding.severity, 1)
        if any(k in title for k in ("unauthenticated", "exposed",
                                    "reflects any origin", "enumerable")):
            exploitability += 2
        if any(k in title for k in ("file upload", "privilege escalation",
                                    ".env", "credentials")):
            exploitability += 2
        ranked.append({"title": finding.title,
                       "severity": finding.severity,
                       "risk_score": exploitability
                       * severity_weight.get(finding.severity, 1)})
    ranked.sort(key=lambda r: -r["risk_score"])
    return ranked


def analyse(surface: dict, findings: list) -> dict:
    return {
        "engine": "redhaven-local-brain (deterministic, no model)",
        "hypotheses": form_hypotheses(surface, findings),
        "attack_paths": attack_paths(findings),
        "risk_ranking": risk_ranking(findings)[:10],
    }
