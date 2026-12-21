"""Browser/identity posture audits (v2.9.0).

Pure functions over values already fetched in scope: a CSP header,
Set-Cookie headers, cache headers, and an OIDC discovery document
the server volunteers. No traffic of their own, no exploitation —
a weak policy is reported with the concrete tightening step.
"""

from __future__ import annotations

import re


def _item(title, severity, evidence, remediation):
    return {"title": title, "severity": severity,
            "evidence": evidence, "remediation": remediation}


def parse_csp(header: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in header.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = tokens[1:]
    return directives


def audit_csp(header: str) -> list[dict]:
    """Grade a Content-Security-Policy that is present but weak.

    A missing CSP is already reported by the header check; this
    catches the common 'CSP in name only' policies.
    """
    if not header.strip():
        return []
    d = parse_csp(header)
    script = d.get("script-src", d.get("default-src", []))
    script_l = [s.lower() for s in script]
    out = []
    has_nonce_or_hash = any(
        s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
        for s in script_l)
    if "'unsafe-inline'" in script_l and not has_nonce_or_hash:
        out.append(_item(
            "CSP allows inline scripts ('unsafe-inline')", "medium",
            f"script-src permits 'unsafe-inline' with no nonce/hash: "
            f"{header[:200]}",
            "Move inline scripts to files or nonce them per response; "
            "'unsafe-inline' largely cancels CSP's XSS protection."))
    if "'unsafe-eval'" in script_l:
        out.append(_item(
            "CSP allows eval ('unsafe-eval')", "medium",
            "script-src permits 'unsafe-eval', so injected strings "
            "can become code.",
            "Remove 'unsafe-eval'; replace eval/new Function in your "
            "code or isolate the library that needs it."))
    if "*" in script_l:
        out.append(_item(
            "CSP script-src is a wildcard", "high",
            "script-src allows scripts from any origin (*).",
            "Allowlist the exact script origins you use, starting "
            "with 'self'."))
    if "data:" in script_l or "blob:" in script_l:
        out.append(_item(
            "CSP allows data:/blob: scripts", "low",
            "script-src includes data: or blob:, which attackers "
            "can use to smuggle script past origin checks.",
            "Remove data:/blob: from script-src unless a named "
            "feature truly needs it."))
    if "object-src" not in d and "'none'" not in [
            s.lower() for s in d.get("default-src", [])]:
        out.append(_item(
            "CSP has no object-src restriction", "low",
            "No object-src directive (and default-src is not "
            "'none'), so plugin/object content is unrestricted.",
            "Add object-src 'none' unless you embed plugin content."))
    if "base-uri" not in d:
        out.append(_item(
            "CSP has no base-uri restriction", "low",
            "No base-uri directive: an injected <base> tag could "
            "re-point every relative URL on the page.",
            "Add base-uri 'self'."))
    return out


def audit_cookies(set_cookies: list[str], https: bool) -> list[dict]:
    """Prefix/SameSite/lifetime checks beyond the generic flag check."""
    out = []
    for header in set_cookies:
        pair, _, attrs = header.partition(";")
        name = pair.split("=", 1)[0].strip()
        lowered = attrs.lower()
        if name.startswith("__Host-"):
            problems = []
            if "secure" not in lowered:
                problems.append("no Secure")
            if "path=/" not in lowered.replace(" ", ""):
                problems.append("Path is not /")
            if "domain=" in lowered:
                problems.append("Domain attribute present")
            if problems:
                out.append(_item(
                    "Cookie __Host- prefix rules broken", "medium",
                    f"{name}: {', '.join(problems)}. Browsers reject "
                    "or weaken __Host- cookies that break the rules.",
                    "__Host- cookies must be Secure, Path=/ and have "
                    "no Domain attribute."))
        if name.startswith("__Secure-") and "secure" not in lowered:
            out.append(_item(
                "Cookie __Secure- prefix without Secure", "medium",
                f"{name} uses the __Secure- prefix but is set "
                "without the Secure attribute.",
                "Add Secure, or drop the prefix."))
        if "samesite=none" in lowered.replace(" ", "") \
                and "secure" not in lowered:
            out.append(_item(
                "Cookie SameSite=None without Secure", "medium",
                f"{name} is cross-site (SameSite=None) but not "
                "Secure, so it can travel over plain HTTP.",
                "SameSite=None cookies must also be Secure; prefer "
                "SameSite=Lax unless cross-site embedding needs it."))
        max_age = re.search(r"max-age=(\d+)", lowered)
        if max_age and int(max_age.group(1)) > 400 * 24 * 3600:
            out.append(_item(
                "Cookie lifetime over 400 days", "low",
                f"{name} Max-Age is {max_age.group(1)}s "
                "(>400 days, beyond browser caps).",
                "Cap cookie lifetimes at 400 days or less; rotate "
                "session identifiers far sooner."))
    return out


def audit_cache(headers: dict, has_password_form: bool,
                has_set_cookie: bool) -> list[dict]:
    cache = headers.get("cache-control", "").lower()
    public = "public" in cache and "no-store" not in cache \
        and "private" not in cache
    out = []
    if public and has_password_form:
        out.append(_item(
            "Login page marked publicly cacheable", "medium",
            f"Cache-Control: {headers.get('cache-control', '')} on "
            "a page with a password form.",
            "Send Cache-Control: no-store on login/account pages "
            "so shared caches never store them."))
    if public and has_set_cookie:
        out.append(_item(
            "Publicly cacheable response sets cookies", "medium",
            f"Cache-Control: {headers.get('cache-control', '')} "
            "with Set-Cookie: a shared cache may serve one "
            "visitor's cookie-bearing response to another.",
            "Use private/no-store on any response that sets "
            "cookies, or strip Set-Cookie at the cache."))
    return out


def audit_oidc(data: dict) -> list[dict]:
    """Audit an OIDC/OAuth discovery document the server publishes."""
    out = []
    response_types = [str(r).lower()
                      for r in data.get("response_types_supported", [])]
    if any("token" in r.split() for r in response_types):
        out.append(_item(
            "OIDC implicit flow enabled", "medium",
            f"response_types_supported includes implicit types: "
            f"{', '.join(response_types[:6])}. Tokens in URLs leak "
            "via history, logs and referrers.",
            "Disable implicit/hybrid token response types; use "
            "authorisation code flow with PKCE."))
    grants = [str(g).lower()
              for g in data.get("grant_types_supported", [])]
    if "password" in grants:
        out.append(_item(
            "OAuth password grant enabled", "medium",
            "grant_types_supported includes 'password' (resource "
            "owner password credentials), training users to hand "
            "passwords to clients.",
            "Disable the password grant; use authorisation code "
            "flow with PKCE."))
    algs = [str(a).lower() for a in
            data.get("id_token_signing_alg_values_supported", [])]
    if "none" in algs:
        out.append(_item(
            "OIDC allows unsigned ID tokens (alg=none)", "high",
            "id_token_signing_alg_values_supported includes 'none'.",
            "Remove 'none'; sign ID tokens with RS256/ES256 and "
            "publish keys via jwks_uri."))
    methods = [str(m).upper() for m in
               data.get("code_challenge_methods_supported", [])]
    if data.get("authorization_endpoint") and "S256" not in methods:
        out.append(_item(
            "OIDC PKCE S256 not advertised", "low",
            "code_challenge_methods_supported does not list S256"
            + (f" (lists {', '.join(methods)})" if methods
               else " (absent)"),
            "Enable PKCE with S256 for all public clients."))
    for key in ("issuer", "authorization_endpoint", "token_endpoint",
                "jwks_uri"):
        value = str(data.get(key, ""))
        if value.startswith("http://"):
            out.append(_item(
                "OIDC endpoint over plain HTTP", "high",
                f"{key} is {value}.",
                "Serve every OIDC endpoint over HTTPS only."))
            break
    return out
