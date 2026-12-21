"""Specialist agents.

MVP roster (the Decepticon-style architecture, scoped to web/WordPress):
  - ReconAgent        DNS, TLS, headers, cookies, robots/sitemap
  - WebWordPressAgent WordPress fingerprinting + exposure checks
  - AnalystAgent      dedupe, scoring, summary, next steps

All checks are non-destructive GET requests against allowlisted targets.
Anything that probes for exposed secrets/backups only runs in active mode
with explicit operator approval for that run.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urlparse

from .http_client import (
    SafeHttpClient,
    analyse_redirect_chain,
    grade_tls,
    join_url,
    probe_tls_versions,
    resolve_host,
    tls_certificate,
)
from .models import (
    SEVERITY_DEDUCTION,
    SEVERITY_ORDER,
    AuditEvent,
    Finding,
    Observation,
)
from .scope import Scope
from .brain import analyse as brain_analyse
from .surface import mine_surface
from .vulns import load_dataset, match_vulnerabilities

SECURITY_HEADERS = {
    "strict-transport-security": ("medium", "Add Strict-Transport-Security (HSTS) so browsers only use HTTPS."),
    "content-security-policy": ("medium", "Add a Content-Security-Policy to limit script injection impact."),
    "x-content-type-options": ("low", "Add X-Content-Type-Options: nosniff."),
    "x-frame-options": ("low", "Add X-Frame-Options or a CSP frame-ancestors rule to prevent clickjacking."),
    "referrer-policy": ("low", "Add a Referrer-Policy such as strict-origin-when-cross-origin."),
    "permissions-policy": ("low", "Add a Permissions-Policy to disable unused browser features."),
}

# Active-mode only: (path, severity, title, content signature, remediation)
EXPOSURE_PROBES = [
    ("/.env", "critical", "Exposed .env file", r"(?m)^[A-Z0-9_]+\s*=",
     "Remove the .env file from the web root, rotate every secret in it, and block dotfiles at the server."),
    ("/.git/HEAD", "critical", "Exposed .git directory", r"^ref:\s",
     "Remove .git from the web root and block dot-directories; treat source and history as disclosed."),
    ("/wp-config.php.bak", "critical", "Exposed wp-config backup", r"DB_(NAME|USER|PASSWORD)",
     "Delete backup copies of wp-config.php from the web root and rotate database credentials and salts."),
    ("/backup.zip", "high", "Exposed backup archive", r"^PK\x03\x04",
     "Move backups outside the web root or behind authentication."),
    ("/.DS_Store", "low", "Exposed .DS_Store file", r"Bud1",
     "Remove .DS_Store files from deployments; they leak directory listings."),
    ("/wp-content/uploads/", "medium", "Uploads directory listing enabled", r"Index of /",
     "Disable directory listing (Options -Indexes) so uploaded files cannot be enumerated."),
]


@dataclass
class AgentContext:
    scope: Scope
    client: SafeHttpClient
    target: str
    mode: str = "passive"
    observations: list[Observation] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    audit: list[AuditEvent] = field(default_factory=list)
    homepage_body: str = ""
    homepage_headers: dict = field(default_factory=dict)
    homepage_redirect_chain: list = field(default_factory=list)
    tls_summary: dict = field(default_factory=dict)
    tls_error: str = ""
    surface: dict = field(default_factory=dict)
    # Optional live-activity callback: receives one dict per event as it
    # happens (audit, observation, finding). Used by the web workspace SSE
    # stream; the CLI/MCP/monitor paths leave it unset.
    on_event: Callable[[dict], None] | None = None
    # Which objective this fresh context belongs to ("" outside the
    # orchestrator). Events are tagged with it so live streams can group
    # activity by objective.
    objective_id: str = ""
    # Shared across the fresh per-objective contexts of one engagement so
    # event sequence numbers stay monotonic even though contexts do not.
    _event_counter: list = field(default_factory=lambda: [0], repr=False)

    def emit(self, kind: str, agent: str, message: str, **extra) -> None:
        if self.on_event is None:
            return
        self._event_counter[0] += 1
        self.on_event({"seq": self._event_counter[0], "kind": kind,
                       "agent": agent, "message": message,
                       "target": self.target,
                       "objective_id": self.objective_id, **extra})

    def observe(self, agent: str, label: str, value: str) -> None:
        self.observations.append(Observation(agent, self.target, label, value))
        self.emit("observation", agent, f"{label}: {value}", label=label, value=value)

    def finding(self, agent: str, title: str, severity: str, evidence: str,
                remediation: str, reference: str = "") -> None:
        finding = Finding(title=title, severity=severity, agent=agent,
                          target=self.target, evidence=evidence,
                          remediation=remediation, reference=reference)
        self.findings.append(finding)
        self.emit("finding", agent, f"[{severity.upper()}] {title}",
                  severity=severity, title=title, finding_id=finding.id)

    def log(self, agent: str, action: str, detail: str) -> None:
        self.audit.append(AuditEvent(agent, action, detail))
        self.emit("audit", agent, detail, action=action)


class ReconAgent:
    name = "recon"
    role = "DNS, TLS, HTTP headers, cookies and public files"

    def run(self, ctx: AgentContext) -> None:
        parsed = urlparse(ctx.target)
        host = parsed.hostname or ""
        ctx.log(self.name, "start", f"Recon against {ctx.target}")

        addresses = resolve_host(host)
        if addresses:
            ctx.observe(self.name, "DNS addresses", ", ".join(addresses))
        else:
            ctx.finding(self.name, "Hostname does not resolve", "info",
                        f"No DNS answer for {host}.",
                        "Check DNS records; if this is a lab target, confirm it is running.")

        if parsed.scheme == "https":
            self._check_tls(ctx, host, parsed.port or 443)
        elif parsed.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
            ctx.finding(self.name, "Site served over plain HTTP", "high",
                        f"Target URL uses http:// ({ctx.target}).",
                        "Serve the site over HTTPS and redirect HTTP to HTTPS.")

        home = ctx.client.fetch(ctx.target)
        ctx.log(self.name, "fetch", f"GET {ctx.target} -> {home.status or home.error}")
        ctx.homepage_redirect_chain = [hop.to_dict() for hop in home.redirect_chain]
        for hop in home.redirect_chain:
            ctx.log(self.name, "redirect",
                    f"{hop.status} {hop.from_url} -> {hop.to_url}")
        self._check_redirect_chain(ctx, home)
        if ctx.tls_error:
            if home.error or home.status == 0:
                ctx.finding(
                    self.name, "TLS handshake failed", "high",
                    ctx.tls_error,
                    "Fix the certificate chain/hostname so browsers "
                    "and clients trust the site.")
            else:
                ctx.observe(
                    self.name, "TLS direct probe inconclusive",
                    f"Direct TLS handshake failed ({ctx.tls_error}) "
                    f"but the HTTPS homepage returned {home.status}; "
                    "this usually means the scanner network "
                    "intercepts direct sockets. Not counted as a "
                    "site finding.")
        if home.error:
            if "out-of-scope" not in home.error:
                ctx.finding(self.name, "Target unreachable", "info",
                            home.error,
                            "Confirm the target is up and reachable from the scanner network.")
            return
        ctx.homepage_body = home.body
        ctx.homepage_headers = home.headers
        ctx.observe(self.name, "Homepage status", str(home.status))
        if home.final_url != ctx.target:
            ctx.observe(self.name, "Redirects to", home.final_url)

        self._check_headers(ctx, home.headers)
        self._check_cookies(ctx, home.headers)
        self._check_posture(ctx, home)
        self._mine_surface(ctx, home.final_url or ctx.target, home.body)
        self._scan_scripts(ctx)
        self._check_takeover(ctx, home.body)

        for path, label in [("/robots.txt", "robots.txt"), ("/sitemap.xml", "sitemap.xml")]:
            resp = ctx.client.fetch(join_url(ctx.target, path))
            ctx.log(self.name, "fetch", f"GET {path} -> {resp.status}")
            if resp.ok and resp.body.strip():
                ctx.observe(self.name, label, f"present ({len(resp.body)} bytes)")
                if path == "/robots.txt":
                    disallowed = re.findall(r"(?im)^Disallow:\s*(\S+)", resp.body)
                    interesting = [d for d in disallowed if any(
                        k in d.lower() for k in ("admin", "backup", "private", "config", "wp-"))]
                    if interesting:
                        ctx.observe(self.name, "robots.txt sensitive paths",
                                    ", ".join(interesting[:10]))

        security_txt = ctx.client.fetch(join_url(ctx.target, "/.well-known/security.txt"))
        ctx.log(self.name, "fetch", f"GET /.well-known/security.txt -> {security_txt.status}")
        if security_txt.ok and "Contact:" in security_txt.body:
            ctx.observe(self.name, "security.txt", "present with a contact")
        else:
            ctx.finding(self.name, "No security.txt contact file", "info",
                        "/.well-known/security.txt is missing or has no Contact field.",
                        "Publish a security.txt so researchers can report issues to you "
                        "instead of giving up or going public.")

        if ctx.target.startswith("https://"):
            mixed = sorted(set(re.findall(
                r"""(?:src|href)=["'](http://[^"']+)""", ctx.homepage_body)))
            if mixed:
                ctx.finding(self.name, "Mixed content on HTTPS page", "medium",
                            f"Homepage loads {len(mixed)} asset(s) over HTTP, "
                            f"e.g. {mixed[0]}",
                            "Serve every asset over HTTPS; mixed content can be "
                            "tampered with and breaks the padlock.")

    def _check_posture(self, ctx: AgentContext, home) -> None:
        """CSP depth, cookie prefixes, cache rules, email auth."""
        from .emailauth import check_email_auth
        from .posture import audit_cache, audit_cookies, audit_csp
        items = []
        items += audit_csp(home.headers.get(
            "content-security-policy", ""))
        items += audit_cookies(
            home.set_cookies, ctx.target.startswith("https://"))
        items += audit_cache(
            home.headers,
            has_password_form='type="password"' in home.body.lower()
            or "type='password'" in home.body.lower(),
            has_set_cookie=bool(home.set_cookies))
        host = (urlparse(ctx.target).hostname or "").lower()
        items += check_email_auth(host)
        for item in items:
            ctx.finding(self.name, item["title"], item["severity"],
                        item["evidence"], item["remediation"])

    def _mine_surface(self, ctx: AgentContext, base_url: str,
                      body: str) -> None:
        """Passive surface map from the homepage already fetched."""
        surface = mine_surface(base_url, body)
        ctx.surface = surface
        ctx.observe(self.name, "Surface: internal links",
                    str(len(surface["internal_links"])))
        if surface["parameters"]:
            ctx.observe(self.name, "Surface: query parameters",
                        ", ".join(surface["parameters"][:20]))
        if surface["api_paths"]:
            ctx.observe(self.name, "Surface: API-ish paths",
                        ", ".join(surface["api_paths"][:15]))
        if surface["scripts"]:
            ctx.observe(self.name, "Surface: scripts",
                        str(len(surface["scripts"])))
        base_host = (urlparse(base_url).hostname or "").lower()
        for form in surface["forms"]:
            action = form["action"]
            action_host = (urlparse(action).hostname or "").lower()
            if form["has_password"] and action.startswith("http://"):
                ctx.finding(
                    self.name, "Password form submits over HTTP", "high",
                    f"Login/password form posts to {action}.",
                    "Serve the form and its action over HTTPS only.")
            elif form["has_password"] and action_host not in ("", base_host):
                ctx.finding(
                    self.name, "Password form posts to another host",
                    "medium",
                    f"Password form action is {action} "
                    f"(page host {base_host}).",
                    "Confirm this is your identity provider; otherwise "
                    "keep credential forms on your own domain.")

    def _scan_scripts(self, ctx: AgentContext) -> None:
        """Passive JS secrets/supply-chain scan of same-host scripts."""
        from .jsscan import scan_js
        base_host = (urlparse(ctx.target).hostname or "").lower()
        scripts = [s for s in ctx.surface.get("scripts", [])
                   if (urlparse(s).hostname or "").lower() == base_host]
        for url in scripts[:6]:
            resp = ctx.client.fetch(url)
            ctx.log(self.name, "fetch", f"GET {urlparse(url).path} "
                    f"(JS scan) -> {resp.status}")
            if not resp.ok:
                continue
            for item in scan_js(url, resp.body):
                ctx.finding(self.name, item["title"], item["severity"],
                            item["evidence"], item["remediation"])
        external = [s for s in ctx.surface.get("scripts", [])
                    if (urlparse(s).hostname or "").lower() not in
                    ("", base_host)]
        if external:
            ctx.observe(self.name, "External scripts",
                        f"{len(external)} third-party script(s); "
                        "ensure Subresource Integrity where pinned")

    def _check_takeover(self, ctx: AgentContext, body: str) -> None:
        from .takeover import check_takeover
        host = (urlparse(ctx.target).hostname or "").lower()
        if not host or host in ("localhost",) or \
                host.replace(".", "").isdigit():
            return
        item = check_takeover(host, body)
        if item:
            ctx.finding(self.name, item["title"], item["severity"],
                        item["evidence"], item["remediation"])

    def _check_tls(self, ctx: AgentContext, host: str, port: int) -> None:
        """Certificate checks plus TLS version/cipher grading.

        Every handshake (certificate fetch + one probe per TLS version)
        costs one request-budget unit and only touches the allowlisted
        target host/port. Probes are audit-logged individually.
        """
        cert: dict = {}
        if ctx.client.spend_budget():
            ctx.log(self.name, "tls", f"TLS certificate handshake with {host}:{port}")
            cert = tls_certificate(host, port, timeout=ctx.client.timeout)
        else:
            cert = {"error": "not tested: request budget exhausted"}
        if "error" in cert:
            # Defer judgement until the HTTPS homepage fetch: a direct
            # socket can fail through intercepting proxies while the
            # site itself is perfectly healthy over HTTPS.
            ctx.tls_error = cert["error"]
        else:
            ctx.observe(self.name, "TLS protocol", cert["protocol"])
            ctx.observe(self.name, "Certificate expires", cert["not_after"])
            ctx.observe(self.name, "Certificate issuer", cert["issuer"])
            expiry = _parse_cert_date(cert["not_after"])
            if expiry:
                days = (expiry - datetime.now(timezone.utc)).days
                if days < 0:
                    ctx.finding(self.name, "TLS certificate expired", "critical",
                                f"Certificate expired {cert['not_after']}.",
                                "Renew the certificate immediately and automate renewal.")
                elif days <= 21:
                    ctx.finding(self.name, "TLS certificate expiring soon", "medium",
                                f"Certificate expires in {days} day(s): {cert['not_after']}.",
                                "Renew now and enable automatic renewal/alerts.")

        versions = probe_tls_versions(
            host, port, timeout=min(ctx.client.timeout, 5.0),
            budget=ctx.client.spend_budget)
        for label, result in versions.items():
            ctx.log(self.name, "tls-probe",
                    f"{label} pinned handshake with {host}:{port}: "
                    f"{result['status']} ({result['detail']})")
        cipher = cert.get("cipher", "")
        cipher_bits = int(cert.get("cipher_bits", 0) or 0)
        if not cipher:  # verified handshake failed; use best accepted probe
            for label in ("TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"):
                if versions.get(label, {}).get("cipher"):
                    cipher = versions[label]["cipher"]
                    break
        graded = grade_tls(versions, cipher, cipher_bits)
        for label, value in graded["observations"]:
            ctx.observe(self.name, label, value)
        for severity, title, evidence, remediation in graded["findings"]:
            ctx.finding(self.name, title, severity, evidence, remediation,
                        "https://www.rfc-editor.org/rfc/rfc8996")
        ctx.tls_summary = {
            "grade": graded["grade"],
            "protocol": cert.get("protocol", ""),
            "cipher": cipher,
            "cipher_bits": cipher_bits,
            "certificate_expires": cert.get("not_after", ""),
            "certificate_issuer": cert.get("issuer", ""),
            "versions": versions,
        }

    def _check_redirect_chain(self, ctx: AgentContext, home) -> None:  # noqa: ANN001
        analysis = analyse_redirect_chain(home.redirect_chain)
        for label, value in analysis["observations"]:
            ctx.observe(self.name, label, value)
        for severity, title, evidence, remediation in analysis["findings"]:
            ctx.finding(self.name, title, severity, evidence, remediation)
        if "out-of-scope" in home.error:
            ctx.finding(
                self.name, "Homepage redirects out of scope (blocked)", "medium",
                f"{home.error}. The redirect was recorded but not followed, "
                "because the destination is not in the authorised allowlist.",
                "If the destination is yours, add it to the scope and "
                "re-scan; otherwise fix the homepage redirect so visitors "
                "stay on the intended host.")

    def _check_headers(self, ctx: AgentContext, headers: dict) -> None:
        for header, (severity, remediation) in SECURITY_HEADERS.items():
            if header == "strict-transport-security" and not ctx.target.startswith("https://"):
                continue
            if header not in headers:
                ctx.finding(self.name, f"Missing security header: {header}", severity,
                            f"Homepage response has no {header} header.",
                            remediation,
                            "https://owasp.org/www-project-secure-headers/")
        server = headers.get("server", "")
        if server and re.search(r"\d+\.\d+", server):
            ctx.finding(self.name, "Server version disclosed", "low",
                        f"Server header: {server}",
                        "Remove version numbers from the Server header to slow fingerprinting.")
        powered = headers.get("x-powered-by", "")
        if powered:
            ctx.finding(self.name, "X-Powered-By disclosed", "low",
                        f"X-Powered-By header: {powered}",
                        "Remove the X-Powered-By header.")
        hsts = headers.get("strict-transport-security", "")
        if hsts:
            max_age = re.search(r"max-age=(\d+)", hsts)
            if not max_age or int(max_age.group(1)) < 31_536_000:
                ctx.finding(self.name, "HSTS max-age is weak", "low",
                            f"Strict-Transport-Security: {hsts}",
                            "Raise HSTS max-age to at least 31536000 (one year) "
                            "once HTTPS is confirmed stable.")

    def _check_cookies(self, ctx: AgentContext, headers: dict) -> None:
        cookie = headers.get("set-cookie", "")
        if not cookie:
            return
        lowered = cookie.lower()
        missing = [flag for flag in ("httponly", "samesite") if flag not in lowered]
        if ctx.target.startswith("https://") and "secure" not in lowered:
            missing.append("secure")
        if missing:
            ctx.finding(self.name, "Cookie missing protective flags", "medium",
                        f"Set-Cookie is missing: {', '.join(missing)}.",
                        "Set HttpOnly, SameSite and (on HTTPS) Secure on session cookies.")


class WebWordPressAgent:
    name = "web-wordpress"
    role = "WordPress fingerprinting, REST API and exposure checks"

    def run(self, ctx: AgentContext) -> None:
        ctx.log(self.name, "start", f"Web/WordPress checks against {ctx.target}")
        body = ctx.homepage_body
        is_wordpress = any(marker in body for marker in
                           ("wp-content/", "wp-includes/", "/wp-json/"))
        generator = re.search(
            r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([\d.]+)?',
            body, re.IGNORECASE)
        if generator:
            is_wordpress = True
            version = generator.group(1) or "unknown"
            ctx.observe(self.name, "WordPress version (generator meta)", version)
            ctx.finding(self.name, "WordPress version disclosed in generator meta", "low",
                        f"Generator meta advertises WordPress {version}.",
                        "Remove the generator meta tag; keep WordPress core updated.")
        ctx.observe(self.name, "WordPress detected", "yes" if is_wordpress else "no")

        if is_wordpress:
            if generator and generator.group(1):
                self._report_vuln(ctx, "core", "wordpress", generator.group(1))
            self._check_components(ctx)
            self._check_rest_api(ctx)
            self._check_xmlrpc(ctx)
            self._check_readme(ctx)
            self._check_login(ctx)

        from .apisurface import (check_ai_surface, check_api_surface,
                                 check_identity_surface)
        check_api_surface(ctx, self.name)
        check_ai_surface(ctx, self.name)
        check_identity_surface(ctx, self.name)
        if ctx.mode == "active":
            self._check_cors(ctx)
            self._check_methods(ctx)
            self._check_exposures(ctx)
        else:
            ctx.log(self.name, "skip",
                    "Exposure probes skipped: passive mode (active needs approval).")

    def _report_vuln(self, ctx: AgentContext, entry_type: str, slug: str,
                     version: str) -> None:
        for entry in match_vulnerabilities(
                entry_type, slug, version, load_dataset()):
            cve = f" ({entry.cve})" if entry.cve else ""
            ctx.finding(
                self.name, entry.title, entry.severity,
                f"Detected {entry.name} {version}, below fixed version "
                f"{entry.fixed_in}{cve}. Dataset source: {entry.source_note}",
                entry.remediation)

    def _check_components(self, ctx: AgentContext) -> None:
        """Fingerprint plugins/themes from asset URLs, confirm versions from
        their public readme/style files, and match the vuln dataset."""
        found: dict[tuple[str, str], str] = {}
        for kind, slug, version in re.findall(
                r"wp-content/(plugins|themes)/([a-z0-9][a-z0-9\-_]*)/"
                r"[^\"'\s]*?(?:\?ver=([\d.]+))?",
                ctx.homepage_body, re.IGNORECASE):
            key = ("plugin" if kind == "plugins" else "theme", slug.lower())
            if version or key not in found:
                found[key] = version or found.get(key, "")

        for (kind, slug), version in sorted(found.items())[:12]:
            if kind == "plugin":
                resp = ctx.client.fetch(
                    join_url(ctx.target, f"/wp-content/plugins/{slug}/readme.txt"))
                ctx.log(self.name, "fetch",
                        f"GET /wp-content/plugins/{slug}/readme.txt -> {resp.status}")
                if resp.ok:
                    stable = re.search(r"(?im)^Stable tag:\s*([\d.]+)", resp.body)
                    if stable:
                        version = stable.group(1)
            else:
                resp = ctx.client.fetch(
                    join_url(ctx.target, f"/wp-content/themes/{slug}/style.css"))
                ctx.log(self.name, "fetch",
                        f"GET /wp-content/themes/{slug}/style.css -> {resp.status}")
                if resp.ok:
                    declared = re.search(r"(?im)^Version:\s*([\d.]+)", resp.body)
                    if declared:
                        version = declared.group(1)
            ctx.observe(self.name, f"{kind}: {slug}",
                        f"version {version}" if version else "version unknown")
            if version:
                self._report_vuln(ctx, kind, slug, version)

    def _check_rest_api(self, ctx: AgentContext) -> None:
        resp = ctx.client.fetch(join_url(ctx.target, "/wp-json/"))
        ctx.log(self.name, "fetch", f"GET /wp-json/ -> {resp.status}")
        if not resp.ok:
            return
        try:
            data = json.loads(resp.body)
        except json.JSONDecodeError:
            return
        namespaces = data.get("namespaces", [])
        if namespaces:
            ctx.observe(self.name, "REST API namespaces", ", ".join(namespaces[:20]))
        if ctx.mode == "active":
            users = ctx.client.fetch(join_url(ctx.target, "/wp-json/wp/v2/users"))
            ctx.log(self.name, "fetch", f"GET /wp-json/wp/v2/users -> {users.status}")
            if users.ok:
                try:
                    people = json.loads(users.body)
                except json.JSONDecodeError:
                    people = []
                if isinstance(people, list) and people:
                    names = ", ".join(str(p.get("slug", "?")) for p in people[:10]
                                      if isinstance(p, dict))
                    ctx.finding(
                        self.name, "WordPress usernames enumerable via REST API", "medium",
                        f"/wp-json/wp/v2/users lists accounts: {names}.",
                        "Restrict the users endpoint for unauthenticated visitors "
                        "(security plugin or a rest_pre_dispatch filter) and use "
                        "display names that differ from login names.")

    def _check_xmlrpc(self, ctx: AgentContext) -> None:
        resp = ctx.client.fetch(join_url(ctx.target, "/xmlrpc.php"))
        ctx.log(self.name, "fetch", f"GET /xmlrpc.php -> {resp.status}")
        if resp.status in {200, 405} and "XML-RPC" in resp.body:
            ctx.finding(self.name, "XML-RPC endpoint enabled", "medium",
                        "/xmlrpc.php responds to requests.",
                        "Disable XML-RPC if Jetpack/the mobile app do not need it; "
                        "it is a common brute-force and pingback-abuse vector.")

    def _check_readme(self, ctx: AgentContext) -> None:
        resp = ctx.client.fetch(join_url(ctx.target, "/readme.html"))
        ctx.log(self.name, "fetch", f"GET /readme.html -> {resp.status}")
        if resp.ok and "WordPress" in resp.body:
            version = re.search(r"Version\s+([\d.]+)", resp.body)
            ctx.finding(self.name, "WordPress readme.html exposed", "low",
                        f"/readme.html is public"
                        + (f" and shows version {version.group(1)}." if version else "."),
                        "Delete readme.html from the web root after install/update.")

    def _check_login(self, ctx: AgentContext) -> None:
        resp = ctx.client.fetch(join_url(ctx.target, "/wp-login.php"))
        ctx.log(self.name, "fetch", f"GET /wp-login.php -> {resp.status}")
        if resp.ok and "user_login" in resp.body:
            ctx.observe(self.name, "wp-login.php", "reachable")
            ctx.finding(self.name, "WordPress login page publicly reachable", "info",
                        "/wp-login.php serves the login form to anyone.",
                        "Consider rate limiting, 2FA and (if practical) IP allowlisting "
                        "for wp-admin/wp-login.php.")

    def _check_cors(self, ctx: AgentContext) -> None:
        """One request with a foreign Origin; reflection + credentials
        is the classic bounty CORS misconfiguration."""
        probe_origin = "https://redhaven-cors-probe.example"
        resp = ctx.client.fetch(
            ctx.target, extra_headers={"Origin": probe_origin})
        ctx.log(self.name, "probe", f"GET / (Origin probe) -> {resp.status}")
        allow_origin = resp.headers.get("access-control-allow-origin", "")
        allow_credentials = resp.headers.get(
            "access-control-allow-credentials", "").lower() == "true"
        if allow_origin == probe_origin and allow_credentials:
            ctx.finding(
                self.name, "CORS reflects any origin with credentials",
                "high",
                f"Origin {probe_origin} was reflected in "
                "Access-Control-Allow-Origin with "
                "Access-Control-Allow-Credentials: true.",
                "Allowlist trusted origins explicitly; never reflect "
                "arbitrary origins on credentialed responses.")
        elif allow_origin == probe_origin:
            ctx.finding(
                self.name, "CORS reflects any origin", "medium",
                f"Origin {probe_origin} was reflected in "
                "Access-Control-Allow-Origin.",
                "Allowlist trusted origins explicitly instead of "
                "reflecting the request Origin.")
        elif allow_origin == "*" and allow_credentials:
            ctx.finding(
                self.name, "CORS wildcard with credentials header", "low",
                "Access-Control-Allow-Origin: * with "
                "Access-Control-Allow-Credentials: true (browsers block "
                "this combination, but it signals a misconfiguration).",
                "Allowlist trusted origins explicitly.")

    def _check_methods(self, ctx: AgentContext) -> None:
        resp = ctx.client.fetch(ctx.target, method="OPTIONS")
        ctx.log(self.name, "probe", f"OPTIONS / -> {resp.status}")
        allow = resp.headers.get("allow", "")
        dangerous = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT")
                     if m in allow.upper()]
        if dangerous:
            ctx.finding(
                self.name, "Dangerous HTTP methods advertised", "medium",
                f"OPTIONS Allow header lists: {allow}.",
                "Disable PUT/DELETE/TRACE unless the application "
                "genuinely needs them, and require authentication.")

    def _check_exposures(self, ctx: AgentContext) -> None:
        for path, severity, title, signature, remediation in EXPOSURE_PROBES:
            resp = ctx.client.fetch(join_url(ctx.target, path))
            ctx.log(self.name, "probe", f"GET {path} -> {resp.status}")
            if resp.ok and re.search(signature, resp.body):
                ctx.finding(self.name, title, severity,
                            f"GET {path} returned {resp.status} with matching content signature.",
                            remediation)


class AutonomousAgent:
    """The built-in brain at work: form hypotheses from the surface and
    findings so far, then (active mode only) verify them with safe,
    non-destructive probes. Adapts to what earlier agents found."""

    name = "autonomous"
    role = "Local brain: hypotheses, attack paths, verification probes"

    def run(self, ctx: AgentContext) -> None:
        ctx.log(self.name, "start",
                "Local brain reasoning over surface and findings")
        brain = brain_analyse(ctx.surface, ctx.findings)
        ctx.surface = {**ctx.surface, "brain": brain}
        for hypothesis in brain["hypotheses"]:
            ctx.observe(
                self.name, f"Hypothesis: {hypothesis['title']}",
                f"confidence {hypothesis['confidence']:.0%} — "
                f"{hypothesis['evidence']}; verify: {hypothesis['verify']}")
        for path in brain["attack_paths"]:
            if path["complete"]:
                ctx.observe(self.name, f"Attack path: {path['name']}",
                            path["advice"])
        if ctx.mode != "active":
            ctx.log(self.name, "skip",
                    "Verification probes skipped: passive mode "
                    "(active needs approval).")
            return
        for hypothesis in brain["hypotheses"]:
            if hypothesis["id"] == "open-redirect":
                self._verify_open_redirect(ctx, hypothesis["params"])
            elif hypothesis["id"] == "reflected-input":
                self._verify_reflection(ctx, hypothesis["params"])
            elif hypothesis["id"] == "error-injection":
                self._verify_error_injection(ctx, hypothesis["params"])
            elif hypothesis["id"] == "path-traversal":
                self._verify_traversal(ctx, hypothesis["params"])
            elif hypothesis["id"] == "ssti":
                self._verify_ssti(ctx, hypothesis["params"])
                self._verify_crlf(ctx, hypothesis["params"])
            elif hypothesis["id"] == "ssrf":
                self._verify_ssrf(ctx, hypothesis["params"])
        self._verify_host_header(ctx)
        self._verify_forwarded_host(ctx)
        self._verify_cache_poisoning(ctx)

    def _verify_open_redirect(self, ctx, params) -> None:
        from urllib.parse import quote
        for param in params[:3]:
            probe = (f"{ctx.target.rstrip('/')}/?{param}="
                     f"{quote('https://redhaven-redirect-probe.example/', safe='')}")
            resp = ctx.client.fetch(probe, follow_redirects=False)
            location = resp.headers.get("location", "")
            ctx.log(self.name, "probe",
                    f"GET /?{param}=<external> -> {resp.status}")
            if "redhaven-redirect-probe.example" in location:
                ctx.finding(
                    self.name, f"Open redirect via '{param}' parameter",
                    "medium",
                    f"GET /?{param}=https://redhaven-redirect-probe.example/ "
                    f"redirected to {location}.",
                    "Allowlist redirect destinations to relative paths "
                    "or trusted hosts.")

    def _verify_reflection(self, ctx, params) -> None:
        marker = "redhavenMarker7f3a"
        for param in params[:3]:
            probe = f"{ctx.target.rstrip('/')}/?{param}={marker}"
            resp = ctx.client.fetch(probe)
            ctx.log(self.name, "probe",
                    f"GET /?{param}=<marker> -> {resp.status}")
            if marker in resp.body:
                ctx.finding(
                    self.name,
                    f"Input reflected in page via '{param}' parameter",
                    "low",
                    f"Harmless marker sent in '{param}' reflected in "
                    "the response body. Confirm output encoding in "
                    "context before treating as XSS.",
                    "Context-encode all reflected input; add a CSP.")

    def _verify_ssti(self, ctx, params) -> None:
        from urllib.parse import quote
        for param in params[:3]:
            probe = (f"{ctx.target.rstrip('/')}/?{param}="
                     f"{quote('{{913*7}}', safe='')}")
            resp = ctx.client.fetch(probe)
            ctx.log(self.name, "probe",
                    f"GET /?{param}=<ssti-arithmetic> -> {resp.status}")
            if "6391" in resp.body and "{{913*7}}" not in resp.body:
                ctx.finding(
                    self.name,
                    f"Server-side template injection via '{param}'",
                    "high",
                    "Harmless arithmetic {{913*7}} evaluated to 6391 "
                    "server-side: user input is compiled as template "
                    "code (the Dec 2026 Formbox $75k class). No "
                    "further payload sent.",
                    "Render user input as values, never as templates; "
                    "sandbox the template engine.")

    def _verify_crlf(self, ctx, params) -> None:
        for param in params[:3]:
            probe = (f"{ctx.target.rstrip('/')}/?{param}="
                     "redhaven%0d%0aX-Redhaven-Probe:%20injected")
            resp = ctx.client.fetch(probe, follow_redirects=False)
            ctx.log(self.name, "probe",
                    f"GET /?{param}=<crlf> -> {resp.status}")
            if resp.headers.get("x-redhaven-probe") == "injected":
                ctx.finding(
                    self.name,
                    f"CRLF header injection via '{param}' parameter",
                    "high",
                    "Encoded CRLF in input became a real response "
                    "header (X-Redhaven-Probe) — desync/cache-"
                    "poisoning primitive (PortSwigger CRLF class).",
                    "Strip CR/LF from any input reflected into "
                    "headers; validate at the framework layer.")

    def _verify_cache_poisoning(self, ctx) -> None:
        marker = "redhaven-cache-probe.example"
        resp = ctx.client.fetch(
            ctx.target, extra_headers={"X-Forwarded-Host": marker})
        ctx.log(self.name, "probe",
                f"GET / X-Forwarded-Host cache probe -> {resp.status}")
        cacheable = "public" in resp.headers.get(
            "cache-control", "").lower() or bool(
            resp.headers.get("x-cache") or resp.headers.get("cf-cache-status"))
        if marker in resp.body and cacheable:
            ctx.finding(
                self.name, "Web cache poisoning surface", "high",
                "Unkeyed X-Forwarded-Host reflected in a cacheable "
                "response: one poisoned entry can serve every visitor.",
                "Key the cache on reflected headers or strip "
                "X-Forwarded-Host at the edge; never cache "
                "personalised responses publicly.")
        elif marker in resp.body:
            ctx.observe(self.name, "Unkeyed header reflected",
                        "X-Forwarded-Host reflected but response not "
                        "marked cacheable; verify CDN behaviour.")

    SQL_ERROR_SIGNATURES = (
        "you have an error in your sql syntax", "mysql_fetch",
        "ora-01756", "postgresql query failed", "sqlite3.operationalerror",
        "microsoft ole db", "unclosed quotation mark")

    def _verify_error_injection(self, ctx, params) -> None:
        """Detection only: one quote, watch for DB error signatures.
        No data is extracted and no query is constructed."""
        for param in params[:3]:
            probe = f"{ctx.target.rstrip('/')}/?{param}=1%27"
            resp = ctx.client.fetch(probe)
            ctx.log(self.name, "probe",
                    f"GET /?{param}=1' -> {resp.status}")
            body = resp.body.lower()
            signature = next((s for s in self.SQL_ERROR_SIGNATURES
                              if s in body), "")
            if signature:
                ctx.finding(
                    self.name,
                    f"Database error disclosed via '{param}' parameter",
                    "high",
                    f"A single quote in '{param}' produced a database "
                    f"error signature ({signature}). Detection only; "
                    "no data was extracted.",
                    "Use parameterised queries everywhere and return "
                    "generic error pages.")

    def _verify_traversal(self, ctx, params) -> None:
        """Signature check only against a well-known marker file."""
        for param in params[:3]:
            probe = (f"{ctx.target.rstrip('/')}/?{param}="
                     "..%2f..%2f..%2f..%2fetc%2fpasswd")
            resp = ctx.client.fetch(probe)
            ctx.log(self.name, "probe",
                    f"GET /?{param}=<traversal> -> {resp.status}")
            if "root:x:0:0:" in resp.body:
                ctx.finding(
                    self.name,
                    f"Path traversal via '{param}' parameter", "high",
                    f"Traversal sequence in '{param}' returned the "
                    "system password file signature.",
                    "Resolve file paths against an allowlisted base "
                    "directory and reject traversal sequences.")

    def _verify_forwarded_host(self, ctx) -> None:
        probe_host = "redhaven-forwarded-probe.example"
        resp = ctx.client.fetch(
            ctx.target,
            extra_headers={"X-Forwarded-Host": probe_host},
            follow_redirects=False)
        ctx.log(self.name, "probe",
                f"GET / (X-Forwarded-Host probe) -> {resp.status}")
        location = resp.headers.get("location", "")
        if probe_host in location or probe_host in resp.body:
            ctx.finding(
                self.name, "X-Forwarded-Host reflected by application",
                "medium",
                f"Forged X-Forwarded-Host {probe_host} appeared in "
                "the response (cache-poisoning / password-reset "
                "poisoning surface).",
                "Ignore X-Forwarded-Host unless set by your own "
                "trusted proxy; build URLs from configured hosts.")

    def _verify_ssrf(self, ctx, params) -> None:
        """Point URL parameters at an operator-owned callback.

        A hit proves the server fetched an attacker-chosen URL.
        No hit is inconclusive (the target may not reach a local
        listener), never reported as safe.
        """
        import os
        import time
        from urllib.parse import quote
        from .callback import CallbackListener
        base = os.environ.get("REDHAVEN_CALLBACK_BASE", "").rstrip("/")
        listener = None
        if base:
            import secrets as _secrets
            token = _secrets.token_hex(8)
            callback_url = f"{base}/cb/{token}"
            ctx.observe(self.name, "SSRF callback",
                        "Using operator callback base from "
                        "REDHAVEN_CALLBACK_BASE; check your listener "
                        f"for token {token}.")
            hits = None
        else:
            listener = CallbackListener()
            listener.__enter__()
            callback_url = listener.url
            hits = listener.hits
        try:
            for param in params[:3]:
                probe = (f"{ctx.target.rstrip('/')}/?{param}="
                         f"{quote(callback_url, safe='')}")
                resp = ctx.client.fetch(probe)
                ctx.log(self.name, "probe",
                        f"GET /?{param}=<callback> -> {resp.status}")
            if hits is not None:
                time.sleep(0.5)
                if hits:
                    ctx.finding(
                        self.name,
                        "Server-side request forgery confirmed "
                        f"via '{params[0]}' parameter", "high",
                        "The target fetched the operator-owned "
                        "callback URL server-side "
                        f"({len(hits)} hit(s) on the local listener).",
                        "Allowlist fetch destinations, block private/"
                        "loopback ranges, and disable redirects to "
                        "internal hosts.")
                else:
                    ctx.observe(
                        self.name, "SSRF probe inconclusive",
                        "No callback hit on the local listener. For "
                        "remote targets set REDHAVEN_CALLBACK_BASE "
                        "to a public listener you control; no-hit "
                        "is not evidence of safety.")
        finally:
            if listener is not None:
                listener.__exit__()

    def _verify_host_header(self, ctx) -> None:
        probe_host = "redhaven-host-probe.example"
        resp = ctx.client.fetch(ctx.target,
                                extra_headers={"Host": probe_host},
                                follow_redirects=False)
        ctx.log(self.name, "probe", f"GET / (Host probe) -> {resp.status}")
        location = resp.headers.get("location", "")
        if probe_host in location or probe_host in resp.body:
            ctx.finding(
                self.name, "Host header reflected by application",
                "medium",
                f"Forged Host {probe_host} appeared in the response"
                + (f" Location: {location}." if location else " body."),
                "Validate Host against an allowlist; do not build "
                "URLs from the Host header.")


class AnalystAgent:
    name = "analyst"
    role = "Deduplication, posture score and prioritised next steps"

    def run(self, ctx: AgentContext) -> dict:
        ctx.log(self.name, "start", "Analysing findings")
        seen: set[tuple[str, str]] = set()
        unique: list[Finding] = []
        for finding in ctx.findings:
            key = (finding.title, finding.target)
            if key not in seen:
                seen.add(key)
                unique.append(finding)
        unique.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.title))
        ctx.findings = unique

        counts = {sev: 0 for sev in SEVERITY_ORDER}
        for finding in unique:
            counts[finding.severity] += 1
        # Category-capped deductions: one critical hurts badly, but a pile of
        # low-severity header findings cannot zero an otherwise sound site.
        # Caps sum to 90, so even a worst-case site keeps a floor of 10
        # and re-scan improvements stay visible in the score.
        caps = {"critical": 40, "high": 25, "medium": 15, "low": 10, "info": 0}
        deduction = sum(
            min(caps[sev], counts[sev] * SEVERITY_DEDUCTION[sev]) for sev in counts
        )
        score = max(0, 100 - deduction)
        urgency = {"critical": "Fix today", "high": "Fix today",
                   "medium": "Fix this week", "low": "Routine",
                   "info": "Routine"}
        next_steps = [
            f"{urgency[f.severity]}: [{f.severity.upper()}] "
            f"{f.title} — {f.remediation}"
            for f in unique if f.severity in {"critical", "high", "medium"}
        ][:8]
        if not next_steps:
            next_steps = ["No critical/high/medium findings. Re-scan after changes and "
                          "consider an approved active-mode run for exposure probes."]
        ctx.log(self.name, "score", f"Posture score {score}/100, counts {counts}")
        return {"counts": counts, "posture_score": score,
                "next_steps": next_steps,
                "urgency": {"fix_today": counts["critical"] + counts["high"],
                            "fix_this_week": counts["medium"],
                            "routine": counts["low"] + counts["info"]}}


def _parse_cert_date(value: str) -> datetime | None:
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None



class AuthenticatedAgent:
    """Checks with an owner-supplied test account.

    Credentials arrive in memory only (environment variables or a prompt),
    are used for exactly one login, and are never logged, stored or put in
    a report. This is not a credential attack: one attempt, with the
    account the site owner provided for the purpose.
    """

    name = "authenticated"
    role = "Owner test-account login, session cookie flags, role exposure"

    def _login(self, ctx, username, password):
        """Exactly one login attempt; returns (cookies, header, resp)."""
        import urllib.parse
        form = urllib.parse.urlencode({
            "log": username, "pwd": password, "wp-submit": "Log In",
            "redirect_to": "/wp-admin/", "testcookie": "1",
        }).encode()
        resp = ctx.client.fetch(
            join_url(ctx.target, "/wp-login.php"), method="POST",
            data=form,
            cookies={"wordpress_test_cookie": "WP Cookie check"},
            follow_redirects=False)
        ctx.log(self.name, "login", f"POST /wp-login.php -> {resp.status}")
        cookies, logged_in_cookie = {}, ""
        for header in resp.set_cookies:
            pair = header.split(";", 1)[0]
            if "=" in pair:
                name, value = pair.split("=", 1)
                cookies[name.strip()] = value.strip()
                if name.strip().startswith("wordpress_logged_in"):
                    logged_in_cookie = header
        return cookies, logged_in_cookie, resp

    def run(self, ctx: AgentContext, username: str, password: str,
            second: tuple[str, str] | None = None) -> None:
        ctx.log(self.name, "start",
                "Authenticated checks with the owner-supplied test account "
                "(credentials held in memory only, never recorded).")
        cookies, logged_in_cookie, resp = self._login(
            ctx, username, password)
        if not logged_in_cookie:
            ctx.finding(
                self.name, "Test account login failed", "medium",
                f"POST /wp-login.php returned {resp.status} without a "
                "wordpress_logged_in session cookie. Authenticated checks "
                "could not run; verify the test account credentials and "
                "whether 2FA or a login-protection plugin intervened.",
                "Confirm the dedicated test account works in a browser, "
                "then re-run. Do not use a real administrator account.")
            return
        ctx.observe(self.name, "Authenticated login", "succeeded (test account)")

        lowered = logged_in_cookie.lower()
        missing = []
        if ctx.target.startswith("https://") and "secure" not in lowered:
            missing.append("Secure")
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if "samesite" not in lowered:
            missing.append("SameSite")
        if missing:
            ctx.finding(
                self.name, "Session cookie missing protective flags", "medium",
                "The wordpress_logged_in cookie is missing: "
                + ", ".join(missing) + ".",
                "Serve the site over HTTPS and ensure session cookies carry "
                "Secure, HttpOnly and SameSite=Lax (a security plugin or "
                "server config can add these).")

        roles = self._check_identity(ctx, cookies)
        self._check_role_exposure(ctx, cookies, roles)
        self._check_profile(ctx, cookies, roles)
        if second:
            self._check_idor(ctx, cookies, second)

    def _identity(self, ctx, cookies) -> dict:
        resp = ctx.client.fetch(
            join_url(ctx.target, "/wp-json/wp/v2/users/me"),
            cookies=cookies)
        if resp.ok:
            try:
                return json.loads(resp.body)
            except json.JSONDecodeError:
                return {}
        return {}

    def _check_idor(self, ctx, cookies, second) -> None:
        """Two owner test accounts: can account A read account B's
        private profile (context=edit) it should never see?"""
        cookies2, header2, _ = self._login(ctx, *second)
        if not header2:
            ctx.observe(self.name, "IDOR check",
                        "second test account login failed; skipped")
            return
        me = self._identity(ctx, cookies)
        other = self._identity(ctx, cookies2)
        other_id = other.get("id")
        if not other_id or other_id == me.get("id"):
            ctx.observe(self.name, "IDOR check",
                        "could not distinguish the two test accounts; "
                        "skipped")
            return
        resp = ctx.client.fetch(
            join_url(ctx.target,
                     f"/wp-json/wp/v2/users/{other_id}?context=edit"),
            cookies=cookies)
        ctx.log(self.name, "probe",
                f"GET /wp-json/wp/v2/users/{other_id}?context=edit "
                f"(as other account) -> {resp.status}")
        private = False
        if resp.ok:
            try:
                data = json.loads(resp.body)
                private = bool(data.get("email") or data.get("roles"))
            except json.JSONDecodeError:
                private = False
        if private:
            ctx.finding(
                self.name,
                "Broken object-level authorisation (IDOR/BOLA) "
                "on user profile", "high",
                "One low-privilege test account read another "
                "account's private profile fields (email/roles) via "
                f"users/{other_id}?context=edit.",
                "Enforce per-object authorisation on every REST "
                "route; context=edit must require edit_user for "
                "that specific account.")
        else:
            ctx.observe(self.name, "IDOR check",
                        f"other account's private profile returned "
                        f"{resp.status}; contained")

    def _check_identity(self, ctx: AgentContext, cookies: dict) -> list[str]:
        resp = ctx.client.fetch(
            join_url(ctx.target, "/wp-json/wp/v2/users/me"), cookies=cookies)
        ctx.log(self.name, "fetch",
                f"GET /wp-json/wp/v2/users/me -> {resp.status}")
        roles: list[str] = []
        if resp.ok:
            try:
                data = json.loads(resp.body)
                roles = [str(r) for r in data.get("roles", [])]
                capabilities = data.get("capabilities", {})
                ctx.observe(self.name, "Test account role",
                            ", ".join(roles) or "unknown")
                ctx.observe(self.name, "Test account capabilities",
                            f"{len(capabilities)} granted")
            except json.JSONDecodeError:
                ctx.observe(self.name, "Test account role",
                            "could not parse users/me response")
        if "administrator" in roles:
            ctx.finding(
                self.name, "Test account is an administrator", "info",
                "The supplied test account has the administrator role, so "
                "role-exposure checks cannot prove low-privilege users are "
                "contained.",
                "Create a dedicated low-privilege (subscriber) test "
                "account for assessments and keep administrator accounts "
                "out of automated checks.")
        return roles

    def _check_role_exposure(self, ctx: AgentContext, cookies: dict,
                             roles: list[str]) -> None:
        if "administrator" in roles:
            return
        resp = ctx.client.fetch(
            join_url(ctx.target, "/wp-admin/options-general.php"),
            cookies=cookies, follow_redirects=False)
        ctx.log(self.name, "fetch",
                f"GET /wp-admin/options-general.php -> {resp.status}")
        if resp.status == 200 and "not allowed" not in resp.body.lower():
            ctx.finding(
                self.name, "Low-privilege account can open admin settings",
                "high",
                f"Test account (role: {', '.join(roles) or 'unknown'}) "
                "received HTTP 200 from /wp-admin/options-general.php, "
                "which should require manage_options.",
                "Audit role/capability assignments and plugins that alter "
                "admin access; a subscriber must not reach site settings.")
        else:
            ctx.observe(self.name, "Admin settings containment",
                        f"options-general.php returned {resp.status} "
                        "for the test account")

    def _check_profile(self, ctx: AgentContext, cookies: dict,
                       roles: list[str]) -> None:
        resp = ctx.client.fetch(
            join_url(ctx.target, "/wp-admin/profile.php"), cookies=cookies)
        ctx.log(self.name, "fetch",
                f"GET /wp-admin/profile.php -> {resp.status}")
        if not resp.ok:
            return
        body = resp.body.lower()
        two_factor = any(marker in body for marker in
                         ("two-factor", "two factor", "2fa",
                          "authenticator app"))
        ctx.observe(self.name, "Two-factor on profile page",
                    "detected" if two_factor else "not detected")
        if not two_factor and "administrator" in roles:
            ctx.finding(
                self.name, "No two-factor authentication detected for admin",
                "medium",
                "The administrator profile page shows no two-factor "
                "authentication controls. Detection is page-based, so a "
                "plugin using different wording could be missed.",
                "Enable 2FA for every administrator account (Wordfence, "
                "WP 2FA or similar) and re-check.")
        if "application passwords" in body:
            ctx.observe(self.name, "Application Passwords",
                        "section present on profile page")


AGENT_ROSTER = [ReconAgent, WebWordPressAgent, AutonomousAgent,
                AnalystAgent,
                AuthenticatedAgent]
