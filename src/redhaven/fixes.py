"""The fix-it loop: generate the actual fix, then prove it worked.

For each finding Redhaven emits a concrete, copy-pasteable fix
(server config, WordPress snippet, file to add, update to apply)
plus the exact re-scan command that verifies it. A fix is only
"verified" when a later scan no longer shows the finding — the
diff engine already knows how to tell.
"""

from __future__ import annotations

import re
from pathlib import Path

HEADER_FIX = """# Apache (.htaccess)
<IfModule mod_headers.c>
  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
  Header always set X-Content-Type-Options "nosniff"
  Header always set X-Frame-Options "SAMEORIGIN"
  Header always set Referrer-Policy "strict-origin-when-cross-origin"
  Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"
</IfModule>

# nginx (server block)
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;"""

WP_HARDENING = """<?php
// Redhaven hardening snippet — add via Code Snippets or a mu-plugin.
// Restrict public user enumeration and XML-RPC (check Jetpack first).
add_filter('rest_endpoints', function ($endpoints) {
    if (!is_user_logged_in()) {
        unset($endpoints['/wp/v2/users']);
        unset($endpoints['/wp/v2/users/(?P<id>[\\d]+)']);
    }
    return $endpoints;
});
add_filter('xmlrpc_enabled', '__return_false');
remove_action('wp_head', 'wp_generator');"""

SECURITY_TXT = """# /.well-known/security.txt
Contact: https://{host}/contact
Expires: 2027-12-31T00:00:00.000Z
Preferred-Languages: en
Canonical: https://{host}/.well-known/security.txt"""


def _host(target: str) -> str:
    return re.sub(r"^https?://", "", target).split("/")[0]


def fix_for(finding, target: str = "") -> dict:
    """Concrete fix for one finding: title, steps, optional code block."""
    title = finding.title.lower()
    host = _host(target) or "example.com"
    if "security header" in title or "hsts" in title or \
            "content-security" in title or "x-frame" in title:
        return {"kind": "server-config",
                "steps": ["Add the headers below at server level "
                          "(not per-page), then re-scan."],
                "code": HEADER_FIX, "filename": "headers.txt"}
    if "security.txt" in title:
        return {"kind": "file",
                "steps": ["Publish this file at /.well-known/security.txt "
                          "so researchers can reach you."],
                "code": SECURITY_TXT.format(host=host),
                "filename": "security.txt"}
    if "xml-rpc" in title or "user enumeration" in title or \
            "enumerable" in title or "version disclosed" in title or \
            "readme" in title:
        return {"kind": "wordpress-snippet",
                "steps": ["Back up first. Add the snippet via Code "
                          "Snippets or a mu-plugin, check Jetpack/"
                          "apps still work, then re-scan."],
                "code": WP_HARDENING, "filename": "redhaven-hardening.php"}
    if "vulnerable" in title or "outdated" in title:
        return {"kind": "update",
                "steps": ["Back up the site (files + database).",
                          "Update the named component to the fixed "
                          "version in the finding evidence.",
                          "Check wp-content/uploads for unfamiliar "
                          ".php files if the flaw allowed uploads.",
                          "Re-scan: the finding must disappear."],
                "code": "", "filename": ""}
    if ".env" in title or ".git" in title or "backup" in title or \
            "exposed" in title:
        return {"kind": "remove-and-rotate",
                "steps": ["Remove the exposed file from the web root "
                          "immediately.",
                          "Rotate every secret it contained — assume "
                          "it was read.",
                          "Block dotfiles/backups at server level.",
                          "Re-scan to prove it now returns 403/404."],
                "code": "# Apache: block dotfiles\n<FilesMatch \"^\\.\">\n"
                        "  Require all denied\n</FilesMatch>",
                "filename": "block-dotfiles.txt"}
    if title.startswith("csp ") or "content-security-policy" in title:
        return {"kind": "server-config",
                "steps": ["Tighten the policy below: remove "
                          "'unsafe-inline'/'unsafe-eval' and wildcards, "
                          "nonce any inline script you must keep.",
                          "Roll out as Content-Security-Policy-Report-"
                          "Only first, watch reports, then enforce."],
                "code": "Content-Security-Policy: default-src 'self'; "
                        "script-src 'self'; object-src 'none'; "
                        "base-uri 'self'; frame-ancestors 'self'",
                "filename": "csp.txt"}
    if "spf" in title or "dmarc" in title or "email-auth" in title:
        return {"kind": "dns",
                "steps": ["Add/adjust these TXT records at your DNS "
                          "provider, then re-scan (DNS can take an "
                          "hour to propagate).",
                          "Start DMARC at p=none with reports, then "
                          "quarantine, then reject."],
                "code": f"{host} TXT \"v=spf1 include:<your-sender> "
                        f"-all\"\n_dmarc.{host} TXT \"v=DMARC1; "
                        f"p=none; rua=mailto:dmarc@{host}\"",
                "filename": "email-auth-dns.txt"}
    if "oidc" in title or "oauth" in title or "pkce" in title:
        return {"kind": "identity-config",
                "steps": ["In your identity provider: disable "
                          "implicit and password grants, remove "
                          "alg=none, require PKCE S256.",
                          "Serve issuer/endpoints over HTTPS only, "
                          "then re-scan the discovery document."],
                "code": "", "filename": ""}
    if "cacheable" in title or "cache poisoning" in title:
        return {"kind": "server-config",
                "steps": ["Send Cache-Control: no-store on login/"
                          "account and cookie-setting responses.",
                          "Key shared caches on any reflected header, "
                          "or strip it at the edge."],
                "code": "# nginx\nadd_header Cache-Control "
                        "\"no-store\" always;  # login/account only",
                "filename": "cache-control.txt"}
    if "cookie" in title:
        return {"kind": "server-config",
                "steps": ["Serve over HTTPS and set Secure, HttpOnly "
                          "and SameSite=Lax on session cookies."],
                "code": "# PHP\nsession_cookie_httponly = 1\n"
                        "session_cookie_secure = 1\n"
                        "session_cookie_samesite = Lax",
                "filename": "cookie-flags.txt"}
    if "cors" in title:
        return {"kind": "server-config",
                "steps": ["Replace reflected/wildcard CORS with an "
                          "explicit allowlist of your own origins; "
                          "never combine * with credentials."],
                "code": "", "filename": ""}
    if "mixed content" in title:
        return {"kind": "content",
                "steps": ["Rewrite http:// asset URLs to https:// "
                          "(search-replace in the database for "
                          "WordPress), then re-scan."],
                "code": "", "filename": ""}
    if "secret" in title or "api key" in title or "token" in title:
        return {"kind": "remove-and-rotate",
                "steps": ["Revoke/rotate the leaked credential now — "
                          "it shipped to every visitor.",
                          "Move it server-side; browser code must "
                          "never hold secrets.",
                          "Re-scan: no secret pattern should remain."],
                "code": "", "filename": ""}
    if "takeover" in title or "dangling" in title:
        return {"kind": "dns",
                "steps": ["Remove the dangling DNS record, or "
                          "reclaim the pointed-to service name "
                          "immediately.",
                          "Audit every subdomain record for services "
                          "you no longer use."],
                "code": "", "filename": ""}
    return {"kind": "guidance",
            "steps": [finding.remediation or
                      "Follow the remediation in the finding, then "
                      "re-scan to verify."],
            "code": "", "filename": ""}


def write_fixpack(result, out_dir: str) -> list[str]:
    """Write index + per-finding fix files; return written paths."""
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = sorted(result.findings,
                      key=lambda f: order.get(f.severity, 5))
    written = []
    index = [
        f"# Fix pack — {result.target}",
        "",
        "Find. Fix. Prove. Apply a fix, then re-run the scan: a fix "
        "counts as verified only when the finding disappears from "
        "the diff.",
        "",
        "Verify everything:",
        "",
        "    python3 -m redhaven scan <scope.json> --target "
        f"{result.target}",
        "",
    ]
    for i, finding in enumerate(findings, 1):
        fix = fix_for(finding, result.target)
        slug = re.sub(r"[^a-z0-9]+", "-", finding.title.lower())[:60]
        name = f"{i:02d}-{finding.severity}-{slug}.md"
        lines = [f"# {finding.title}", "",
                 f"Severity: {finding.severity} · fix kind: {fix['kind']}",
                 "", "## Evidence", "", finding.evidence, "",
                 "## Fix", ""]
        lines += [f"{n}. {s}" for n, s in enumerate(fix["steps"], 1)]
        if fix["code"]:
            lines += ["", f"```", fix["code"], "```"]
            if fix["filename"]:
                (root / fix["filename"]).write_text(fix["code"] + "\n")
                written.append(str(root / fix["filename"]))
        lines += ["", "## Prove it", "",
                  "Re-scan and diff against this report; this finding "
                  "must move to 'fixed'.", ""]
        (root / name).write_text("\n".join(lines))
        written.append(str(root / name))
        index.append(f"- [{finding.severity.upper()}] "
                     f"{finding.title} → {name}")
    (root / "index.md").write_text("\n".join(index) + "\n")
    written.append(str(root / "index.md"))
    return written
