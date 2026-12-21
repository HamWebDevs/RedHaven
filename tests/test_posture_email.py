import sys, unittest
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from redhaven.emailauth import (audit_email_auth, check_email_auth,
                                email_domain_for)
from redhaven.fixes import fix_for
from redhaven.posture import (audit_cache, audit_cookies, audit_csp,
                              audit_oidc)


def titles(items):
    return [i["title"] for i in items]


class CspTests(unittest.TestCase):
    def test_weak_csp_flagged(self):
        items = audit_csp("default-src 'self'; script-src * "
                          "'unsafe-inline' 'unsafe-eval'")
        self.assertIn("CSP script-src is a wildcard", titles(items))
        self.assertTrue(any("unsafe-inline" in t for t in titles(items)))
        self.assertTrue(any("object-src" in t for t in titles(items)))

    def test_strong_csp_quiet(self):
        self.assertEqual(audit_csp(
            "default-src 'self'; script-src 'self' 'nonce-abc'; "
            "object-src 'none'; base-uri 'self'"), [])

    def test_nonce_excuses_unsafe_inline(self):
        items = audit_csp("script-src 'nonce-x' 'unsafe-inline'; "
                          "object-src 'none'; base-uri 'self'")
        self.assertFalse(any("unsafe-inline" in t
                             for t in titles(items)))


class CookieCacheTests(unittest.TestCase):
    def test_host_prefix_and_samesite_none(self):
        items = audit_cookies(
            ["__Host-session=1; Domain=example.com; Path=/app",
             "tracker=1; SameSite=None"], https=True)
        self.assertEqual(len(items), 2)

    def test_good_cookie_quiet(self):
        self.assertEqual(audit_cookies(
            ["__Host-session=1; Secure; HttpOnly; SameSite=Lax; "
             "Path=/"], https=True), [])

    def test_public_cache_with_login_and_cookie(self):
        items = audit_cache({"cache-control": "public, max-age=3600"},
                            has_password_form=True,
                            has_set_cookie=True)
        self.assertEqual(len(items), 2)
        self.assertEqual(audit_cache(
            {"cache-control": "no-store"}, True, True), [])


class OidcTests(unittest.TestCase):
    def test_dangerous_discovery_flagged(self):
        items = audit_oidc({
            "issuer": "http://id.example",
            "authorization_endpoint": "http://id.example/auth",
            "response_types_supported": ["code", "token"],
            "grant_types_supported": ["password"],
            "id_token_signing_alg_values_supported": ["none"]})
        self.assertTrue(any("implicit" in t for t in titles(items)))
        self.assertTrue(any("password grant" in t
                            for t in titles(items)))
        self.assertTrue(any("alg=none" in t for t in titles(items)))
        self.assertTrue(any("plain HTTP" in t for t in titles(items)))

    def test_modern_discovery_quiet(self):
        self.assertEqual(audit_oidc({
            "issuer": "https://id.example",
            "authorization_endpoint": "https://id.example/auth",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "code_challenge_methods_supported": ["S256"]}), [])


class EmailAuthTests(unittest.TestCase):
    def test_spoofable_domain_flagged(self):
        items = audit_email_auth("example.com",
                                 ["v=spf1 +all"], [])
        self.assertTrue(any("+all" in t for t in titles(items)))
        self.assertIn("No DMARC record", titles(items))

    def test_sound_domain_quiet(self):
        self.assertEqual(audit_email_auth(
            "example.com",
            ["v=spf1 include:_spf.example.net -all"],
            ["v=DMARC1; p=reject; rua=mailto:d@example.com"]), [])

    def test_monitor_only_dmarc(self):
        items = audit_email_auth(
            "example.com", ["v=spf1 -all"],
            ["v=DMARC1; p=none; pct=50"])
        self.assertTrue(any("monitor-only" in t for t in titles(items)))

    def test_domain_selection(self):
        self.assertEqual(email_domain_for("www.newsfix.co.uk"),
                         "newsfix.co.uk")
        self.assertEqual(email_domain_for("compquest-uk.pages.dev"),
                         "")
        self.assertEqual(email_domain_for("a.b.example.com"), "")
        self.assertEqual(email_domain_for("localhost"), "")

    def test_lookup_failure_inconclusive(self):
        items = check_email_auth("example.com",
                                 lookup=lambda name: None)
        self.assertEqual(items[0]["severity"], "info")


class FixTests(unittest.TestCase):
    def test_new_findings_have_concrete_fixes(self):
        for title in ("CSP allows inline scripts ('unsafe-inline')",
                      "No DMARC record",
                      "OIDC implicit flow enabled",
                      "Login page marked publicly cacheable"):
            fix = fix_for(SimpleNamespace(title=title),
                          "https://example.com")
            self.assertTrue(fix["steps"], title)
        dmarc = fix_for(SimpleNamespace(title="No DMARC record"),
                        "https://example.com")
        self.assertIn("_dmarc.example.com", dmarc["code"])


if __name__ == "__main__":
    unittest.main()
