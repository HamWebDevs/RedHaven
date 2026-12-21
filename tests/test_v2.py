import sys, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from redhaven.fixes import fix_for, write_fixpack
from redhaven.jsscan import scan_js
from redhaven.takeover import check_takeover

def finding(title, severity="high"):
    return SimpleNamespace(title=title, severity=severity,
                           evidence="ev", remediation="fix it")

class FixLoopTests(unittest.TestCase):
    def test_header_fix_has_code(self):
        fix = fix_for(finding("Missing security headers"), "https://x.example")
        self.assertIn("Strict-Transport-Security", fix["code"])
    def test_fixpack_writes_index_and_files(self):
        result = SimpleNamespace(target="https://x.example", findings=[
            finding("No security.txt contact file", "info"),
            finding("Exposed .env file", "critical")])
        with tempfile.TemporaryDirectory() as tmp:
            written = write_fixpack(result, tmp)
            self.assertTrue((Path(tmp) / "index.md").exists())
            self.assertTrue((Path(tmp) / "security.txt").exists())
            self.assertGreaterEqual(len(written), 4)
            index = (Path(tmp) / "index.md").read_text()
            self.assertIn("Prove", index)

class JsScanTests(unittest.TestCase):
    def test_secret_redacted(self):
        items = scan_js("https://x/app.js",
                        "k='sk_live_1234567890abcdefghij'")
        self.assertEqual(items[0]["severity"], "critical")
        self.assertNotIn("1234567890abcdefghij", items[0]["evidence"])
    def test_old_jquery(self):
        items = scan_js("https://x/jquery-1.12.4.min.js", "")
        self.assertTrue(any("jQuery" in i["title"] for i in items))
    def test_clean_js_quiet(self):
        self.assertEqual(scan_js("https://x/app.js", "console.log(1)"), [])

class TakeoverTests(unittest.TestCase):
    def test_dangling_github_pages_confirmed(self):
        item = check_takeover(
            "old.example.com",
            "There isn't a GitHub Pages site here",
            lookup=lambda h: "user.github.io")
        self.assertEqual(item["severity"], "high")
    def test_no_cname_quiet(self):
        self.assertIsNone(check_takeover("x.example.com", "",
                                         lookup=lambda h: ""))
    def test_dns_failure_inconclusive(self):
        item = check_takeover("x.example.com", "", lookup=lambda h: None)
        self.assertEqual(item["severity"], "info")

if __name__ == "__main__":
    unittest.main()

class TemplateTests(unittest.TestCase):
    def test_builtin_templates_valid(self):
        from redhaven.templates import builtin_templates
        self.assertGreaterEqual(len(builtin_templates()), 7)
    def test_template_cannot_escape_scope(self):
        from redhaven.templates import validate_template
        bad = {"id": "x", "title": "x", "severity": "high",
               "path": "https://evil.example/", "remediation": "r",
               "status": 200, "method": "POST"}
        errors = validate_template(bad)
        self.assertTrue(any("local path" in e for e in errors))
        self.assertTrue(any("GET-only" in e for e in errors))

class ApiSurfaceTests(unittest.TestCase):
    def test_lab_graphql_and_openapi_found(self):
        import threading
        from http.server import ThreadingHTTPServer
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))
        import lab_server
        from redhaven.orchestrator import Orchestrator
        from redhaven.scope import Scope
        lab = ThreadingHTTPServer(("127.0.0.1", 0), lab_server.LabHandler)
        threading.Thread(target=lab.serve_forever, daemon=True).start()
        try:
            port = lab.server_address[1]
            scope = Scope(name="Lab", targets=[f"127.0.0.1:{port}"],
                          authorisation_confirmed=True,
                          authorisation_note="Local lab.",
                          allowed_modes=["passive", "active"],
                          max_requests=300)
            result = Orchestrator(scope).run(f"http://127.0.0.1:{port}")
            titles = [f.title for f in result.findings]
            self.assertIn("GraphQL introspection enabled", titles)
            self.assertIn("API schema publicly exposed", titles)
        finally:
            lab.shutdown()
