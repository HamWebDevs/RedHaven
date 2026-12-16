import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

import lab_server  # noqa: E402
from redhaven.orchestrator import Orchestrator  # noqa: E402
from redhaven.scope import Scope  # noqa: E402
from redhaven.surface import mine_surface  # noqa: E402

HTML = """
<html><body>
<a href="/news?page=2&cat=local">News</a>
<a href="https://other.example/partner">Partner</a>
<script src="/app.js?ver=3"></script>
<form method="post" action="http://example.com/login">
<input name="user"><input type="password" name="pass"></form>
<script>fetch("/api/orders")</script>
</body></html>
"""


class SurfaceMiningTests(unittest.TestCase):
    def test_mine_surface(self):
        surface = mine_surface("https://example.com/", HTML)
        self.assertIn("page", surface["parameters"])
        self.assertIn("cat", surface["parameters"])
        self.assertIn("/api/orders", surface["api_paths"])
        self.assertEqual(len(surface["external_links"]), 1)
        self.assertTrue(surface["forms"][0]["has_password"])

    def test_malformed_html_never_breaks(self):
        surface = mine_surface("https://example.com/", "<a href=")
        self.assertIn("internal_links", surface)


class LabSurfaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0),
                                         lab_server.LabHandler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.target = f"http://127.0.0.1:{cls.port}"
        cls.scope = Scope(
            name="Lab", targets=[f"127.0.0.1:{cls.port}"],
            authorisation_confirmed=True, authorisation_note="Local lab.",
            allowed_modes=["passive", "active"], max_requests=200)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_passive_surface_and_password_finding(self):
        result = Orchestrator(self.scope).run(self.target, mode="passive")
        titles = [f.title for f in result.findings]
        self.assertIn("Password form submits over HTTP", titles)
        labels = [o.label for o in result.observations]
        self.assertIn("Surface: API-ish paths", labels)
        # CORS/methods are active-only.
        self.assertNotIn("CORS reflects any origin with credentials", titles)

    def test_active_cors_and_methods(self):
        result = Orchestrator(self.scope).run(
            self.target, mode="active", approve_active=True)
        titles = [f.title for f in result.findings]
        self.assertIn("CORS reflects any origin with credentials", titles)
        self.assertIn("Dangerous HTTP methods advertised", titles)


if __name__ == "__main__":
    unittest.main()
