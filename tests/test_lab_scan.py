import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

from lab_server import LabHandler  # noqa: E402
from redhaven.orchestrator import Orchestrator  # noqa: E402
from redhaven.report import render_html  # noqa: E402
from redhaven.scope import Scope, ScopeError  # noqa: E402
from redhaven.store import EngagementStore  # noqa: E402


class LabScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.target = f"http://127.0.0.1:{cls.port}"
        cls.scope = Scope(
            name="Lab test",
            targets=[f"127.0.0.1:{cls.port}"],
            authorisation_confirmed=True,
            authorisation_note="Local lab server started by the test suite.",
            allowed_modes=["passive", "active"],
        )
        cls.scope.validate()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def titles(self, result):
        return {f.title for f in result.findings}

    def test_passive_scan_finds_wordpress_weaknesses(self):
        result = Orchestrator(self.scope).run(self.target, mode="passive")
        titles = self.titles(result)
        self.assertIn("WordPress version disclosed in generator meta", titles)
        self.assertIn("XML-RPC endpoint enabled", titles)
        self.assertIn("WordPress readme.html exposed", titles)
        self.assertIn("Missing security header: content-security-policy", titles)
        self.assertIn("Cookie missing protective flags", titles)
        # Active-only checks must not run in passive mode.
        self.assertNotIn("Exposed .env file", titles)
        self.assertNotIn("WordPress usernames enumerable via REST API", titles)
        self.assertLess(result.posture_score, 100)
        self.assertGreater(result.summary["requests_made"], 0)

    def test_active_scan_needs_approval_then_finds_exposures(self):
        with self.assertRaises(ScopeError):
            Orchestrator(self.scope).run(self.target, mode="active")
        result = Orchestrator(self.scope).run(
            self.target, mode="active", approve_active=True)
        titles = self.titles(result)
        self.assertIn("Exposed .env file", titles)
        self.assertIn("WordPress usernames enumerable via REST API", titles)
        critical = [f for f in result.findings if f.severity == "critical"]
        self.assertTrue(critical)
        self.assertEqual(result.findings[0].severity, "critical")

    def test_out_of_scope_scan_refused_before_traffic(self):
        with self.assertRaises(ScopeError):
            Orchestrator(self.scope).run("http://127.0.0.1:1", mode="passive")

    def test_plan_lists_agents(self):
        plan = Orchestrator(self.scope).plan(self.target, "active")
        agents = [step.agent for step in plan]
        self.assertEqual(agents[0], "orchestrator")
        self.assertIn("recon", agents)
        self.assertIn("web-wordpress", agents)
        self.assertEqual(agents[-1], "analyst")

    def test_html_report_and_store_round_trip(self):
        result = Orchestrator(self.scope).run(self.target, mode="passive")
        page = render_html(result)
        self.assertIn("Posture score", page)
        self.assertIn("XML-RPC endpoint enabled", page)
        self.assertNotIn("<script", page)

        store = EngagementStore(":memory:")
        engagement_id = store.save(result)
        rows = store.list()
        self.assertEqual(rows[0]["id"], engagement_id)
        loaded = store.get(engagement_id)
        self.assertEqual(loaded["target"], self.target)
        store.close()


if __name__ == "__main__":
    unittest.main()
