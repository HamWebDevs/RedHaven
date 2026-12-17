import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

import lab_server  # noqa: E402
from redhaven.brain import analyse, attack_paths, form_hypotheses  # noqa: E402
from redhaven.orchestrator import Orchestrator  # noqa: E402
from redhaven.scope import Scope  # noqa: E402


def finding(title, severity="medium"):
    return SimpleNamespace(title=title, severity=severity)


class BrainTests(unittest.TestCase):
    def test_hypotheses_from_surface(self):
        surface = {"parameters": ["next", "q", "page"],
                   "api_paths": ["/api/orders"]}
        hypotheses = form_hypotheses(surface, [])
        ids = [h["id"] for h in hypotheses]
        self.assertIn("open-redirect", ids)
        self.assertIn("reflected-input", ids)
        self.assertIn("api-surface", ids)
        self.assertTrue(all(0 < h["confidence"] < 1 for h in hypotheses))

    def test_attack_path_chaining(self):
        findings = [
            finding("WordPress usernames enumerable via REST API"),
            finding("WordPress login page publicly reachable", "info"),
        ]
        paths = attack_paths(findings)
        credential = [p for p in paths
                      if p["name"] == "Credential attack path"][0]
        self.assertTrue(credential["complete"])

    def test_risk_ranking_worst_first(self):
        brain = analyse({}, [
            finding("Missing HSTS", "low"),
            finding("Plugin vulnerable to unauthenticated arbitrary "
                    "file upload", "critical"),
        ])
        self.assertIn("file upload", brain["risk_ranking"][0]["title"])


class AutonomousLabTests(unittest.TestCase):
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
            allowed_modes=["passive", "active"], max_requests=300)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_passive_hypotheses_no_probes(self):
        result = Orchestrator(self.scope).run(self.target, mode="passive")
        self.assertEqual(result.summary["objectives"]["assess-autonomous"],
                         "completed")
        self.assertTrue(result.summary["brain"]["hypotheses"])
        titles = [f.title for f in result.findings]
        self.assertFalse(any("Open redirect via" in t for t in titles))

    def test_active_probes_confirm_hypotheses(self):
        result = Orchestrator(self.scope).run(
            self.target, mode="active", approve_active=True)
        titles = [f.title for f in result.findings]
        self.assertIn("Open redirect via 'next' parameter", titles)
        self.assertIn("Input reflected in page via 'q' parameter", titles)
        self.assertIn("Host header reflected by application", titles)
        complete = [p for p in result.summary["brain"]["attack_paths"]
                    if p["complete"]]
        self.assertGreaterEqual(len(complete), 3)


if __name__ == "__main__":
    unittest.main()


class SsrfCallbackTests(unittest.TestCase):
    def test_callback_listener_records_token_hits(self):
        import urllib.request
        from redhaven.callback import CallbackListener
        with CallbackListener() as listener:
            urllib.request.urlopen(listener.url, timeout=3).read()
            self.assertEqual(len(listener.hits), 1)

    def test_ssrf_hypothesis_from_url_param(self):
        brain = analyse({"parameters": ["url"]}, [])
        self.assertIn("ssrf", [h["id"] for h in brain["hypotheses"]])

    def test_active_lab_ssrf_confirmed_via_callback(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0),
                                     lab_server.LabHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            scope = Scope(name="Lab", targets=[f"127.0.0.1:{port}"],
                          authorisation_confirmed=True,
                          authorisation_note="Local lab.",
                          allowed_modes=["passive", "active"],
                          max_requests=300)
            result = Orchestrator(scope).run(
                f"http://127.0.0.1:{port}", mode="active",
                approve_active=True)
            titles = [f.title for f in result.findings]
            self.assertTrue(any("request forgery confirmed" in t
                                for t in titles), titles)
        finally:
            server.shutdown()
