import json
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

from lab_server import LabHandler  # noqa: E402
from redhaven.orchestrator import Orchestrator  # noqa: E402
from redhaven.scope import Scope  # noqa: E402


class AuthenticatedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        cls.port = cls.lab.server_address[1]
        threading.Thread(target=cls.lab.serve_forever, daemon=True).start()
        cls.target = f"http://127.0.0.1:{cls.port}"
        cls.tmp = tempfile.TemporaryDirectory()
        cls.scope_path = str(Path(cls.tmp.name) / "scope.json")
        Path(cls.scope_path).write_text(json.dumps({
            "name": "Auth lab test", "targets": [f"127.0.0.1:{cls.port}"],
            "authorisation_confirmed": True,
            "authorisation_note": "Local lab server started by the test suite.",
            "allowed_modes": ["passive", "active"], "max_requests": 80}))

    @classmethod
    def tearDownClass(cls):
        cls.lab.shutdown()
        cls.tmp.cleanup()

    def run_scan(self, credentials):
        return Orchestrator(Scope.load(self.scope_path)).run(
            self.target, auth_credentials=credentials)

    def test_successful_login_checks_and_no_credential_leak(self):
        result = self.run_scan(("redhaven-test", "lab-test-password"))
        titles = [f.title for f in result.findings]
        self.assertIn("Session cookie missing protective flags", titles)
        self.assertNotIn("Test account login failed", titles)
        self.assertNotIn("Low-privilege account can open admin settings", titles)
        observations = {o.label: o.value for o in result.observations}
        self.assertEqual(observations.get("Test account role"), "subscriber")
        self.assertIn("403", observations.get("Admin settings containment", ""))
        self.assertEqual(result.summary["objectives"]["assess-authenticated"],
                         "completed")
        blob = result.to_json()
        self.assertNotIn("lab-test-password", blob)
        self.assertNotIn("redhaven-test", blob)

    def test_failed_login_is_a_finding_not_a_crash(self):
        result = self.run_scan(("redhaven-test", "wrong-password"))
        titles = [f.title for f in result.findings]
        self.assertIn("Test account login failed", titles)
        self.assertNotIn("wrong-password", result.to_json())

    def test_two_account_idor_confirmed_without_credential_leak(self):
        result = Orchestrator(Scope.load(self.scope_path)).run(
            self.target,
            auth_credentials=("redhaven-test", "lab-test-password"),
            auth_credentials2=("redhaven-test2", "lab-test-password-2"))
        titles = [f.title for f in result.findings]
        self.assertTrue(any("IDOR/BOLA" in title for title in titles),
                        titles)
        blob = result.to_json()
        self.assertNotIn("lab-test-password", blob)
        self.assertNotIn("redhaven-test", blob)

    def test_no_credentials_no_auth_objective(self):
        result = Orchestrator(Scope.load(self.scope_path)).run(self.target)
        self.assertNotIn("assess-authenticated",
                         result.summary["objectives"])


if __name__ == "__main__":
    unittest.main()
