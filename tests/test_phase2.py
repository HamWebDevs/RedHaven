import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

from lab_server import LabHandler  # noqa: E402
from redhaven.diff import compare_results  # noqa: E402
from redhaven.orchestrator import Orchestrator  # noqa: E402
from redhaven.scope import Scope  # noqa: E402
from redhaven.vulns import load_dataset, match_vulnerability, version_below  # noqa: E402


class VulnDatasetTests(unittest.TestCase):
    def test_version_comparison(self):
        self.assertTrue(version_below("6.2.2", "6.2.4"))
        self.assertTrue(version_below("1.189.0", "1.192.0"))
        self.assertFalse(version_below("6.2.4", "6.2.4"))
        self.assertFalse(version_below("6.2.10", "6.2.4"))
        self.assertFalse(version_below("7.2", "7.2"))

    def test_dataset_entries_have_sources(self):
        entries = load_dataset()
        self.assertGreaterEqual(len(entries), 3)
        for entry in entries:
            self.assertTrue(entry.source_note, entry.slug)
            self.assertTrue(entry.remediation, entry.slug)

    def test_match_only_below_fixed(self):
        hit = match_vulnerability("plugin", "contact-form-7", "6.2.2")
        self.assertIsNotNone(hit)
        self.assertEqual(hit.severity, "critical")
        self.assertIsNone(match_vulnerability("plugin", "contact-form-7", "6.2.6"))
        self.assertIsNone(match_vulnerability("plugin", "unknown-plugin", "1.0"))


class DiffTests(unittest.TestCase):
    def test_new_fixed_persisting(self):
        old = {"finished_at": "t1", "posture_score": 40, "findings": [
            {"title": "A", "target": "x", "severity": "high"},
            {"title": "B", "target": "x", "severity": "low"}]}
        new = {"finished_at": "t2", "posture_score": 70, "findings": [
            {"title": "B", "target": "x", "severity": "low"},
            {"title": "C", "target": "x", "severity": "medium"}]}
        diff = compare_results(old, new)
        self.assertEqual(diff["score_delta"], 30)
        self.assertEqual(diff["new_findings"], ["[MEDIUM] C"])
        self.assertEqual(diff["fixed_findings"], ["[HIGH] A"])
        self.assertEqual(diff["persisting_findings"], ["[LOW] B"])


class Phase2LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.target = f"http://127.0.0.1:{cls.port}"
        cls.scope = Scope(
            name="Lab test", targets=[f"127.0.0.1:{cls.port}"],
            authorisation_confirmed=True,
            authorisation_note="Local lab server started by the test suite.",
            allowed_modes=["passive", "active"])
        cls.scope.validate()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_plugin_fingerprint_and_vuln_match(self):
        result = Orchestrator(self.scope).run(self.target, mode="passive")
        titles = {f.title for f in result.findings}
        self.assertIn(
            "Contact Form 7 vulnerable to unauthenticated arbitrary file upload", titles)
        self.assertIn("WordPress core appears outdated", titles)
        self.assertIn("No security.txt contact file", titles)
        labels = {o.label: o.value for o in result.observations}
        self.assertEqual(labels.get("plugin: contact-form-7"), "version 6.2.2")
        self.assertEqual(labels.get("theme: demo"), "version 1.0")

    def test_active_uploads_listing_probe(self):
        result = Orchestrator(self.scope).run(
            self.target, mode="active", approve_active=True)
        titles = {f.title for f in result.findings}
        self.assertIn("Uploads directory listing enabled", titles)


if __name__ == "__main__":
    unittest.main()
