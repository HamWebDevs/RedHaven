import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

import lab_server  # noqa: E402
from redhaven.models import Finding  # noqa: E402
from redhaven.orchestrator import Orchestrator  # noqa: E402
from redhaven.proof import proof_markdown, write_proof_pack  # noqa: E402
from redhaven.scope import Scope  # noqa: E402


class ProofPackTests(unittest.TestCase):
    def result(self):
        return SimpleNamespace(
            engagement="Lab", target="http://127.0.0.1:8765",
            posture_score=10,
            findings=[
                Finding(title="Missing HSTS", severity="low", agent="recon",
                        target="http://127.0.0.1:8765",
                        evidence="No header", remediation="Add HSTS."),
                Finding(title="Exposed .env file", severity="critical",
                        agent="web", target="http://127.0.0.1:8765",
                        evidence="GET /.env -> 200",
                        remediation="Remove it."),
            ])

    def test_proof_markdown_sections(self):
        text = proof_markdown(self.result(), self.result().findings[1], 25)
        for section in ("Evidence (observed, not exploited)",
                        "Reproduce safely", "Impact", "Fix", "Re-test"):
            self.assertIn(section, text)
        self.assertIn("Do not extract", text)

    def test_write_proof_pack_worst_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            written = write_proof_pack(self.result(), tmp)
            self.assertEqual(len(written), 3)
            self.assertTrue(written[0].name == "index.md")
            self.assertIn("critical", written[1].name)


class DeeperProbeLabTests(unittest.TestCase):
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

    def test_active_deeper_probes(self):
        result = Orchestrator(self.scope).run(
            self.target, mode="active", approve_active=True)
        titles = [f.title for f in result.findings]
        self.assertIn("Database error disclosed via 'id' parameter", titles)
        self.assertIn("Path traversal via 'file' parameter", titles)
        self.assertIn("X-Forwarded-Host reflected by application", titles)

    def test_passive_no_deeper_probes(self):
        result = Orchestrator(self.scope).run(self.target, mode="passive")
        titles = [f.title for f in result.findings]
        self.assertFalse(any("Database error" in t for t in titles))
        hypothesis_ids = [h["id"] for h in
                          result.summary["brain"]["hypotheses"]]
        self.assertIn("error-injection", hypothesis_ids)
        self.assertIn("path-traversal", hypothesis_ids)


if __name__ == "__main__":
    unittest.main()
