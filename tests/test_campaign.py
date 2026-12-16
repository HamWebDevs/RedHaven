import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

import lab_server  # noqa: E402
from redhaven.campaign import concrete_targets, run_campaign  # noqa: E402
from redhaven.scope import Scope  # noqa: E402


class CampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = []
        cls.targets = []
        for _ in range(2):
            server = ThreadingHTTPServer(("127.0.0.1", 0),
                                         lab_server.LabHandler)
            threading.Thread(target=server.serve_forever,
                             daemon=True).start()
            cls.servers.append(server)
            cls.targets.append(
                f"http://127.0.0.1:{server.server_address[1]}")

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.shutdown()

    def scope(self):
        return Scope(
            name="Campaign lab",
            targets=[*self.targets, "*.example.com"],
            authorisation_confirmed=True,
            authorisation_note="Local labs.",
            allowed_modes=["passive", "active"], max_requests=300)

    def test_concrete_targets_skips_wildcards(self):
        urls, wildcards = concrete_targets(self.scope())
        self.assertEqual(urls, self.targets)
        self.assertEqual(wildcards, ["*.example.com"])

    def test_campaign_shared_findings_and_weakest(self):
        campaign = run_campaign(self.scope(), mode="passive")
        self.assertEqual(len(campaign.results), 2)
        self.assertEqual(campaign.skipped_wildcards, ["*.example.com"])
        self.assertIsNotNone(campaign.weakest)
        shared = campaign.shared_findings()
        self.assertTrue(shared)
        self.assertTrue(all(e["target_count"] == 2 for e in shared))
        data = campaign.to_dict()
        self.assertEqual(data["targets_scanned"], 2)
        self.assertIn("critical", data["severity_totals"])


if __name__ == "__main__":
    unittest.main()
