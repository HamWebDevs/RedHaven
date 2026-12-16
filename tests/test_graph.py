import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from redhaven.graph import build_graph, graph_summary, graph_to_dot  # noqa: E402


def result(target, score, mode, finished, findings, observations=None):
    return {"target": target, "engagement": "Test", "mode": mode,
            "posture_score": score, "finished_at": finished,
            "findings": findings, "observations": observations or []}


CF7 = {"title": "Contact Form 7 vulnerable to unauthenticated arbitrary file upload",
       "severity": "critical",
       "evidence": "Detected Contact Form 7 6.2.2, below fixed version 6.2.4 "
                   "(CVE-2026-114432). Dataset source: test."}
ENV = {"title": "Exposed .env file", "severity": "critical",
       "evidence": "GET /.env -> 200"}
OBS = [{"label": "plugin: contact-form-7", "value": "version 6.2.2"},
       {"label": "theme: newsup", "value": "version 4.0"},
       {"label": "WordPress version (generator meta)", "value": "6.8"}]


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.graph = build_graph([
            result("http://a.test", 30, "active", "2026-12-16T10:00:00Z",
                   [CF7, ENV], OBS),
            result("http://a.test", 55, "passive", "2026-12-16T12:00:00Z",
                   [CF7], OBS),
            result("http://b.test", 90, "passive", "2026-12-16T11:00:00Z", []),
        ])
        self.by_id = {n["id"]: n for n in self.graph["nodes"]}

    def test_stats_and_status(self):
        stats = self.graph["stats"]
        self.assertEqual(stats["targets"], 2)
        self.assertEqual(stats["components"], 3)
        self.assertEqual(stats["findings_current"], 1)
        self.assertEqual(stats["findings_historical"], 1)
        self.assertEqual(stats["cves"], 1)
        cf7 = self.by_id[
            "finding:http://a.test|Contact Form 7 vulnerable to "
            "unauthenticated arbitrary file upload"]
        self.assertEqual(cf7["status"], "current")
        self.assertEqual(cf7["scans"], 2)
        self.assertEqual(cf7["modes_seen"], ["active", "passive"])
        env = self.by_id["finding:http://a.test|Exposed .env file"]
        self.assertEqual(env["status"], "historical")

    def test_edges(self):
        edges = {(e["source"], e["relation"], e["target"])
                 for e in self.graph["edges"]}
        self.assertIn(("target:http://a.test", "runs",
                       "component:plugin:contact-form-7"), edges)
        self.assertIn(("target:http://a.test", "runs",
                       "component:core:wordpress"), edges)
        self.assertIn(("cve:CVE-2026-114432", "affects",
                       "component:plugin:contact-form-7"), edges)
        runs = [e for e in self.graph["edges"]
                if e["relation"] == "runs"
                and e["target"] == "component:plugin:contact-form-7"]
        self.assertEqual(runs[0]["seen"], 2)

    def test_latest_score_wins(self):
        self.assertEqual(self.by_id["target:http://a.test"]["posture_score"], 55)

    def test_dot_and_summary(self):
        dot = graph_to_dot(self.graph)
        self.assertTrue(dot.startswith("digraph redhaven"))
        self.assertIn("CVE-2026-114432", dot)
        summary = graph_summary(self.graph)
        self.assertIn("2 target(s)", summary)
        self.assertIn("runs contact-form-7 6.2.2", summary)
        self.assertIn("(historical", summary)

    def test_empty_history(self):
        graph = build_graph([])
        self.assertEqual(graph["stats"]["targets"], 0)
        self.assertIn("0 target(s)", graph_summary(graph))


if __name__ == "__main__":
    unittest.main()
