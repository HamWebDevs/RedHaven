import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

from lab_server import LabHandler  # noqa: E402
from redhaven import orchestrator as orchestrator_module  # noqa: E402
from redhaven.orchestrator import Orchestrator  # noqa: E402
from redhaven.report import render_html  # noqa: E402
from redhaven.scope import Scope  # noqa: E402


class ObjectiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever,
                         daemon=True).start()
        cls.target = f"http://127.0.0.1:{cls.port}"
        cls.scope = Scope(
            name="Objective lab test",
            targets=[f"127.0.0.1:{cls.port}"],
            authorisation_confirmed=True,
            authorisation_note="Local lab server started by the test suite.",
            allowed_modes=["passive", "active"],
        )
        cls.scope.validate()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_full_run_completes_every_objective(self):
        events = []
        result = Orchestrator(self.scope).run(
            self.target, mode="active", approve_active=True,
            on_event=events.append)
        self.assertEqual([o.id for o in result.objectives],
                         ["validate-scope", "map-surface",
                          "assess-wordpress", "assess-autonomous",
                          "analyse"])
        self.assertTrue(all(o.status == "completed"
                            for o in result.objectives))
        # Lab now also fails CORS/methods/password-form checks: floor score.
        self.assertEqual(result.posture_score, 10)
        # Requests are attributed per objective and add up.
        self.assertEqual(sum(o.requests_used for o in result.objectives),
                         result.summary["requests_made"])
        self.assertEqual(result.objectives[0].requests_used, 0)
        # Handoffs are audit-logged; objective events stream in order.
        self.assertTrue(any(a.action == "handoff" for a in result.audit))
        kinds = [e["kind"] for e in events]
        self.assertEqual(kinds.count("objective_started"), 5)
        self.assertEqual(kinds.count("objective_completed"), 5)
        self.assertEqual([e["seq"] for e in events],
                         list(range(1, len(events) + 1)))
        self.assertTrue(all("objective_id" in e for e in events))
        # Serialised for JSON reports / the workspace API.
        data = result.to_dict()
        self.assertEqual(data["objectives"][1]["status"], "completed")
        self.assertIn("Objectives", render_html(result))

    def test_selective_run_pulls_in_dependencies_and_analysis(self):
        result = Orchestrator(self.scope).run(
            self.target, objectives=["assess-wordpress"])
        self.assertEqual([o.id for o in result.objectives],
                         ["validate-scope", "map-surface",
                          "assess-wordpress", "analyse"])
        result = Orchestrator(self.scope).run(
            self.target, objectives=["map-surface"])
        self.assertEqual([o.id for o in result.objectives],
                         ["validate-scope", "map-surface", "analyse"])
        titles = {f.title for f in result.findings}
        self.assertNotIn("XML-RPC endpoint enabled", titles)
        self.assertEqual(result.summary["objectives"]["map-surface"],
                         "completed")

    def test_unknown_objective_refused(self):
        with self.assertRaises(ValueError):
            Orchestrator(self.scope).objectives(
                self.target, selected=["exploit-everything"])
        with self.assertRaises(ValueError):
            Orchestrator(self.scope).run(
                self.target, objectives=["exploit-everything"])

    def test_failed_objective_skips_dependents_but_still_scores(self):
        with mock.patch.object(
                orchestrator_module.ReconAgent, "run",
                side_effect=RuntimeError("lab exploded")):
            result = Orchestrator(self.scope).run(self.target)
        statuses = {o.id: o.status for o in result.objectives}
        self.assertEqual(statuses["validate-scope"], "completed")
        self.assertEqual(statuses["map-surface"], "failed")
        self.assertEqual(statuses["assess-wordpress"], "skipped")
        self.assertEqual(statuses["analyse"], "completed")
        failed = [o for o in result.objectives if o.status == "failed"][0]
        self.assertIn("lab exploded", failed.error)
        # No findings were collected, and the report says so honestly
        # rather than pretending the target was assessed clean.
        self.assertEqual(result.findings, [])
        self.assertTrue(result.summary["incomplete"])
        self.assertIn("Incomplete coverage",
                      result.summary["next_steps"][0])


if __name__ == "__main__":
    unittest.main()
