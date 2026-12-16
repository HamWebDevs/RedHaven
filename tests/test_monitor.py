import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

from lab_server import LabHandler  # noqa: E402
from redhaven.monitor import (  # noqa: E402
    Alert, WatchConfig, WatchTarget, evaluate_alert, run_watch_loop,
    run_watch_once, send_alert)
from redhaven.scope import ScopeError  # noqa: E402


def config(**overrides) -> WatchConfig:
    data = dict(targets=[WatchTarget("scope.json", "http://127.0.0.1:8765")])
    data.update(overrides)
    cfg = WatchConfig(**data)
    cfg.validate()
    return cfg


class AlertRuleTests(unittest.TestCase):
    def diff(self, **overrides):
        base = {"new_findings": [], "fixed_findings": [],
                "score_before": 80, "score_after": 80, "score_delta": 0}
        base.update(overrides)
        return base

    def test_no_change_no_alert(self):
        self.assertIsNone(evaluate_alert(config(), "t", self.diff(), 1))

    def test_new_finding_alerts(self):
        alert = evaluate_alert(
            config(), "t", self.diff(new_findings=["[HIGH] New thing"]), 1)
        self.assertIsNotNone(alert)
        self.assertIn("NEW [HIGH] New thing", alert.text())

    def test_score_drop_threshold(self):
        small = self.diff(score_after=77, score_delta=-3)
        self.assertIsNone(evaluate_alert(config(), "t", small, 1))
        big = self.diff(score_after=70, score_delta=-10)
        self.assertIsNotNone(evaluate_alert(config(), "t", big, 1))

    def test_fixed_only_alerts_when_configured(self):
        diff = self.diff(fixed_findings=["[LOW] Gone"], score_delta=4,
                         score_after=84)
        self.assertIsNone(evaluate_alert(config(), "t", diff, 1))
        self.assertIsNotNone(evaluate_alert(
            config(alert_on_fixed=True), "t", diff, 1))

    def test_config_validation(self):
        with self.assertRaises(ScopeError):
            config(interval_seconds=1)
        with self.assertRaises(ScopeError):
            config(webhook_url="http://example.com/hook")
        with self.assertRaises(ScopeError):
            WatchConfig(targets=[WatchTarget(
                "s.json", "http://x", mode="active",
                approve_active=False)]).validate()


class SinkTests(unittest.TestCase):
    def test_jsonl_and_webhook_sinks(self):
        received = []

        class Hook(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", 0))
                received.append(json.loads(self.rfile.read(length)))
                self.send_response(200)
                self.end_headers()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Hook)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                log = str(Path(tmp) / "alerts.jsonl")
                cfg = config(alert_log=log,
                             webhook_url=f"http://127.0.0.1:{server.server_address[1]}/hook")
                alert = Alert(target="http://127.0.0.1:8765",
                              reasons=["1 new finding(s)"],
                              new_findings=["[CRITICAL] Exposed .env file"],
                              score_before=40, score_after=30)
                printed = []
                used = send_alert(cfg, alert, print_fn=printed.append)
                self.assertEqual(used, ["console", "alert_log", "webhook"])
                self.assertIn("Exposed .env", printed[0])
                logged = json.loads(Path(log).read_text().strip())
                self.assertEqual(logged["target"], alert.target)
                self.assertEqual(received[0]["alert"]["score_after"], 30)
                self.assertIn("Redhaven alert", received[0]["text"])
        finally:
            server.shutdown()


class WatchIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        cls.port = cls.lab.server_address[1]
        threading.Thread(target=cls.lab.serve_forever, daemon=True).start()
        cls.target = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.lab.shutdown()

    def make_config(self, tmp: str, mode: str = "passive") -> WatchConfig:
        scope = Path(tmp) / "scope.json"
        scope.write_text(json.dumps({
            "name": "Watch lab test", "targets": [f"127.0.0.1:{self.port}"],
            "authorisation_confirmed": True,
            "authorisation_note": "Local lab server started by the test suite.",
            "allowed_modes": ["passive", "active"], "max_requests": 60}))
        return WatchConfig(
            targets=[WatchTarget(str(scope), self.target, mode=mode,
                                 approve_active=(mode == "active"))],
            db_path=str(Path(tmp) / "watch.db"),
            alert_log=str(Path(tmp) / "alerts.jsonl"))

    def test_baseline_silent_then_change_alerts_then_quiet(self):
        with tempfile.TemporaryDirectory() as tmp:
            printed = []
            first = run_watch_once(self.make_config(tmp), print_fn=printed.append)
            self.assertTrue(first[0]["baseline"])
            self.assertFalse(first[0]["alerted"])

            # Same again: no change, no alert.
            second = run_watch_once(self.make_config(tmp), print_fn=printed.append)
            self.assertFalse(second[0]["alerted"])
            self.assertEqual(second[0]["new_findings"], [])

            # Active mode surfaces new findings -> alert fires once.
            third = run_watch_once(self.make_config(tmp, mode="active"),
                                   print_fn=printed.append)
            self.assertTrue(third[0]["alerted"])
            self.assertTrue(any("Exposed .env" in f
                                for f in third[0]["new_findings"]))
            alerts = Path(tmp, "alerts.jsonl").read_text().strip().splitlines()
            self.assertEqual(len(alerts), 1)

    def test_loop_respects_max_cycles(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self.make_config(tmp)
            cfg.interval_seconds = 10
            sleeps = []
            cycles = run_watch_loop(cfg, max_cycles=2,
                                    print_fn=lambda *_: None,
                                    sleep_fn=sleeps.append)
            self.assertEqual(cycles, 2)
            self.assertEqual(sleeps, [10])


if __name__ == "__main__":
    unittest.main()
