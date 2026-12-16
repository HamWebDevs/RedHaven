import json
import sys
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

from lab_server import LabHandler  # noqa: E402
from redhaven.orchestrator import Orchestrator  # noqa: E402
from redhaven.scope import Scope  # noqa: E402
from redhaven.web import make_handler  # noqa: E402


class StreamingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        cls.port = cls.lab.server_address[1]
        threading.Thread(target=cls.lab.serve_forever, daemon=True).start()
        cls.target = f"http://127.0.0.1:{cls.port}"
        cls.tmp = tempfile.TemporaryDirectory()
        cls.scope_path = str(Path(cls.tmp.name) / "scope.json")
        Path(cls.scope_path).write_text(json.dumps({
            "name": "Streaming lab test", "targets": [f"127.0.0.1:{cls.port}"],
            "authorisation_confirmed": True,
            "authorisation_note": "Local lab server started by the test suite.",
            "allowed_modes": ["passive", "active"], "max_requests": 60}))

    @classmethod
    def tearDownClass(cls):
        cls.lab.shutdown()
        cls.tmp.cleanup()

    def test_orchestrator_event_stream(self):
        events = []
        result = Orchestrator(Scope.load(self.scope_path)).run(
            self.target, mode="active", approve_active=True,
            on_event=events.append)
        kinds = [e["kind"] for e in events]
        self.assertEqual(kinds[0], "plan")
        self.assertEqual(kinds[-1], "complete")
        self.assertIn("finding", kinds)
        self.assertIn("observation", kinds)
        self.assertIn("audit", kinds)
        self.assertEqual([e["seq"] for e in events],
                         list(range(1, len(events) + 1)))
        critical = [e for e in events if e["kind"] == "finding"
                    and e.get("severity") == "critical"]
        self.assertTrue(any("Exposed .env" in e["message"] for e in critical))
        self.assertEqual(events[-1]["posture_score"], result.posture_score)

    def test_no_callback_no_events_no_crash(self):
        result = Orchestrator(Scope.load(self.scope_path)).run(self.target)
        self.assertGreater(result.posture_score, 0)

    def test_workspace_job_sse_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            handler = make_handler(str(Path(tmp) / "web.db"), "test-token")
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{server.server_address[1]}"
            try:
                # Refused synchronously: target not in scope.
                bad = urllib.parse.urlencode({
                    "csrf": "test-token", "scope_path": self.scope_path,
                    "target": "http://127.0.0.1:9", "mode": "passive"}).encode()
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    urllib.request.urlopen(base + "/scan/start", data=bad, timeout=10)
                self.assertEqual(caught.exception.code, 400)

                form = urllib.parse.urlencode({
                    "csrf": "test-token", "scope_path": self.scope_path,
                    "target": self.target, "mode": "active",
                    "approve_active": "yes"}).encode()
                opener = urllib.request.build_opener(NoRedirect())
                try:
                    opener.open(base + "/scan/start", data=form, timeout=10)
                    self.fail("expected redirect to job page")
                except urllib.error.HTTPError as exc:
                    self.assertEqual(exc.code, 303)
                    job_path = exc.headers["Location"]
                self.assertTrue(job_path.startswith("/job/"))

                page = urllib.request.urlopen(base + job_path, timeout=10).read().decode()
                self.assertIn("EventSource", page)
                self.assertIn("Live scan", page)

                events = []
                with urllib.request.urlopen(
                        base + job_path + "/events", timeout=30) as stream:
                    self.assertEqual(stream.headers.get_content_type(),
                                     "text/event-stream")
                    for raw in stream:
                        line = raw.decode().strip()
                        if line.startswith("data: "):
                            events.append(json.loads(line[6:]))
                kinds = [e["kind"] for e in events]
                self.assertEqual(kinds[0], "plan")
                self.assertEqual(kinds[-1], "done")
                self.assertIn("finding", kinds)
                engagement_id = events[-1]["engagement_id"]
                detail = json.loads(urllib.request.urlopen(
                    f"{base}/api/engagements/{engagement_id}", timeout=10).read())
                self.assertEqual(detail["target"], self.target)
            finally:
                server.shutdown()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


if __name__ == "__main__":
    unittest.main()
