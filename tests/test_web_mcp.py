import io
import json
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

from lab_server import LabHandler  # noqa: E402
from redhaven.mcp_server import handle_message, serve_stdio  # noqa: E402
from redhaven.web import serve  # noqa: E402


class WorkspaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        cls.lab_port = cls.lab.server_address[1]
        threading.Thread(target=cls.lab.serve_forever, daemon=True).start()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = str(Path(cls.tmp.name) / "test.db")
        cls.scope_path = Path(cls.tmp.name) / "scope.json"
        cls.scope_path.write_text(json.dumps({
            "name": "Workspace lab test",
            "targets": [f"127.0.0.1:{cls.lab_port}"],
            "authorisation_confirmed": True,
            "authorisation_note": "Local lab server started by the test suite.",
            "allowed_modes": ["passive", "active"],
            "max_requests": 60,
        }))
        cls.web = serve(db_path=cls.db, host="127.0.0.1", port=0)
        cls.web_port = cls.web.server_address[1]
        threading.Thread(target=cls.web.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.web_port}"
        cls.target = f"http://127.0.0.1:{cls.lab_port}"

    @classmethod
    def tearDownClass(cls):
        cls.web.shutdown()
        cls.lab.shutdown()
        cls.tmp.cleanup()

    def get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=10) as resp:
            return resp.status, resp.read().decode()

    def test_dashboard_and_health(self):
        status, body = self.get("/healthz")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["ok"])
        status, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("Engagements", body)

    def test_scan_flow_with_csrf(self):
        _, form = self.get("/scan")
        token = re.search(r'name="csrf" value="([0-9a-f]+)"', form).group(1)

        # Wrong token is refused before any scan runs.
        bad = urllib.parse.urlencode({
            "csrf": "wrong", "scope_path": str(self.scope_path),
            "target": self.target, "mode": "passive"}).encode()
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(self.base + "/scan", data=bad, timeout=10)
        self.assertEqual(caught.exception.code, 403)

        # Correct token runs the scan and redirects to the engagement.
        good = urllib.parse.urlencode({
            "csrf": token, "scope_path": str(self.scope_path),
            "target": self.target, "mode": "passive"}).encode()
        with urllib.request.urlopen(self.base + "/scan", data=good, timeout=30) as resp:
            page = resp.read().decode()
            final = resp.geturl()
        self.assertIn("/engagement/", final)
        self.assertIn("Posture score", page)
        self.assertIn("Contact Form 7", page)
        self.assertIn("Local brain analysis", page)
        self.assertIn("Hypotheses", page)
        self.assertIn("Attack paths", page)

        status, body = self.get("/api/engagements")
        rows = json.loads(body)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], self.target)

    def test_out_of_scope_scan_refused_in_ui(self):
        _, form = self.get("/scan")
        token = re.search(r'name="csrf" value="([0-9a-f]+)"', form).group(1)
        data = urllib.parse.urlencode({
            "csrf": token, "scope_path": str(self.scope_path),
            "target": "http://127.0.0.1:1", "mode": "passive"}).encode()
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(self.base + "/scan", data=data, timeout=10)
        self.assertEqual(caught.exception.code, 400)
        self.assertIn("not in the allowlist",
                      caught.exception.read().decode())


class McpTests(unittest.TestCase):
    def test_initialize_and_tools_list(self):
        reply = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                "params": {"protocolVersion": "2024-11-05"}})
        self.assertEqual(reply["result"]["serverInfo"]["name"], "redhaven")
        reply = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in reply["result"]["tools"]]
        self.assertIn("redhaven_scan", names)
        self.assertIn("redhaven_plan", names)
        self.assertIsNone(handle_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_agents_tool_and_unknown_method(self):
        reply = handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                "params": {"name": "redhaven_agents",
                                           "arguments": {}}})
        payload = json.loads(reply["result"]["content"][0]["text"])
        self.assertGreaterEqual(len(payload["agents"]), 3)
        reply = handle_message({"jsonrpc": "2.0", "id": 4, "method": "nope"})
        self.assertEqual(reply["error"]["code"], -32601)

    def test_scope_refusal_is_tool_error_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.json"
            scope.write_text(json.dumps({
                "name": "x", "targets": ["127.0.0.1:8765"],
                "authorisation_confirmed": False,
                "authorisation_note": "not confirmed",
                "allowed_modes": ["passive"]}))
            reply = handle_message({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "redhaven_plan",
                           "arguments": {"scope_path": str(scope),
                                         "target": "http://127.0.0.1:8765"}}})
            self.assertTrue(reply["result"]["isError"])
            self.assertIn("authorisation", reply["result"]["content"][0]["text"])

    def test_stdio_round_trip(self):
        stdin = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n")
        stdout = io.StringIO()
        serve_stdio(stdin=stdin, stdout=stdout)
        reply = json.loads(stdout.getvalue().strip())
        self.assertEqual(reply["id"], 1)
        self.assertEqual(reply["result"], {})


if __name__ == "__main__":
    unittest.main()
