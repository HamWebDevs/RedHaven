import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from redhaven.llm import (  # noqa: E402
    LlmConfig, LlmError, complete, draft_executive_summary)
from redhaven.models import EngagementResult, Finding  # noqa: E402
from redhaven.report import render_html  # noqa: E402

RECEIVED = []


class FakeProvider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length))
        RECEIVED.append({"path": self.path, "payload": payload,
                         "auth": self.headers.get("Authorization", "")})
        if self.path == "/api/chat":
            body = {"message": {"content": "Ollama drafted summary."}}
        elif self.path == "/v1/chat/completions":
            body = {"choices": [{"message": {
                "content": "OpenAI-compatible drafted summary."}}]}
        else:
            self.send_response(404)
            self.end_headers()
            return
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def sample_result() -> EngagementResult:
    result = EngagementResult(
        engagement="Test", target="http://127.0.0.1:8765", mode="passive",
        started_at="2026-12-16T18:00:00Z", finished_at="2026-12-16T18:01:00Z",
        posture_score=40,
        findings=[Finding(title="Exposed .env file", severity="critical",
                          agent="web-wordpress", target="http://127.0.0.1:8765",
                          evidence="GET /.env -> 200",
                          remediation="Remove it.")],
        summary={"counts": {"critical": 1}, "next_steps": ["Remove .env"],
                 "objectives": {"analyse": "completed"}, "incomplete": False})
    return result


class LlmTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeProvider)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        RECEIVED.clear()

    def test_disabled_by_default(self):
        with patch.dict(os.environ, {}, clear=True):
            config = LlmConfig.from_env()
        self.assertFalse(config.enabled)
        with self.assertRaises(LlmError):
            complete(config, "s", "u")

    def test_ollama_completion_and_summary_record(self):
        config = LlmConfig(provider="ollama", base_url=self.base,
                           model="llama-test")
        record = draft_executive_summary(config, sample_result())
        self.assertEqual(record["text"], "Ollama drafted summary.")
        self.assertTrue(record["ai_drafted"])
        self.assertEqual(record["error"], "")
        sent = RECEIVED[0]
        self.assertEqual(sent["path"], "/api/chat")
        user_prompt = sent["payload"]["messages"][1]["content"]
        self.assertIn("Exposed .env file", user_prompt)
        self.assertIn("Do not invent", sent["payload"]["messages"][0]["content"])

    def test_openai_compatible_with_bearer_key(self):
        config = LlmConfig(provider="openai-compatible",
                           base_url=self.base + "/v1", model="gpt-test")
        with patch.dict(os.environ, {"REDHAVEN_LLM_API_KEY": "test-key"}):
            text = complete(config, "system", "user")
        self.assertEqual(text, "OpenAI-compatible drafted summary.")
        self.assertEqual(RECEIVED[0]["auth"], "Bearer test-key")

    def test_provider_failure_recorded_not_raised(self):
        config = LlmConfig(provider="ollama",
                           base_url="http://127.0.0.1:9", model="x",
                           timeout=2.0)
        record = draft_executive_summary(config, sample_result())
        self.assertEqual(record["text"], "")
        self.assertIn("failed", record["error"])

    def test_report_labels_ai_summary(self):
        result = sample_result()
        result.summary["llm_summary"] = {
            "provider": "ollama", "model": "llama-test", "ai_drafted": True,
            "text": "Drafted <script>alert(1)</script> summary.", "error": ""}
        page = render_html(result)
        self.assertIn("AI-drafted by", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>alert", page)


if __name__ == "__main__":
    unittest.main()
