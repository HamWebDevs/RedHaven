import io
import json
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from redhaven.bounty import (  # noqa: E402
    bounty_scope_template, discover_subdomains, export_csv,
    export_hackerone_markdown)
from redhaven.http_client import SafeHttpClient  # noqa: E402
from redhaven.models import Finding  # noqa: E402
from redhaven.scope import Scope, ScopeError  # noqa: E402


def bounty_scope() -> Scope:
    return Scope(
        name="Example bounty", targets=["*.example.com", "example.com"],
        authorisation_confirmed=True, authorisation_note="Program policy.",
        out_of_scope=["admin.example.com", "*.internal.example.com"],
        requests_per_minute=120,
        identifying_headers={"X-Bug-Bounty": "researcher1"},
        program={"platform": "HackerOne", "name": "Example"})


class BountyScopeTests(unittest.TestCase):
    def test_exclusions_win_over_wildcard(self):
        scope = bounty_scope()
        self.assertTrue(scope.is_target_allowed("https://www.example.com/"))
        self.assertFalse(scope.is_target_allowed("https://admin.example.com/"))
        self.assertFalse(scope.is_target_allowed("https://db.internal.example.com/"))

    def test_identifying_headers_cannot_hijack(self):
        scope = bounty_scope()
        scope.identifying_headers = {"Authorization": "Bearer x"}
        with self.assertRaises(ScopeError):
            scope.validate()

    def test_template_unconfirmed_with_handle_header(self):
        template = bounty_scope_template(
            "Example", ["*.example.com"], platform="HackerOne",
            handle="researcher1", out_of_scope=["admin.example.com"])
        self.assertFalse(template["authorisation_confirmed"])
        self.assertEqual(template["identifying_headers"],
                         {"X-Bug-Bounty": "researcher1"})
        self.assertEqual(template["requests_per_minute"], 30)
        self.assertEqual(template["allowed_modes"], ["passive"])

    def test_rate_limit_spaces_requests(self):
        scope = bounty_scope()
        scope.requests_per_minute = 600  # 0.1s interval
        client = SafeHttpClient(scope)
        started = time.monotonic()
        for _ in range(3):
            client._respect_rate_limit()
        self.assertGreaterEqual(time.monotonic() - started, 0.18)


class SubdomainTests(unittest.TestCase):
    def test_discovery_filtered_through_scope(self):
        payload = json.dumps([
            {"name_value": "www.example.com\napi.example.com",
             "common_name": "example.com"},
            {"name_value": "admin.example.com", "common_name": ""},
            {"name_value": "*.staging.example.com", "common_name": ""},
            {"name_value": "other.org", "common_name": ""},
        ]).encode()

        def opener(request, timeout=0):
            return io.BytesIO(payload)

        found = discover_subdomains(bounty_scope(), "example.com",
                                    opener=opener)
        self.assertEqual(found["error"], "")
        self.assertIn("www.example.com", found["in_scope"])
        self.assertIn("staging.example.com", found["in_scope"])
        self.assertIn("admin.example.com", found["excluded"])
        self.assertNotIn("other.org", found["in_scope"] + found["excluded"])

    def test_discovery_failure_is_honest(self):
        def opener(request, timeout=0):
            raise OSError("network down")

        found = discover_subdomains(bounty_scope(), "example.com",
                                    opener=opener)
        self.assertIn("failed", found["error"])
        self.assertEqual(found["in_scope"], [])


class ExportTests(unittest.TestCase):
    def result(self):
        return SimpleNamespace(
            engagement="Example bounty", target="https://www.example.com",
            posture_score=40,
            findings=[
                Finding(title="Missing HSTS", severity="low", agent="recon",
                        target="https://www.example.com",
                        evidence="No header", remediation="Add HSTS."),
                Finding(title="Exposed .env", severity="critical",
                        agent="web", target="https://www.example.com",
                        evidence="GET /.env -> 200",
                        remediation="Remove it."),
            ])

    def test_hackerone_markdown_worst_first_with_warning(self):
        text = export_hackerone_markdown(
            self.result(), {"name": "Example", "platform": "HackerOne"})
        self.assertLess(text.index("Exposed .env"), text.index("Missing HSTS"))
        self.assertIn("Verify and reproduce", text)
        self.assertIn("no exploitation was performed", text)

    def test_csv_export(self):
        text = export_csv(self.result())
        lines = text.strip().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[1].startswith("critical,Exposed .env"))


if __name__ == "__main__":
    unittest.main()
