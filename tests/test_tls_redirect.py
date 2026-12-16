import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

from lab_server import LabHandler  # noqa: E402
from redhaven.http_client import (  # noqa: E402
    RedirectHop,
    SafeHttpClient,
    analyse_redirect_chain,
    grade_tls,
    probe_tls_versions,
)
from redhaven.orchestrator import Orchestrator  # noqa: E402
from redhaven.scope import Scope  # noqa: E402


def versions(**statuses):
    base = {label: {"status": "not_accepted", "detail": "", "cipher": ""}
            for label in ("TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3")}
    for label, status in statuses.items():
        base[label.replace("_", " ")]["status"] = status
    return base


def titles(analysis):
    return {title for _, title, _, _ in analysis["findings"]}


class TlsGradingTests(unittest.TestCase):
    def test_modern_only_grades_a_with_strong_cipher(self):
        graded = grade_tls(
            versions(**{"TLS_1.2": "accepted", "TLS_1.3": "accepted"}),
            "TLS_AES_256_GCM_SHA384", 256)
        self.assertEqual(graded["grade"], "A")
        self.assertEqual(graded["findings"], [])
        self.assertIn("TLS version posture",
                      {label for label, _ in graded["observations"]})

    def test_tls12_only_grades_b(self):
        graded = grade_tls(versions(**{"TLS_1.2": "accepted"}),
                           "ECDHE-RSA-AES128-GCM-SHA256", 128)
        self.assertEqual(graded["grade"], "B")

    def test_deprecated_versions_are_a_finding(self):
        graded = grade_tls(
            versions(**{"TLS_1.0": "accepted", "TLS_1.1": "accepted",
                        "TLS_1.2": "accepted"}),
            "ECDHE-RSA-AES128-GCM-SHA256", 128)
        self.assertEqual(graded["grade"], "D")
        finding = graded["findings"][0]
        self.assertEqual(finding[0], "medium")
        self.assertIn("TLS 1.0, TLS 1.1", finding[1])

    def test_untestable_is_never_claimed_disabled(self):
        graded = grade_tls(
            versions(**{"TLS_1.0": "untestable", "TLS_1.1": "untestable",
                        "TLS_1.2": "accepted", "TLS_1.3": "accepted"}),
            "TLS_AES_128_GCM_SHA256", 128)
        self.assertEqual(graded["findings"], [])
        labels = {label for label, _ in graded["observations"]}
        self.assertIn("TLS 1.0 could not be tested", labels)
        # No "only modern TLS" claim while old versions are untested.
        self.assertNotIn("TLS version posture", labels)
        for label, value in graded["observations"]:
            if "could not be tested" in label:
                self.assertIn("not evidence", value)

    def test_weak_and_non_forward_secret_ciphers(self):
        weak = grade_tls(versions(**{"TLS_1.2": "accepted"}),
                         "ECDHE-RSA-RC4-SHA", 128)
        self.assertEqual(weak["grade"], "F")
        self.assertIn("Weak TLS cipher suite negotiated", titles(weak))

        triple_des = grade_tls(versions(**{"TLS_1.2": "accepted"}),
                               "DES-CBC3-SHA", 168)
        self.assertIn("Weak TLS cipher suite negotiated", titles(triple_des))

        rsa = grade_tls(versions(**{"TLS_1.2": "accepted"}),
                        "TLS_RSA_WITH_AES_128_CBC_SHA", 128)
        self.assertIn("TLS cipher suite has no forward secrecy", titles(rsa))

        small = grade_tls(versions(**{"TLS_1.2": "accepted"}),
                          "ECDHE-RSA-AES128-GCM-SHA256", 64)
        self.assertIn("TLS cipher suite below 128 bits", titles(small))

    def test_nothing_accepted_grades_unknown(self):
        graded = grade_tls(versions(**{"TLS_1.0": "untestable"}))
        self.assertEqual(graded["grade"], "unknown")


class RedirectAnalysisTests(unittest.TestCase):
    def test_no_redirects(self):
        analysis = analyse_redirect_chain([])
        self.assertEqual(analysis["findings"], [])
        self.assertIn("none", analysis["observations"][0][1])

    def test_https_downgrade_is_high(self):
        chain = [RedirectHop(301, "https://example.co.uk/",
                             "http://example.co.uk/")]
        analysis = analyse_redirect_chain(chain)
        finding = analysis["findings"][0]
        self.assertEqual(finding[0], "high")
        self.assertIn("HTTPS down to HTTP", finding[1])

    def test_permanent_upgrade_is_good_temporary_is_low(self):
        good = analyse_redirect_chain(
            [RedirectHop(301, "http://example.co.uk/",
                         "https://example.co.uk/")])
        self.assertEqual(good["findings"], [])
        self.assertIn("HTTP-to-HTTPS upgrade",
                      {label for label, _ in good["observations"]})

        temp = analyse_redirect_chain(
            [RedirectHop(302, "http://example.co.uk/",
                         "https://example.co.uk/")])
        self.assertIn("HTTP-to-HTTPS upgrade uses a temporary redirect",
                      titles(temp))

    def test_loop_long_chain_and_cross_host(self):
        loop = analyse_redirect_chain([
            RedirectHop(302, "http://127.0.0.1/a", "http://127.0.0.1/b"),
            RedirectHop(302, "http://127.0.0.1/b", "http://127.0.0.1/a"),
        ])
        self.assertIn("Homepage redirect loop", titles(loop))

        long_chain = [RedirectHop(301, f"http://127.0.0.1/{i}",
                                  f"http://127.0.0.1/{i + 1}")
                      for i in range(4)]
        self.assertIn("Long homepage redirect chain",
                      titles(analyse_redirect_chain(long_chain)))

        cross = analyse_redirect_chain(
            [RedirectHop(301, "https://example.co.uk/",
                         "https://www.example.co.uk/")])
        self.assertIn("Homepage redirects to a different host", titles(cross))


class LabRedirectIntegrationTests(unittest.TestCase):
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

    def test_homepage_chain_captured_and_budget_charged_per_hop(self):
        client = SafeHttpClient(self.scope)
        resp = client.fetch(self.target)
        self.assertEqual(resp.status, 200)
        self.assertEqual([hop.status for hop in resp.redirect_chain],
                         [302, 301])
        self.assertTrue(resp.final_url.endswith("/home"))
        # 1 initial request + 2 redirect hops.
        self.assertEqual(client.requests_made, 3)

    def test_scan_reports_chain_in_observations_and_summary(self):
        result = Orchestrator(self.scope).run(self.target, mode="passive")
        labels = {o.label: o.value for o in result.observations}
        self.assertIn("2 hop(s)", labels["Redirect chain"])
        self.assertEqual(len(result.summary["redirect_chain"]), 2)
        self.assertEqual(result.summary["redirect_chain"][0]["status"], 302)
        audit = " ".join(a.detail for a in result.audit)
        self.assertIn("/landing", audit)

    def test_redirect_loop_terminates_with_chain(self):
        client = SafeHttpClient(self.scope)
        resp = client.fetch(f"{self.target}/redirect-loop-a")
        self.assertGreaterEqual(len(resp.redirect_chain), 2)
        analysis = analyse_redirect_chain(resp.redirect_chain)
        self.assertIn("Homepage redirect loop", titles(analysis))

    def test_out_of_scope_redirect_blocked_not_followed(self):
        client = SafeHttpClient(self.scope)
        resp = client.fetch(f"{self.target}/redirect-cross-host")
        self.assertIn("out-of-scope", resp.error)
        self.assertEqual(len(resp.redirect_chain), 1)
        self.assertIn("localhost", resp.redirect_chain[0].to_url)


@unittest.skipUnless(shutil.which("openssl"),
                     "openssl CLI needed to mint a throwaway lab certificate")
class TlsProbeIntegrationTests(unittest.TestCase):
    """Real handshakes against a local TLS 1.2+ lab server (self-signed)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cert = str(Path(cls.tmp.name) / "cert.pem")
        key = str(Path(cls.tmp.name) / "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", key, "-out", cert, "-days", "2",
             "-subj", "/CN=localhost"],
            check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        cls.server.socket = context.wrap_socket(cls.server.socket,
                                                server_side=True)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.tmp.cleanup()

    def test_probe_accepts_modern_rejects_or_cannot_test_old(self):
        spent = []
        results = probe_tls_versions(
            "127.0.0.1", self.port, timeout=5.0,
            budget=lambda: spent.append(1) or True)
        self.assertEqual(len(spent), 4)  # one budget unit per handshake
        self.assertEqual(results["TLS 1.2"]["status"], "accepted")
        self.assertEqual(results["TLS 1.3"]["status"], "accepted")
        self.assertTrue(results["TLS 1.3"]["cipher"])
        for old in ("TLS 1.0", "TLS 1.1"):
            # Server requires 1.2+, so old versions must never show accepted;
            # depending on the OpenSSL build they are refused or untestable.
            self.assertIn(results[old]["status"],
                          {"not_accepted", "untestable"})
        graded = grade_tls(results, results["TLS 1.3"]["cipher"], 256)
        self.assertNotIn("Deprecated TLS version(s) accepted: TLS 1.0",
                         titles(graded))

    def test_budget_exhaustion_marks_untestable(self):
        results = probe_tls_versions("127.0.0.1", self.port,
                                     budget=lambda: False)
        self.assertTrue(all(r["status"] == "untestable"
                            for r in results.values()))
        self.assertIn("budget", results["TLS 1.2"]["detail"])


if __name__ == "__main__":
    unittest.main()


class TlsFalsePositiveTests(unittest.TestCase):
    def test_direct_tls_failure_is_deferred_not_a_finding(self):
        # A direct socket can fail through an intercepting proxy while
        # the HTTPS homepage is healthy (seen live against a
        # Cloudflare Pages site on 2026-12-16). Judgement waits for
        # the homepage fetch.
        from redhaven import agents
        from redhaven.http_client import SafeHttpClient
        from redhaven.scope import Scope
        scope = Scope(name="T", targets=["example.com"],
                      authorisation_confirmed=True,
                      authorisation_note="test",
                      allowed_modes=["passive"], max_requests=50)
        ctx = agents.AgentContext(
            scope=scope, client=SafeHttpClient(scope),
            target="https://example.com")
        original = agents.tls_certificate
        original_probe = agents.probe_tls_versions
        agents.tls_certificate = lambda *a, **k: {
            "error": "[SSL: WRONG_VERSION_NUMBER] wrong version number"}
        agents.probe_tls_versions = lambda *a, **k: {}
        try:
            agents.ReconAgent()._check_tls(ctx, "example.com", 443)
        finally:
            agents.tls_certificate = original
            agents.probe_tls_versions = original_probe
        self.assertIn("WRONG_VERSION_NUMBER", ctx.tls_error)
        self.assertFalse(any(f.title == "TLS handshake failed"
                             for f in ctx.findings))
