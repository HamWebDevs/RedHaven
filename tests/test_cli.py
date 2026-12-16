import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from redhaven.cli import main  # noqa: E402


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_agents_listing(self):
        code, out, _ = self.run_cli(["agents"])
        self.assertEqual(code, 0)
        self.assertIn("recon", out)
        self.assertIn("web-wordpress", out)
        self.assertIn("analyst", out)

    def test_init_scope_leaves_authorisation_unconfirmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "scope.json")
            code, _, _ = self.run_cli(
                ["init-scope", "--target", "example.co.uk", "--out", path])
            self.assertEqual(code, 0)
            data = json.loads(Path(path).read_text())
            self.assertFalse(data["authorisation_confirmed"])
            # And the unconfirmed scope is refused by validate-scope.
            code, _, err = self.run_cli(["validate-scope", path])
            self.assertEqual(code, 2)
            self.assertIn("authorisation", err.lower())


if __name__ == "__main__":
    unittest.main()
