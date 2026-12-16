import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from redhaven.scope import Scope, ScopeError  # noqa: E402


def make_scope(**overrides) -> Scope:
    data = dict(
        name="Test",
        targets=["example.co.uk", "*.example.co.uk", "127.0.0.1:8765"],
        authorisation_confirmed=True,
        authorisation_note="Owner gave written permission, ticket 123.",
        allowed_modes=["passive", "active"],
    )
    data.update(overrides)
    scope = Scope(**data)
    scope.validate()
    return scope


class ScopeTests(unittest.TestCase):
    def test_exact_and_wildcard_targets(self):
        scope = make_scope()
        self.assertTrue(scope.is_target_allowed("https://example.co.uk/"))
        self.assertTrue(scope.is_target_allowed("https://news.example.co.uk/path"))
        self.assertFalse(scope.is_target_allowed("https://example.co.uk.evil.test/"))
        self.assertFalse(scope.is_target_allowed("https://other.test/"))

    def test_port_must_match_when_specified(self):
        scope = make_scope()
        self.assertTrue(scope.is_target_allowed("http://127.0.0.1:8765/"))
        self.assertFalse(scope.is_target_allowed("http://127.0.0.1:9999/"))

    def test_unconfirmed_authorisation_refused(self):
        with self.assertRaises(ScopeError):
            make_scope(authorisation_confirmed=False)

    def test_missing_authorisation_note_refused(self):
        with self.assertRaises(ScopeError):
            make_scope(authorisation_note="  ")

    def test_expired_scope_refused(self):
        with self.assertRaises(ScopeError):
            make_scope(expires_at="2020-01-01")

    def test_active_needs_explicit_approval(self):
        scope = make_scope()
        with self.assertRaises(ScopeError):
            scope.check_mode("active", approve_active=False)
        scope.check_mode("active", approve_active=True)  # must not raise

    def test_mode_not_in_scope_refused(self):
        scope = make_scope(allowed_modes=["passive"])
        with self.assertRaises(ScopeError):
            scope.check_mode("active", approve_active=True)

    def test_out_of_scope_target_refused(self):
        with self.assertRaises(ScopeError):
            make_scope().require_target("https://not-allowlisted.test/")


if __name__ == "__main__":
    unittest.main()
