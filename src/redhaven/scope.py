"""Rules-of-engagement / scope enforcement.

Redhaven refuses to touch anything that is not explicitly allowlisted in a
scope file whose authorisation has been confirmed by the operator.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from urllib.parse import urlparse


class ScopeError(ValueError):
    """Raised when a target or mode falls outside the authorised scope."""


@dataclass
class Scope:
    name: str
    targets: list[str]
    authorisation_confirmed: bool = False
    authorisation_note: str = ""
    allowed_modes: list[str] = field(default_factory=lambda: ["passive"])
    expires_at: str = ""
    max_requests: int = 60
    # Bug-bounty program rules (all optional):
    out_of_scope: list[str] = field(default_factory=list)  # exclusions win
    requests_per_minute: int = 0       # 0 = no extra rate limit
    identifying_headers: dict = field(default_factory=dict)
    program: dict = field(default_factory=dict)  # platform/name/url notes

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        scope = cls(
            name=str(data.get("name", "Untitled engagement")),
            targets=[str(t) for t in data.get("targets", [])],
            authorisation_confirmed=bool(data.get("authorisation_confirmed", False)),
            authorisation_note=str(data.get("authorisation_note", "")),
            allowed_modes=[str(m).lower() for m in data.get("allowed_modes", ["passive"])],
            expires_at=str(data.get("expires_at", "")),
            max_requests=int(data.get("max_requests", 60)),
            out_of_scope=[str(t) for t in data.get("out_of_scope", [])],
            requests_per_minute=int(data.get("requests_per_minute", 0)),
            identifying_headers={
                str(k): str(v)
                for k, v in (data.get("identifying_headers") or {}).items()},
            program=dict(data.get("program") or {}),
        )
        scope.validate()
        return scope

    def validate(self) -> None:
        if not self.targets:
            raise ScopeError("Scope has no targets. Add at least one allowlisted target.")
        if not self.authorisation_confirmed:
            raise ScopeError(
                "authorisation_confirmed is false. Only set it to true for systems "
                "you own or have explicit written permission to test."
            )
        if not self.authorisation_note.strip():
            raise ScopeError("authorisation_note is empty. Record who authorised this test and how.")
        bad_modes = set(self.allowed_modes) - {"passive", "active"}
        if bad_modes:
            raise ScopeError(f"Unknown mode(s) in scope: {', '.join(sorted(bad_modes))}")
        if self.max_requests < 1 or self.max_requests > 500:
            raise ScopeError("max_requests must be between 1 and 500.")
        if self.requests_per_minute < 0 or self.requests_per_minute > 600:
            raise ScopeError("requests_per_minute must be between 0 and 600.")
        for header in self.identifying_headers:
            if header.lower() in {"host", "cookie", "authorization",
                                  "content-length"}:
                raise ScopeError(
                    f"identifying_headers may not set {header!r}.")
        if self.expires_at:
            try:
                expiry = date.fromisoformat(self.expires_at)
            except ValueError as exc:
                raise ScopeError("expires_at must be YYYY-MM-DD.") from exc
            if expiry < date.today():
                raise ScopeError(f"Scope expired on {self.expires_at}. Renew authorisation first.")

    def check_mode(self, mode: str, approve_active: bool = False) -> None:
        mode = mode.lower()
        if mode not in {"passive", "active"}:
            raise ScopeError(f"Unknown mode: {mode}")
        if mode not in self.allowed_modes:
            raise ScopeError(
                f"Mode '{mode}' is not in allowed_modes {self.allowed_modes} for this scope."
            )
        if mode == "active" and not approve_active:
            raise ScopeError(
                "Active checks need the explicit --approve-active flag for this run."
            )

    def is_target_allowed(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False
        host = parsed.hostname.lower()
        port = parsed.port
        for entry in self.out_of_scope:
            if self._entry_matches(entry, host, port):
                return False
        for entry in self.targets:
            if self._entry_matches(entry, host, port):
                return True
        return False

    @staticmethod
    def _entry_matches(entry: str, host: str, port: int | None) -> bool:
        entry = entry.strip().lower()
        if "://" in entry:
            parsed = urlparse(entry)
            entry_host = (parsed.hostname or "").lower()
            entry_port = parsed.port
        elif ":" in entry and not entry.startswith("*."):
            entry_host, _, raw_port = entry.rpartition(":")
            entry_port = int(raw_port) if raw_port.isdigit() else None
        else:
            entry_host, entry_port = entry, None
        if entry_port is not None and port is not None and entry_port != port:
            return False
        if entry_host.startswith("*."):
            suffix = entry_host[1:]  # ".example.co.uk"
            return host.endswith(suffix) and host != suffix[1:]
        return host == entry_host

    def require_target(self, url: str) -> None:
        if not self.is_target_allowed(url):
            raise ScopeError(
                f"Target {url!r} is not in the allowlist {self.targets}. Refusing to touch it."
            )


def scope_template(name: str, target: str) -> dict:
    """A safe starting template: authorisation deliberately left unconfirmed."""
    return {
        "name": name,
        "targets": [target],
        "authorisation_confirmed": False,
        "authorisation_note": "REPLACE: who owns this system and where written permission is recorded.",
        "allowed_modes": ["passive"],
        "expires_at": "",
        "max_requests": 60,
    }
