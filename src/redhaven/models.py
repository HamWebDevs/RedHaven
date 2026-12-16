"""Core data models for Redhaven engagements."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_DEDUCTION = {"critical": 30, "high": 18, "medium": 10, "low": 4, "info": 0}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Finding:
    title: str
    severity: str
    agent: str
    target: str
    evidence: str
    remediation: str
    reference: str = ""
    id: str = ""

    def __post_init__(self) -> None:
        self.severity = self.severity.lower()
        if self.severity not in SEVERITY_ORDER:
            raise ValueError(f"Unknown severity: {self.severity}")
        if not self.id:
            raw = f"{self.agent}|{self.target}|{self.title}|{self.evidence}"
            self.id = "RH-" + hashlib.sha256(raw.encode()).hexdigest()[:10].upper()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Observation:
    agent: str
    target: str
    label: str
    value: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditEvent:
    agent: str
    action: str
    detail: str
    at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PlanStep:
    order: int
    agent: str
    objective: str
    mode: str
    objective_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Objective:
    """One unit of orchestrated work, run with a fresh agent context.

    Objectives form a dependency graph. An objective only receives the
    inputs named in ``inputs`` (an explicit handoff from an earlier
    objective); it never inherits another objective's working state.
    Status moves pending -> running -> completed / failed / skipped.
    """

    id: str
    title: str
    agent: str
    mode: str
    depends_on: list[str] = field(default_factory=list)
    inputs: list[str] = field(default_factory=list)
    success_criteria: str = ""
    status: str = "pending"
    started_at: str = ""
    finished_at: str = ""
    findings: int = 0
    observations: int = 0
    requests_used: int = 0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EngagementResult:
    engagement: str
    target: str
    mode: str
    started_at: str
    finished_at: str = ""
    plan: list[PlanStep] = field(default_factory=list)
    objectives: list[Objective] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    audit: list[AuditEvent] = field(default_factory=list)
    posture_score: int = 100
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement": self.engagement,
            "target": self.target,
            "mode": self.mode,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "plan": [p.to_dict() for p in self.plan],
            "objectives": [o.to_dict() for o in self.objectives],
            "observations": [o.to_dict() for o in self.observations],
            "findings": [f.to_dict() for f in self.findings],
            "audit": [a.to_dict() for a in self.audit],
            "posture_score": self.posture_score,
            "summary": self.summary,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)
