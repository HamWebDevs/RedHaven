"""Campaign mode: assess every concrete target in a scope, together.

One command sweeps all your authorised sites (or a bounty program's
named hosts), then reasons across them: which weaknesses repeat,
which target is weakest, and where one fix lifts several sites.
Wildcard scope entries are never expanded automatically — discovered
hosts still need an operator decision before they are scanned.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .orchestrator import Orchestrator
from .scope import Scope


@dataclass
class CampaignResult:
    engagement: str
    mode: str
    results: list = field(default_factory=list)
    skipped_wildcards: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @property
    def weakest(self):
        return min(self.results, key=lambda r: r.posture_score, default=None)

    def shared_findings(self) -> list[dict]:
        """Finding titles present on more than one target, worst spread."""
        by_title: dict[str, dict] = {}
        for result in self.results:
            for finding in result.findings:
                entry = by_title.setdefault(finding.title, {
                    "title": finding.title, "severity": finding.severity,
                    "targets": set()})
                entry["targets"].add(result.target)
        shared = [{**e, "targets": sorted(e["targets"]),
                   "target_count": len(e["targets"])}
                  for e in by_title.values() if len(e["targets"]) > 1]
        return sorted(shared, key=lambda e: -e["target_count"])

    def severity_totals(self) -> dict:
        totals: Counter = Counter()
        for result in self.results:
            totals.update(result.summary.get("counts", {}))
        return dict(totals)

    def to_dict(self) -> dict:
        weakest = self.weakest
        return {
            "engagement": self.engagement,
            "mode": self.mode,
            "targets_scanned": len(self.results),
            "skipped_wildcards": self.skipped_wildcards,
            "errors": self.errors,
            "severity_totals": self.severity_totals(),
            "weakest_target": ({"target": weakest.target,
                                "posture_score": weakest.posture_score}
                               if weakest else None),
            "shared_findings": self.shared_findings(),
            "targets": [
                {"target": r.target, "posture_score": r.posture_score,
                 "counts": r.summary.get("counts", {}),
                 "findings": len(r.findings)}
                for r in self.results],
        }


def concrete_targets(scope: Scope) -> tuple[list[str], list[str]]:
    """Split scope entries into scannable URLs and skipped wildcards."""
    urls, wildcards = [], []
    for entry in scope.targets:
        if "*" in entry:
            wildcards.append(entry)
            continue
        urls.append(entry if "://" in entry else f"https://{entry}")
    return urls, wildcards


def run_campaign(scope: Scope, mode: str = "passive",
                 approve_active: bool = False, timeout: float = 8.0,
                 on_event=None) -> CampaignResult:
    urls, wildcards = concrete_targets(scope)
    campaign = CampaignResult(engagement=scope.name, mode=mode,
                              skipped_wildcards=wildcards)
    for url in urls:
        try:
            result = Orchestrator(scope).run(
                url, mode=mode, approve_active=approve_active,
                timeout=timeout, on_event=on_event)
            campaign.results.append(result)
        except Exception as exc:  # one bad target must not kill the sweep
            campaign.errors.append({"target": url, "error": str(exc)})
    return campaign
