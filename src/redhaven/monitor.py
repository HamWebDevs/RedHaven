"""Scheduled monitoring with change alerts.

A watch config lists authorised engagements to re-scan on an interval.
Alerts fire only on change — new findings, or a posture-score drop at or
beyond the configured threshold — never on every run. The first scan of a
target is a silent baseline unless alert_on_first is set. Fixed findings
are reported in the run summary but do not alert by default (good news
should not page you); set alert_on_fixed to change that.

Every scan goes through the same scope/authorisation enforcement as the
CLI, web workspace and MCP server.
"""

from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .diff import compare_results
from .models import utc_now
from .orchestrator import Orchestrator
from .scope import Scope, ScopeError
from .store import EngagementStore


@dataclass
class WatchTarget:
    scope_path: str
    target: str
    mode: str = "passive"
    approve_active: bool = False


@dataclass
class WatchConfig:
    targets: list[WatchTarget]
    interval_seconds: int = 3600
    db_path: str = "redhaven.db"
    alert_score_drop: int = 5
    alert_on_first: bool = False
    alert_on_fixed: bool = False
    alert_log: str = ""          # JSONL file path, "" disables
    webhook_url: str = ""        # POST alerts here, "" disables

    @classmethod
    def load(cls, path: str | Path) -> "WatchConfig":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        targets = [WatchTarget(
            scope_path=str(t["scope_path"]),
            target=str(t["target"]),
            mode=str(t.get("mode", "passive")),
            approve_active=bool(t.get("approve_active", False)),
        ) for t in data.get("targets", [])]
        config = cls(
            targets=targets,
            interval_seconds=int(data.get("interval_seconds", 3600)),
            db_path=str(data.get("db_path", "redhaven.db")),
            alert_score_drop=int(data.get("alert_score_drop", 5)),
            alert_on_first=bool(data.get("alert_on_first", False)),
            alert_on_fixed=bool(data.get("alert_on_fixed", False)),
            alert_log=str(data.get("alert_log", "")),
            webhook_url=str(data.get("webhook_url", "")),
        )
        config.validate()
        return config

    def validate(self) -> None:
        if not self.targets:
            raise ScopeError("Watch config has no targets.")
        if self.interval_seconds < 10:
            raise ScopeError("interval_seconds must be at least 10 "
                             "(be polite to the sites you monitor).")
        if self.webhook_url and not self.webhook_url.startswith(
                ("https://", "http://127.0.0.1", "http://localhost")):
            raise ScopeError("webhook_url must be https:// (or localhost for testing).")
        for target in self.targets:
            if target.mode not in {"passive", "active"}:
                raise ScopeError(f"Unknown mode for {target.target}: {target.mode}")
            if target.mode == "active" and not target.approve_active:
                raise ScopeError(
                    f"Active monitoring of {target.target} needs "
                    "approve_active: true in the watch config.")


@dataclass
class Alert:
    target: str
    reasons: list[str]
    new_findings: list[str] = field(default_factory=list)
    fixed_findings: list[str] = field(default_factory=list)
    score_before: int | None = None
    score_after: int | None = None
    engagement_id: int | None = None
    at: str = field(default_factory=utc_now)

    def text(self) -> str:
        lines = [f"Redhaven alert: {self.target} "
                 f"(score {self.score_before} -> {self.score_after})"]
        lines += [f"  {reason}" for reason in self.reasons]
        lines += [f"  NEW {item}" for item in self.new_findings]
        lines += [f"  FIXED {item}" for item in self.fixed_findings]
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {**self.__dict__, "text": self.text()}


def evaluate_alert(config: WatchConfig, target: str, diff: dict | None,
                   engagement_id: int | None) -> Alert | None:
    """Decide whether a scan result deserves an alert. Pure and testable."""
    if diff is None:
        return None  # baseline handled by caller via alert_on_first
    reasons = []
    if diff.get("new_findings"):
        reasons.append(f"{len(diff['new_findings'])} new finding(s)")
    delta = diff.get("score_delta")
    if isinstance(delta, int) and delta <= -abs(config.alert_score_drop):
        reasons.append(f"posture score dropped {abs(delta)} points")
    if config.alert_on_fixed and diff.get("fixed_findings"):
        reasons.append(f"{len(diff['fixed_findings'])} finding(s) fixed")
    if not reasons:
        return None
    return Alert(
        target=target, reasons=reasons,
        new_findings=diff.get("new_findings", []),
        fixed_findings=diff.get("fixed_findings", [])
        if config.alert_on_fixed else [],
        score_before=diff.get("score_before"),
        score_after=diff.get("score_after"),
        engagement_id=engagement_id)


def send_alert(config: WatchConfig, alert: Alert,
               print_fn: Callable[[str], None] = print) -> list[str]:
    """Deliver an alert to every configured sink; returns sink names used."""
    used = ["console"]
    print_fn(alert.text())
    if config.alert_log:
        with open(config.alert_log, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(alert.to_dict()) + "\n")
        used.append("alert_log")
    if config.webhook_url:
        payload = json.dumps(
            {"text": alert.text(), "alert": alert.to_dict()}).encode()
        request = urllib.request.Request(
            config.webhook_url, data=payload, method="POST",
            headers={"Content-Type": "application/json",
                     "User-Agent": "Redhaven monitor"})
        with urllib.request.urlopen(request, timeout=10) as response:
            response.read()
        used.append("webhook")
    return used


def run_watch_once(config: WatchConfig,
                   print_fn: Callable[[str], None] = print) -> list[dict]:
    """Scan every target once, diff, alert on change. Returns run summaries."""
    summaries = []
    store = EngagementStore(config.db_path)
    try:
        for watch in config.targets:
            scope = Scope.load(watch.scope_path)
            result = Orchestrator(scope).run(
                watch.target, mode=watch.mode,
                approve_active=watch.approve_active)
            previous = store.latest_for_target(watch.target)
            diff = compare_results(previous, result.to_dict()) if previous else None
            if diff:
                result.summary["diff_vs_previous"] = diff
            engagement_id = store.save(result)

            alert = None
            if diff is None and config.alert_on_first:
                alert = Alert(
                    target=watch.target,
                    reasons=["first monitored scan (baseline)"],
                    score_after=result.posture_score,
                    engagement_id=engagement_id)
            else:
                alert = evaluate_alert(config, watch.target, diff, engagement_id)
            sinks = send_alert(config, alert, print_fn) if alert else []
            summaries.append({
                "target": watch.target,
                "engagement_id": engagement_id,
                "posture_score": result.posture_score,
                "baseline": diff is None,
                "new_findings": diff.get("new_findings", []) if diff else [],
                "fixed_findings": diff.get("fixed_findings", []) if diff else [],
                "score_delta": diff.get("score_delta") if diff else None,
                "alerted": bool(alert),
                "alert_sinks": sinks,
            })
    finally:
        store.close()
    return summaries


def run_watch_loop(config: WatchConfig, max_cycles: int = 0,
                   print_fn: Callable[[str], None] = print,
                   sleep_fn: Callable[[float], None] = time.sleep) -> int:
    """Run cycles until interrupted (or max_cycles reached). Returns cycles run."""
    cycle = 0
    while True:
        cycle += 1
        summaries = run_watch_once(config, print_fn=print_fn)
        for summary in summaries:
            state = "baseline" if summary["baseline"] else \
                f"delta {summary['score_delta']:+d}" \
                if isinstance(summary["score_delta"], int) else "no diff"
            print_fn(f"[watch] {summary['target']} score "
                     f"{summary['posture_score']}/100 ({state})"
                     + (" ALERTED" if summary["alerted"] else ""))
        if max_cycles and cycle >= max_cycles:
            return cycle
        sleep_fn(config.interval_seconds)
