"""Orchestrator: objective-based execution of specialist agents.

An engagement is a small dependency graph of objectives. Each objective
runs with a *fresh* AgentContext: it sees only the inputs explicitly
handed to it by an earlier objective (recorded on the objective and in
the audit log), never another objective's working state. The scope, the
allowlist-checking HTTP client (and therefore the request budget) and
the live-event sequence are shared across the whole engagement — those
are guardrails, not working state.

If an objective fails, its dependents are skipped, independent work
continues, and the analyst still scores whatever was collected. The
failure is recorded on the objective, never hidden.
"""

from __future__ import annotations

from typing import Callable

from .agents import (AgentContext, AnalystAgent, AuthenticatedAgent,
                     AutonomousAgent, ReconAgent, WebWordPressAgent)
from .brain import analyse as brain_analyse
from .http_client import SafeHttpClient
from .models import EngagementResult, Objective, PlanStep, utc_now
from .scope import Scope

# Objective ids, in dependency order. "analyse" always runs last so a
# selective run still produces a score and prioritised next steps.
OBJECTIVE_IDS = ("validate-scope", "map-surface", "assess-wordpress",
                 "assess-autonomous", "assess-authenticated", "analyse")


class Orchestrator:
    def __init__(self, scope: Scope) -> None:
        self.scope = scope

    # -- planning -----------------------------------------------------

    def objectives(self, target: str, mode: str = "passive",
                   selected: list[str] | None = None,
                   authenticated: bool = False) -> list[Objective]:
        """The objective graph for a target, without sending traffic.

        ``selected`` narrows the run to those objectives; their
        dependencies (and the final analysis) are pulled in automatically.
        Unknown ids are refused rather than silently ignored.
        """
        self.scope.require_target(target)
        graph = [
            Objective(
                id="validate-scope",
                title="Validate scope, authorisation and mode before any "
                      "packet is sent.",
                agent="orchestrator", mode=mode,
                success_criteria="Target is allowlisted, authorisation is "
                                 "confirmed and the mode is permitted."),
            Objective(
                id="map-surface",
                title="DNS, TLS, security headers, cookies, robots.txt "
                      "and sitemap.",
                agent=ReconAgent.name, mode="passive",
                depends_on=["validate-scope"],
                inputs=["scope", "target"],
                success_criteria="Homepage fetched (or its failure "
                                 "recorded) and the public surface "
                                 "described with evidence."),
            Objective(
                id="assess-wordpress",
                title="WordPress fingerprint, REST API namespaces, "
                      "XML-RPC, readme and login surface"
                      + ("; approved exposure probes (.env, .git, config "
                         "backups, archives) and REST user enumeration."
                         if mode == "active" else "."),
                agent=WebWordPressAgent.name, mode=mode,
                depends_on=["map-surface"],
                inputs=["homepage_body", "homepage_headers",
                        "homepage_redirect_chain", "tls_summary"],
                success_criteria="WordPress presence determined and every "
                                 "applicable check either ran or was "
                                 "audit-logged as skipped."),
        ]
        graph.append(Objective(
            id="assess-autonomous",
            title="Local brain: hypotheses and attack paths from the "
                  "surface and findings"
                  + ("; safe verification probes (open redirect, "
                     "reflected input, host header)."
                     if mode == "active" else "."),
            agent=AutonomousAgent.name, mode=mode,
            depends_on=["assess-wordpress"],
            inputs=["surface", "findings_so_far"],
            success_criteria="Hypotheses ranked with confidence; "
                             "active probes confirm or clear them."))
        if authenticated:
            graph.append(Objective(
                id="assess-authenticated",
                title="Owner test-account login, session cookie flags, "
                      "role exposure and 2FA presence.",
                agent=AuthenticatedAgent.name, mode=mode,
                depends_on=["assess-wordpress"],
                inputs=["test_account_credentials"],
                success_criteria="One login with the supplied test "
                                 "account; credentials never recorded; "
                                 "role containment checked."))
        graph.append(Objective(
                id="analyse",
                title="Dedupe findings, posture score, prioritised "
                      "remediation.",
                agent=AnalystAgent.name, mode=mode,
                depends_on=["map-surface", "assess-wordpress",
                            "assess-autonomous"]
                + (["assess-authenticated"] if authenticated else []),
                inputs=["findings", "observations"],
                success_criteria="Findings deduplicated and scored; "
                                 "next steps prioritised."))
        if selected is None:
            return graph
        known = {o.id for o in graph}
        unknown = [s for s in selected if s not in known]
        if unknown:
            raise ValueError(
                f"Unknown objective(s): {', '.join(unknown)}. "
                f"Known objectives: {', '.join(OBJECTIVE_IDS)}.")
        wanted = set(selected) | {"analyse"}
        # Pull in dependencies transitively.
        changed = True
        while changed:
            changed = False
            for objective in graph:
                # Analysis always runs on whatever was collected; its
                # listed dependencies must not force objectives the
                # operator did not select back into the run.
                if objective.id in wanted and objective.id != "analyse":
                    for dep in objective.depends_on:
                        if dep not in wanted:
                            wanted.add(dep)
                            changed = True
        chosen = [o for o in graph if o.id in wanted]
        for objective in chosen:
            objective.depends_on = [d for d in objective.depends_on
                                    if d in wanted]
        return chosen

    def plan(self, target: str, mode: str = "passive",
             selected: list[str] | None = None,
             authenticated: bool = False) -> list[PlanStep]:
        """Back-compatible flat plan derived from the objective graph."""
        return [
            PlanStep(order=i + 1, agent=o.agent, objective=o.title,
                     mode=o.mode, objective_id=o.id)
            for i, o in enumerate(
                self.objectives(target, mode, selected, authenticated))
        ]

    # -- execution ----------------------------------------------------

    def run(self, target: str, mode: str = "passive",
            approve_active: bool = False, timeout: float = 8.0,
            on_event: Callable[[dict], None] | None = None,
            objectives: list[str] | None = None,
            auth_credentials: tuple[str, str] | None = None,
            auth_credentials2: tuple[str, str] | None = None,
            templates: list[dict] | None = None,
            suppressions: list[dict] | None = None) -> EngagementResult:
        self.scope.require_target(target)
        self.scope.check_mode(mode, approve_active=approve_active)
        graph = self.objectives(target, mode, objectives,
                                authenticated=auth_credentials is not None)

        result = EngagementResult(
            engagement=self.scope.name,
            target=target,
            mode=mode,
            started_at=utc_now(),
            plan=self.plan(target, mode, objectives,
                           authenticated=auth_credentials is not None),
            objectives=graph,
        )
        client = SafeHttpClient(self.scope, timeout=timeout)
        event_counter = [0]

        def fresh_context(objective: Objective) -> AgentContext:
            return AgentContext(
                scope=self.scope, client=client, target=target, mode=mode,
                on_event=on_event, objective_id=objective.id,
                _event_counter=event_counter)

        # Orchestrator-level context: plan/complete events and the
        # authorisation audit entries. Also fresh — it holds no agent
        # working state.
        root = fresh_context(graph[0])
        root.emit("plan", "orchestrator",
                  f"Operation plan: {len(graph)} objective(s) for "
                  f"{target} in {mode} mode.",
                  plan=[step.to_dict() for step in result.plan],
                  objectives=[o.to_dict() for o in graph])

        contexts: dict[str, AgentContext] = {}
        collected_findings: list = []
        collected_observations: list = []
        analysis: dict = {}

        for objective in graph:
            ctx = fresh_context(objective)
            contexts[objective.id] = ctx
            unmet = [d for d in objective.depends_on
                     if self._status(graph, d) not in ("completed",)
                     and objective.id != "analyse"]
            if unmet:
                objective.status = "skipped"
                objective.error = ("Dependency did not complete: "
                                   + ", ".join(unmet))
                ctx.log("orchestrator", "objective-skipped",
                        f"Objective '{objective.id}' skipped: "
                        f"{objective.error}.")
                ctx.emit("objective_skipped", "orchestrator",
                         f"Objective skipped: {objective.id} "
                         f"({objective.error})",
                         objective=objective.to_dict())
                continue

            objective.status = "running"
            objective.started_at = utc_now()
            requests_before = client.requests_made
            ctx.emit("objective_started", objective.agent,
                     f"Objective started: {objective.id} — "
                     f"{objective.title}",
                     objective=objective.to_dict())
            try:
                self._hand_off(objective, ctx, contexts,
                               collected_findings, collected_observations)
                if objective.id == "validate-scope":
                    ctx.log("orchestrator", "authorisation",
                            f"Scope '{self.scope.name}': "
                            f"{self.scope.authorisation_note}")
                    ctx.log("orchestrator", "mode",
                            f"Running in {mode} mode; request budget "
                            f"{self.scope.max_requests}.")
                elif objective.id == "map-surface":
                    ReconAgent().run(ctx)
                elif objective.id == "assess-wordpress":
                    WebWordPressAgent().run(ctx)
                    if templates:
                        from .templates import run_templates
                        run_templates(ctx, templates)
                elif objective.id == "assess-autonomous":
                    AutonomousAgent().run(ctx)
                elif objective.id == "assess-authenticated":
                    assert auth_credentials is not None
                    AuthenticatedAgent().run(
                        ctx, *auth_credentials,
                        second=auth_credentials2)
                elif objective.id == "analyse":
                    analysis = AnalystAgent().run(ctx)
                objective.status = "completed"
            except Exception as exc:  # failure isolation, recorded below
                objective.status = "failed"
                objective.error = f"{type(exc).__name__}: {exc}"
                ctx.log("orchestrator", "objective-failed",
                        f"Objective '{objective.id}' failed: "
                        f"{objective.error}")
            objective.finished_at = utc_now()
            objective.requests_used = client.requests_made - requests_before
            objective.findings = len(ctx.findings)
            objective.observations = len(ctx.observations)
            if objective.id == "assess-autonomous":
                # Its context started with findings-so-far as input;
                # only the probes' new findings join the collection.
                known = {f.id for f in collected_findings}
                collected_findings.extend(
                    f for f in ctx.findings if f.id not in known)
                collected_observations.extend(ctx.observations)
            elif objective.id != "analyse":
                collected_findings.extend(ctx.findings)
                collected_observations.extend(ctx.observations)
            ctx.emit(
                "objective_completed" if objective.status == "completed"
                else "objective_failed",
                objective.agent,
                f"Objective {objective.status}: {objective.id} "
                f"({objective.findings} finding(s), "
                f"{objective.observations} observation(s), "
                f"{objective.requests_used} request(s))"
                + (f" — {objective.error}" if objective.error else ""),
                objective=objective.to_dict())

        analyse_ctx = contexts.get("analyse")
        if suppressions and analysis and analyse_ctx is not None:
            from .suppressions import apply_suppressions
            kept, suppressed, expired = apply_suppressions(
                analyse_ctx.findings, suppressions)
            analyse_ctx.findings = kept
            analysis = AnalystAgent().run(analyse_ctx)
            analysis["suppressed"] = suppressed
            analysis["expired_suppressions"] = expired
        if analysis and analyse_ctx is not None:
            result.findings = analyse_ctx.findings
        else:
            # Analysis itself failed: keep the raw collected findings
            # rather than reporting an empty, falsely clean engagement.
            result.findings = collected_findings
            analysis = analysis or {
                "counts": {sev: sum(1 for f in collected_findings
                                    if f.severity == sev)
                           for sev in ("critical", "high", "medium",
                                       "low", "info")},
                "posture_score": 0,
                "next_steps": ["Analysis objective failed; findings are "
                               "unscored. Re-run the engagement."],
            }
        incomplete = [o for o in graph
                      if o.status in ("failed", "skipped")]
        if incomplete:
            # A score from partial coverage must never read as a clean
            # bill of health.
            analysis["next_steps"] = [
                "Incomplete coverage: objective(s) "
                + ", ".join(f"{o.id} ({o.status})" for o in incomplete)
                + " did not complete, so this score covers only what "
                  "ran. Fix the cause and re-scan."
            ] + analysis["next_steps"]
        result.observations = collected_observations
        result.audit = [event for o in graph
                        for event in contexts[o.id].audit]
        result.posture_score = analysis["posture_score"]
        recon_ctx = contexts.get("map-surface")
        result.summary = {
            "counts": analysis["counts"],
            "next_steps": analysis["next_steps"],
            "urgency": analysis.get("urgency", {}),
            "suppressed": analysis.get("suppressed", []),
            "expired_suppressions": analysis.get(
                "expired_suppressions", []),
            "requests_made": client.requests_made,
            "redirect_chain": (recon_ctx.homepage_redirect_chain
                               if recon_ctx else []),
            "tls": recon_ctx.tls_summary if recon_ctx else {},
            "objectives": {o.id: o.status for o in graph},
            "brain": brain_analyse(
                recon_ctx.surface if recon_ctx else {},
                result.findings),
            "incomplete": bool(incomplete),
        }
        result.finished_at = utc_now()
        root.emit("complete", "orchestrator",
                  f"Engagement complete: posture score "
                  f"{result.posture_score}/100, "
                  f"{len(result.findings)} finding(s), "
                  f"{client.requests_made} request(s).",
                  posture_score=result.posture_score,
                  counts=result.summary.get("counts", {}),
                  objectives=[o.to_dict() for o in graph])
        return result

    @staticmethod
    def _status(graph: list[Objective], objective_id: str) -> str:
        for objective in graph:
            if objective.id == objective_id:
                return objective.status
        return "missing"

    @staticmethod
    def _hand_off(objective: Objective, ctx: AgentContext,
                  contexts: dict[str, AgentContext],
                  findings: list, observations: list) -> None:
        """Copy exactly the declared inputs into the fresh context."""
        if objective.id == "assess-wordpress":
            recon = contexts.get("map-surface")
            if recon is not None:
                ctx.homepage_body = recon.homepage_body
                ctx.homepage_headers = dict(recon.homepage_headers)
                ctx.homepage_redirect_chain = list(
                    recon.homepage_redirect_chain)
                ctx.tls_summary = dict(recon.tls_summary)
        elif objective.id == "assess-autonomous":
            recon = contexts.get("map-surface")
            if recon is not None:
                ctx.surface = dict(recon.surface)
            ctx.findings = list(findings)
        elif objective.id == "analyse":
            ctx.findings = list(findings)
            ctx.observations = list(observations)
        if objective.inputs:
            ctx.log("orchestrator", "handoff",
                    f"Objective '{objective.id}' received inputs: "
                    f"{', '.join(objective.inputs)} "
                    f"(fresh context; no other state carried over).")
