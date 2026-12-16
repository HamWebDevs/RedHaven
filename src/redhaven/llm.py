"""Optional LLM provider for drafting, never for deciding.

The deterministic agents find, score and prioritise. A model, when the
operator explicitly enables one, may only draft prose from the finished
engagement data: an executive summary for the report. It never decides
scope, never runs commands, never adds findings, and its output is
labelled AI-drafted wherever it appears. A provider failure is recorded
and the engagement completes without it.

Providers (standard library only, environment-configured):
  REDHAVEN_LLM_PROVIDER   none | ollama | openai-compatible
  REDHAVEN_LLM_MODEL      model name (required to enable)
  REDHAVEN_LLM_BASE_URL   default http://127.0.0.1:11434 for ollama,
                          https://api.openai.com/v1 for openai-compatible
  REDHAVEN_LLM_API_KEY    bearer key for openai-compatible (env only)
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass

DEFAULT_BASE_URLS = {
    "ollama": "http://127.0.0.1:11434",
    "openai-compatible": "https://api.openai.com/v1",
}

SYSTEM_PROMPT = (
    "You draft an executive summary for an authorised website security "
    "assessment. Use ONLY the engagement data provided. Do not invent "
    "findings, versions, scores or facts. Do not claim anything was "
    "exploited. Write in UK English, plain and direct, for a site owner: "
    "what was checked, the headline risks in priority order, and the "
    "first fixes to make. Maximum 220 words, no headings, no bullet list "
    "longer than five items."
)


class LlmError(RuntimeError):
    pass


@dataclass
class LlmConfig:
    provider: str = "none"          # none | ollama | openai-compatible
    base_url: str = ""
    model: str = ""
    api_key_env: str = "REDHAVEN_LLM_API_KEY"
    timeout: float = 60.0

    @classmethod
    def from_env(cls) -> "LlmConfig":
        return cls(
            provider=os.environ.get("REDHAVEN_LLM_PROVIDER", "none").lower(),
            base_url=os.environ.get("REDHAVEN_LLM_BASE_URL", ""),
            model=os.environ.get("REDHAVEN_LLM_MODEL", ""),
        )

    @property
    def enabled(self) -> bool:
        return self.provider in DEFAULT_BASE_URLS and bool(self.model)

    @property
    def resolved_base_url(self) -> str:
        return (self.base_url
                or DEFAULT_BASE_URLS.get(self.provider, "")).rstrip("/")

    def describe(self) -> str:
        if not self.enabled:
            return ("LLM: disabled (deterministic agents only). "
                    "Set REDHAVEN_LLM_PROVIDER and REDHAVEN_LLM_MODEL "
                    "to enable.")
        return (f"LLM: {self.provider} model={self.model} "
                f"base_url={self.resolved_base_url}")


def _post_json(url: str, payload: dict, headers: dict,
               timeout: float) -> dict:
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, TimeoutError, OSError,
            json.JSONDecodeError) as exc:
        raise LlmError(f"LLM provider request failed: {exc}") from exc


def complete(config: LlmConfig, system: str, user: str) -> str:
    """One chat completion. Raises LlmError on any provider problem."""
    if not config.enabled:
        raise LlmError("LLM provider is not enabled.")
    if config.provider == "ollama":
        data = _post_json(
            f"{config.resolved_base_url}/api/chat",
            {"model": config.model, "stream": False,
             "messages": [{"role": "system", "content": system},
                          {"role": "user", "content": user}]},
            {}, config.timeout)
        text = (data.get("message") or {}).get("content", "")
    else:  # openai-compatible (OpenAI, LiteLLM proxy, LM Studio, ...)
        headers = {}
        api_key = os.environ.get(config.api_key_env, "")
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        data = _post_json(
            f"{config.resolved_base_url}/chat/completions",
            {"model": config.model,
             "messages": [{"role": "system", "content": system},
                          {"role": "user", "content": user}]},
            headers, config.timeout)
        choices = data.get("choices") or []
        text = ((choices[0].get("message") or {}).get("content", "")
                if choices else "")
    text = text.strip()
    if not text:
        raise LlmError("LLM provider returned an empty completion.")
    return text


def draft_executive_summary(config: LlmConfig, result) -> dict:
    """Draft a summary from a finished EngagementResult.

    Returns a record for result.summary["llm_summary"]; never raises —
    failure is recorded in the record so the engagement still completes.
    """
    record = {"provider": config.provider, "model": config.model,
              "ai_drafted": True, "text": "", "error": ""}
    payload = {
        "engagement": result.engagement,
        "target": result.target,
        "mode": result.mode,
        "posture_score": result.posture_score,
        "counts": result.summary.get("counts", {}),
        "objectives": result.summary.get("objectives", {}),
        "incomplete_coverage": result.summary.get("incomplete", False),
        "findings": [
            {"severity": f.severity, "title": f.title,
             "remediation": f.remediation}
            for f in result.findings],
        "next_steps": result.summary.get("next_steps", []),
    }
    try:
        record["text"] = complete(
            config, SYSTEM_PROMPT,
            "Engagement data (JSON):\n" + json.dumps(payload, indent=2))
    except LlmError as exc:
        record["error"] = str(exc)
    return record
