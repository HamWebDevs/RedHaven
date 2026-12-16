"""Optional LLM provider interface.

The MVP runs fully deterministically with no model and no API key. This
interface is the seam where a LiteLLM/Ollama/OpenAI-compatible provider plugs
in later for plan drafting and finding write-ups — it never decides scope,
and it never runs commands.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class LlmConfig:
    provider: str = "none"          # none | ollama | openai-compatible
    base_url: str = ""
    model: str = ""
    api_key_env: str = "REDHAVEN_LLM_API_KEY"

    @classmethod
    def from_env(cls) -> "LlmConfig":
        return cls(
            provider=os.environ.get("REDHAVEN_LLM_PROVIDER", "none").lower(),
            base_url=os.environ.get("REDHAVEN_LLM_BASE_URL", ""),
            model=os.environ.get("REDHAVEN_LLM_MODEL", ""),
        )

    @property
    def enabled(self) -> bool:
        return self.provider != "none" and bool(self.model)

    def describe(self) -> str:
        if not self.enabled:
            return "LLM: disabled (deterministic agents only). Set REDHAVEN_LLM_* to enable."
        return f"LLM: {self.provider} model={self.model} base_url={self.base_url or 'default'}"
