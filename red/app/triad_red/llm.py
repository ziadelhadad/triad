"""Pluggable LLM interface (ADR-0002). One tiny surface the whole platform shares, so the
provider is a config choice and the agent code never hard-codes a vendor.

Planning uses the LLM for *prioritisation and payload ideas only*; it never decides whether an
exploit succeeded — that is always an oracle (anti-hallucination, R-VER-*)."""
from __future__ import annotations

import json
import os
from typing import Protocol


class LLM(Protocol):
    def complete(self, system: str, user: str) -> str: ...


class EchoLLM:
    """Deterministic offline stand-in for tests and for running with no provider configured.
    Returns an empty plan; the executor then falls back to its built-in heuristics."""

    def complete(self, system: str, user: str) -> str:
        return json.dumps({"prioritised_vectors": []})


def get_llm() -> LLM:
    provider = os.getenv("LLM_PROVIDER", "").lower()
    if provider == "ollama":
        return _OllamaLLM()
    if provider in {"anthropic", "openai"}:
        return _OpenAICompatLLM(provider)
    return EchoLLM()


class _OllamaLLM:
    def __init__(self) -> None:
        self.url = os.getenv("OLLAMA_URL", "http://ollama:11434")
        self.model = os.getenv("LLM_MODEL", "qwen2.5:3b")

    def complete(self, system: str, user: str) -> str:
        import httpx
        r = httpx.post(f"{self.url}/api/chat", timeout=120, json={
            "model": self.model, "stream": False,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        })
        r.raise_for_status()
        return r.json()["message"]["content"]


class _OpenAICompatLLM:
    """Minimal client for Anthropic or OpenAI chat APIs; kept dependency-light on purpose."""

    def __init__(self, provider: str) -> None:
        self.provider = provider
        self.model = os.getenv("LLM_MODEL", "claude-haiku-5-5" if provider == "anthropic" else "gpt-4o-mini")
        self.key = os.getenv("LLM_API_KEY", "")

    def complete(self, system: str, user: str) -> str:
        import httpx
        if self.provider == "anthropic":
            r = httpx.post("https://api.anthropic.com/v1/messages", timeout=120,
                           headers={"x-api-key": self.key, "anthropic-version": "2023-06-01"},
                           json={"model": self.model, "max_tokens": 1024, "system": system,
                                 "messages": [{"role": "user", "content": user}]})
            r.raise_for_status()
            return "".join(b.get("text", "") for b in r.json()["content"])
        r = httpx.post("https://api.openai.com/v1/chat/completions", timeout=120,
                       headers={"Authorization": f"Bearer {self.key}"},
                       json={"model": self.model,
                             "messages": [{"role": "system", "content": system},
                                          {"role": "user", "content": user}]})
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]
