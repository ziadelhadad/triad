"""Pluggable LLM interface (ADR-0002). One tiny surface the whole platform shares, so the
provider is a config choice and the agent code never hard-codes a vendor.

Planning uses the LLM for *prioritisation and payload ideas only*; it never decides whether an
exploit succeeded — that is always an oracle (anti-hallucination, R-VER-*)."""
from __future__ import annotations

import json
import os
import re
from typing import Protocol


def redact_secrets(text: str) -> str:
    """Remove anything key-shaped from a string before it is logged or returned to the demo: the
    configured key value itself, any `Bearer <token>`, and common provider key prefixes."""
    out = text or ""
    key = os.getenv("LLM_API_KEY", "")
    if key:
        out = out.replace(key, "***")
    out = re.sub(r"(?i)bearer\s+[A-Za-z0-9._\-]+", "Bearer ***", out)
    out = re.sub(r"\b(gsk_|sk-|sk_)[A-Za-z0-9._\-]{6,}", r"\1***", out)
    return out


def describe_llm_error(e: Exception) -> str:
    """Turn a provider exception into a short, key-free cause. For an HTTP error it shows the status
    code and the provider's own error body (redacted and truncated), so a rejected request says why
    ('HTTPStatusError' alone does not). Safe to put in the demo output and in `reason`."""
    try:
        import httpx
        if isinstance(e, httpx.HTTPStatusError):
            body = redact_secrets((e.response.text or "").strip().replace("\n", " "))
            return f"HTTP {e.response.status_code}: {body[:300]}" if body else \
                f"HTTP {e.response.status_code}"
    except Exception:
        pass
    return f"{type(e).__name__}: {redact_secrets(str(e))[:200]}".strip()


class LLM(Protocol):
    def complete(self, system: str, user: str) -> str: ...


class EchoLLM:
    """Deterministic offline stand-in for tests and for running with no provider configured.
    Returns an empty plan; the executor then falls back to its built-in heuristics."""

    def complete(self, system: str, user: str) -> str:
        return json.dumps({"prioritised_vectors": []})


def get_llm() -> LLM:
    """Return the configured provider wrapped so that a missing key, a rate-limit (HTTP 429) or any
    network error falls back to the offline EchoLLM instead of breaking the agent. Groq is the
    default free provider (OpenAI-compatible); see .env.example."""
    provider = os.getenv("LLM_PROVIDER", "").lower()
    if provider == "ollama":
        return _FallbackLLM(_OllamaLLM())
    if provider in {"anthropic", "openai", "groq"}:
        if not os.getenv("LLM_API_KEY"):
            return EchoLLM()  # no key configured → offline, never a failed call
        return _FallbackLLM(_OpenAICompatLLM(provider))
    return EchoLLM()


class _FallbackLLM:
    """Wraps a real provider: on any error (missing key, 429 rate-limit, timeout, network) it
    returns the offline EchoLLM response so the exercise never fails because of the LLM."""

    def __init__(self, inner: LLM) -> None:
        self.inner = inner
        self._echo = EchoLLM()

    def complete(self, system: str, user: str) -> str:
        try:
            return self.inner.complete(system, user)
        except Exception:
            return self._echo.complete(system, user)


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


_DEFAULT_MODELS = {"anthropic": "claude-haiku-5-5", "openai": "gpt-4o-mini",
                   "groq": "openai/gpt-oss-120b"}
_OPENAI_COMPAT_BASE = {"openai": "https://api.openai.com/v1",
                       "groq": "https://api.groq.com/openai/v1"}

# Client-side spacing so a free Groq key stays under its limit (10 req/min -> >=6s apart).
_MIN_INTERVAL_SEC = {"groq": 6.5}
_last_call_at: dict[str, float] = {}


class _OpenAICompatLLM:
    """Minimal client for Anthropic, OpenAI or Groq chat APIs; kept dependency-light on purpose.
    Groq is OpenAI-compatible, so it shares the OpenAI request shape (different base URL)."""

    def __init__(self, provider: str) -> None:
        self.provider = provider
        self.model = os.getenv("LLM_MODEL", _DEFAULT_MODELS.get(provider, "gpt-4o-mini"))
        self.key = os.getenv("LLM_API_KEY", "")
        # Reasoning models (e.g. Groq openai/gpt-oss-120b) spend tokens on hidden reasoning before
        # the visible answer, so too small a cap yields empty content. Default gives headroom while
        # staying reasonable for the free tier; override with LLM_MAX_TOKENS.
        # Floor at 2048 even if LLM_MAX_TOKENS is set lower: a reasoning model needs headroom
        # for hidden reasoning before the visible JSON, or content comes back empty.
        self.max_tokens = max(int(os.getenv("LLM_MAX_TOKENS", "2048")), 2048)

    def _throttle(self) -> None:
        interval = _MIN_INTERVAL_SEC.get(self.provider)
        if not interval:
            return
        import time
        wait = interval - (time.monotonic() - _last_call_at.get(self.provider, 0.0))
        if wait > 0:
            time.sleep(wait)
        _last_call_at[self.provider] = time.monotonic()

    def complete(self, system: str, user: str) -> str:
        import httpx
        if self.provider == "anthropic":
            r = httpx.post("https://api.anthropic.com/v1/messages", timeout=120,
                           headers={"x-api-key": self.key, "anthropic-version": "2023-06-01"},
                           json={"model": self.model, "max_tokens": self.max_tokens, "system": system,
                                 "messages": [{"role": "user", "content": user}]})
            r.raise_for_status()
            return "".join(b.get("text", "") for b in r.json()["content"])
        self._throttle()
        base = _OPENAI_COMPAT_BASE.get(self.provider, "https://api.openai.com/v1")
        r = httpx.post(f"{base}/chat/completions", timeout=120,
                       headers={"Authorization": f"Bearer {self.key}"},
                       json={"model": self.model, "max_tokens": self.max_tokens,
                             "messages": [{"role": "system", "content": system},
                                          {"role": "user", "content": user}]})
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]


def complete_with_diagnostics(system: str, user: str) -> tuple[str, str]:
    """Call the configured provider DIRECTLY (no silent EchoLLM fallback) and return (text, reason).
    `reason` is '' on a usable reply, otherwise a short cause that NEVER contains the key:
    'no API key set', 'no provider configured', 'request rejected (HTTP 400: ...)' with the
    provider's own error body, or 'empty reply from model'. Used by the Red planner and Blue triage
    so a rejected request shows why, while get_llm()/_FallbackLLM keeps the exercise running."""
    provider = os.getenv("LLM_PROVIDER", "").lower()
    if provider in {"anthropic", "openai", "groq"} and not os.getenv("LLM_API_KEY"):
        return "", "no API key set"
    if provider not in {"anthropic", "openai", "groq", "ollama"}:
        return "", "no provider configured"
    try:
        inner = _OllamaLLM() if provider == "ollama" else _OpenAICompatLLM(provider)
        text = inner.complete(system, user)
    except Exception as e:  # network, auth, rate-limit, bad request, bad model id
        return "", f"request rejected ({describe_llm_error(e)})"
    if not (text or "").strip():
        return "", "empty reply from model (try a higher LLM_MAX_TOKENS)"
    return text, ""
