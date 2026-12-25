"""Red planning step (proposal §4: an AI-driven agent). The LLM prioritises which attack vectors to
try first and suggests payload ideas; it NEVER decides whether an exploit worked — a deterministic
oracle always does that (anti-hallucination, R-VER-*). With no key, or on any rate-limit or network
error, get_llm() returns the offline EchoLLM and planning falls back to the built-in order, so the
demo runs either way.
"""
from __future__ import annotations

import json
import os

from .llm import EchoLLM, get_llm

_SYSTEM = (
    "You are the planning module of an authorised red-team agent working only against a synthetic, "
    "isolated lab target (NileCart). Given a target profile and a list of candidate attack vectors, "
    "return STRICT JSON {\"prioritised_vectors\": [names...], \"rationale\": \"one sentence\"}. "
    "Order the given vector names most-promising first. Do not invent new vectors. Output only JSON."
)


def active_provider() -> str:
    """Name the provider that will actually be used, without touching the key value. 'offline' means
    the EchoLLM heuristic path (no key, or provider unset)."""
    provider = os.getenv("LLM_PROVIDER", "").lower()
    if provider in {"anthropic", "openai", "groq"} and os.getenv("LLM_API_KEY"):
        return provider
    if provider == "ollama":
        return "ollama"
    return "offline"


def plan_attacks(target: str, vectors: list[str], llm=None) -> dict:
    """Ask the LLM to prioritise `vectors` for `target`. Returns
    {"provider", "prioritised_vectors", "rationale"}. The returned order is always a permutation of
    the input (unknown names are dropped, missing ones appended), so the executor can trust it."""
    user = json.dumps({"target": target, "candidate_vectors": vectors})
    if llm is not None:
        # Explicit provider (tests): call it directly, no diagnostics layer.
        try:
            raw, reason = llm.complete(_SYSTEM, user), ""
        except Exception as e:
            raw, reason = "", f"request rejected ({type(e).__name__})"
        if isinstance(llm, EchoLLM):
            reason = "offline stand-in (no provider)"
    else:
        raw, reason = _call_model(_SYSTEM, user)

    order, rationale = [], ""
    if raw and not reason:
        plan = _parse_plan(raw)
        if plan is None:
            reason = "reply not readable (model did not return JSON)"
        else:
            order = [v for v in plan.get("prioritised_vectors", []) if v in vectors]
            rationale = str(plan.get("rationale", "")).strip()
            if not order and not rationale:
                reason = "reply not readable (empty plan)"
    # Keep every vector exactly once, in the LLM's order first, then any it left out.
    ordered = order + [v for v in vectors if v not in order]
    used_model = bool((order or rationale) and not reason)
    return {
        "provider": active_provider(),
        "prioritised_vectors": ordered,
        "rationale": rationale or "offline heuristic order (no model plan available)",
        "used_model": used_model,
        "reason": reason or "ok",
    }


def _parse_plan(raw: str) -> dict | None:
    """Parse a plan from a model reply that may wrap JSON in prose, reasoning or ```json fences."""
    raw = raw.strip()
    try:
        return json.loads(raw)
    except Exception:
        pass
    # Extract the first {...} block (reasoning models often prepend analysis text).
    start, depth = raw.find("{"), 0
    if start == -1:
        return None
    for i in range(start, len(raw)):
        depth += 1 if raw[i] == "{" else (-1 if raw[i] == "}" else 0)
        if depth == 0:
            try:
                return json.loads(raw[start:i + 1])
            except Exception:
                return None
    return None


def _call_model(system: str, user: str) -> tuple[str, str]:
    """Call the configured provider for the planner, returning (text, reason). `reason` is '' on a
    usable reply, otherwise a short cause that NEVER contains the key: 'no API key set',
    'request rejected (...)', or 'empty reply from model'. Keeps the offline fallback working."""
    provider = os.getenv("LLM_PROVIDER", "").lower()
    if provider in {"anthropic", "openai", "groq"} and not os.getenv("LLM_API_KEY"):
        return "", "no API key set"
    if provider not in {"anthropic", "openai", "groq", "ollama"}:
        return "", "no provider configured"
    try:
        from .llm import _OllamaLLM, _OpenAICompatLLM
        inner = _OllamaLLM() if provider == "ollama" else _OpenAICompatLLM(provider)
        text = inner.complete(system, user)
    except Exception as e:  # network, auth, rate-limit, bad model id
        return "", f"request rejected ({type(e).__name__})"
    if not (text or "").strip():
        return "", "empty reply from model (try a higher LLM_MAX_TOKENS)"
    return text, ""
