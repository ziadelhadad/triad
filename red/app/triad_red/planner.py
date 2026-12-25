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
    llm = llm or get_llm()
    user = json.dumps({"target": target, "candidate_vectors": vectors})
    raw = ""
    try:
        raw = llm.complete(_SYSTEM, user)
        plan = json.loads(raw)
        order = [v for v in plan.get("prioritised_vectors", []) if v in vectors]
        rationale = str(plan.get("rationale", "")).strip()
    except Exception:
        order, rationale = [], ""
    # Keep every vector exactly once, in the LLM's order first, then any it left out.
    ordered = order + [v for v in vectors if v not in order]
    offline = isinstance(llm, EchoLLM) or not ordered or not rationale
    return {
        "provider": active_provider(),
        "prioritised_vectors": ordered,
        "rationale": rationale or "offline heuristic order (no model plan available)",
        "used_model": not offline,
    }
