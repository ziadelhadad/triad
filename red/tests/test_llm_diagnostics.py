"""A rejected LLM request must say WHY — the HTTP status and the provider's own error body — while
never leaking the key. Covers the Groq "request rejected" case the demo hit on the user's PC."""
from __future__ import annotations

import httpx

from triad_red import llm as llm_mod
from triad_red.llm import (complete_with_diagnostics, describe_llm_error,
                           redact_secrets)
from triad_red.planner import plan_attacks


def _http_error(status: int, body: str) -> httpx.HTTPStatusError:
    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    resp = httpx.Response(status, request=req, text=body)
    return httpx.HTTPStatusError(f"{status}", request=req, response=resp)


def test_redact_removes_key_and_bearer(monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "gsk_SUPERSECRET123")
    out = redact_secrets("Authorization: Bearer gsk_SUPERSECRET123 — key gsk_SUPERSECRET123")
    assert "SUPERSECRET" not in out
    assert "Bearer ***" in out


def test_describe_http_error_shows_status_and_body_not_key(monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "gsk_SECRETKEYVALUE")
    msg = describe_llm_error(
        _http_error(400, '{"error":{"message":"model_decommissioned gsk_SECRETKEYVALUE"}}'))
    assert msg.startswith("HTTP 400")
    assert "model_decommissioned" in msg       # the real cause is visible
    assert "SECRETKEYVALUE" not in msg          # the key is not


def test_complete_with_diagnostics_reports_http_status(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("LLM_API_KEY", "gsk_testkey01")

    class _Boom:
        def __init__(self, provider):
            pass

        def complete(self, system, user):
            raise _http_error(400, '{"error":{"message":"invalid_request"}}')

    monkeypatch.setattr(llm_mod, "_OpenAICompatLLM", _Boom)
    text, reason = complete_with_diagnostics("sys", "user")
    assert text == ""
    assert "request rejected" in reason and "HTTP 400" in reason and "invalid_request" in reason


def test_complete_with_diagnostics_no_key(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    assert complete_with_diagnostics("s", "u") == ("", "no API key set")


class _Raiser:
    def complete(self, system, user):
        raise _http_error(400, '{"error":{"message":"bad_request"}}')


def test_planner_explicit_llm_error_shows_status_and_falls_back():
    out = plan_attacks("AST-WEB-SHOP", ["web_exploitation", "api_weaknesses"], llm=_Raiser())
    assert "HTTP 400" in out["reason"] and "bad_request" in out["reason"]
    assert out["used_model"] is False
    # the executor still gets a usable, complete order
    assert sorted(out["prioritised_vectors"]) == ["api_weaknesses", "web_exploitation"]
