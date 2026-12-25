"""The demo must use THIS project's .env, not a stale shell variable from another project.

Regression for the Groq "model_not_found: llama3:latest" the user hit: a leftover Windows
LLM_MODEL=llama3:latest (from an Ollama project) was shadowing the project's LLM_MODEL."""
from __future__ import annotations

import importlib.util
import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _demo():
    spec = importlib.util.spec_from_file_location("demo_live_mod", ROOT / "scripts/demo_live.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_dotenv_overrides_stale_shell_variable(monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_MODEL", "llama3:latest")       # stale, from another project
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    env = tmp_path / ".env"
    env.write_text("LLM_PROVIDER=groq\nLLM_MODEL=openai/gpt-oss-120b\nLLM_API_KEY=\n",
                   encoding="utf-8")
    _demo()._load_dotenv(env)
    assert os.environ["LLM_MODEL"] == "openai/gpt-oss-120b"   # .env wins
    assert os.environ["LLM_PROVIDER"] == "groq"


def test_dotenv_skips_empty_values(monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_API_KEY", "gsk_real_key")
    env = tmp_path / ".env"
    env.write_text("LLM_API_KEY=\n", encoding="utf-8")       # blank line must not clear a real key
    _demo()._load_dotenv(env)
    assert os.environ["LLM_API_KEY"] == "gsk_real_key"


def test_active_model_reports_resolved_model(monkeypatch):
    from triad_red.planner import active_model
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("LLM_API_KEY", "gsk_x")
    monkeypatch.setenv("LLM_MODEL", "openai/gpt-oss-120b")
    assert active_model() == "openai/gpt-oss-120b"
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    assert active_model() == ""   # offline path, no model
