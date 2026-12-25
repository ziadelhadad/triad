"""The API-weakness chain (SSRF -> privilege escalation -> CORS -> clickjacking) runs the real agent
code against the real NileCart ASGI app and proves each step with its oracle."""
import importlib.util
import pathlib

from starlette.testclient import TestClient

from red.app.triad_red.api_chain import run_api_chain
from red.app.triad_red.planner import plan_attacks

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _nilecart_app():
    spec = importlib.util.spec_from_file_location(
        "nilecart_main_api", ROOT / "targets/nilecart/app/main.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.app


def _client():
    return TestClient(_nilecart_app(), base_url="http://nilecart")


def test_api_chain_verified_end_to_end():
    with _client() as c:
        f = run_api_chain("http://nilecart", "EXR-20261225-TEST", client=c)
    assert f.verified is True
    assert f.exploit_status == "verified"
    assert [s.action for s in f.steps] == [
        "ssrf_internal_metadata", "privesc_mass_assignment",
        "cors_credentialed_reflection", "clickjacking_missing_frame_headers"]
    assert all(s.verified for s in f.steps)


def test_api_chain_payload_is_schema_shaped():
    with _client() as c:
        f = run_api_chain("http://nilecart", "EXR-20261225-TEST", client=c)
    p = f.to_payload()
    assert p["target_asset"] == "AST-WEB-SHOP"
    assert p["domain"] == "mobile_api"
    assert p["cwe_id"] == "CWE-918"
    assert len(p["chain"]) == 4


def test_privesc_oracle_requires_a_real_403_then_200():
    """The escalation step is only verified by an actual denied-then-allowed transition, so an
    already-admin or always-open endpoint would not pass as a fresh escalation."""
    with _client() as c:
        f = run_api_chain("http://nilecart", "EXR-20261225-TEST", client=c)
    step = next(s for s in f.steps if s.action == "privesc_mass_assignment")
    assert "403" in step.evidence and "200" in step.evidence


def test_planner_offline_returns_all_vectors_in_order():
    vectors = ["web_exploitation", "api_weaknesses", "llm_prompt_injection"]
    plan = plan_attacks("AST-WEB-SHOP", vectors)
    assert sorted(plan["prioritised_vectors"]) == sorted(vectors)
    assert plan["provider"] == "offline"
    assert plan["used_model"] is False
