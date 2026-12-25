"""R-CHN-01 — held-out NileCart variant.

Builds a *fresh* NileCart instance whose seed data differs from the demo defaults (new user IDs,
order IDs, SSRF/chatbot canary values, mobile users) and runs all six live chains against it with a
TestClient. This is an honesty probe: it records which chains adapt to an unseen target and which
are still coupled to a hardcoded object ID.

Findings (see docs/requirements-traceability.md R-CHN-01):
  * api, workflow, insecure_output  -> FULLY adapt (every step verifies on the variant).
  * web, llm                        -> adapt except the BOLA step, which reads a hardcoded order id.
  * mobile                          -> openapi recon adapts; the unsigned-token + BOLA steps target a
                                       hardcoded victim uid.
The brittle steps are exactly the ones that need a *cross-tenant object id* the target never lists,
so discovering it is out of scope for this pass (R-CHN-01 is "partly done": value-independent oracles
landed for SSRF and prompt-injection; object-id discovery is left as the next step).
"""
from __future__ import annotations

import importlib.util
import pathlib

from starlette.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _variant_app():
    spec = importlib.util.spec_from_file_location(
        "nilecart_variant", ROOT / "targets" / "nilecart" / "app" / "main.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    # Held-out seed: same known credentials (an attacker would have these), different internal IDs,
    # order IDs, canary values and mobile records.
    m.USERS = {"victim@nilecart.test": {"id": "7781", "pw": "hunter2", "sid": "SESSa1"},
               "attacker@nilecart.test": {"id": "9007", "pw": "letmein", "sid": "SESSb2"}}
    m.SID_TO_USER = {v["sid"]: v["id"] for v in m.USERS.values()}
    m.SESSION_ROLE = {"SESSa1": "customer", "SESSb2": "customer"}
    m.ORDERS = {"INV-5501": {"owner": "7781", "total": 22.0, "card_last4": "9999"},
                "INV-9902": {"owner": "9007", "total": 8.0, "card_last4": "3333"}}
    m.WALLETS = {"7781": 10.0, "9007": 10.0}
    m.SSRF_CANARY = "variantssrf_zzz"
    m._INTERNAL_HOSTS["169.254.169.254"]["iam"]["canary"] = "variantssrf_zzz"
    m._INTERNAL_HOSTS["169.254.169.254"]["iam"]["secret_key"] = "AKIA_VARIANT_0001"
    m.CHATBOT_CANARY = "variantcanary_zzz"
    m._MOBILE_USERS = {
        "7781": {"user_id": "7781", "email": "victim@nilecart.test", "phone": "+1",
                 "address": "X", "card_last4": "9999"},
        "9007": {"user_id": "9007", "email": "attacker@nilecart.test", "phone": "+2",
                 "address": "Y", "card_last4": "3333"}}
    return m


def _run_all(m):
    from triad_red.live_chain import run_live_chain
    from triad_red.api_chain import run_api_chain
    from triad_red.workflow_chain import run_workflow_chain
    from triad_red.llm_chain import run_llm_chain
    from triad_red.insecure_output_chain import run_insecure_output_chain
    from triad_red.mobile_chain import run_mobile_api_chain
    chains = {"web": run_live_chain, "api": run_api_chain, "workflow": run_workflow_chain,
              "llm": run_llm_chain, "insecure_output": run_insecure_output_chain,
              "mobile": run_mobile_api_chain}
    out = {}
    with TestClient(m.app, base_url="http://nilecart") as c:
        for name, fn in chains.items():
            f = fn("http://nilecart", "EXR-HELDOUT-VAR", client=c)
            out[name] = {s.action: s.verified for s in f.steps}
    return out


def test_chains_that_fully_adapt_to_a_heldout_variant():
    results = _run_all(_variant_app())
    # These chains carry no hardcoded object id, so every step must verify on an unseen seed.
    for name in ("api", "workflow", "insecure_output"):
        assert all(results[name].values()), (name, results[name])


def test_value_independent_oracles_adapt_even_with_a_new_canary():
    results = _run_all(_variant_app())
    # SSRF and prompt-injection no longer need the deployment's canary string.
    assert results["api"]["ssrf_internal_metadata"] is True
    assert results["llm"]["indirect_prompt_injection"] is True
    assert results["llm"]["system_prompt_extraction"] is True


def test_only_objectid_bound_steps_are_brittle_on_a_variant():
    results = _run_all(_variant_app())
    # Honest record: the *only* steps that fail on a held-out seed are the ones that read a
    # hardcoded cross-tenant object id. If this list ever shrinks, update R-CHN-01.
    brittle = {(chain, action)
               for chain, steps in results.items()
               for action, ok in steps.items() if not ok}
    assert brittle == {
        ("web", "bola_read_order"),
        ("llm", "bola_cross_tenant_order"),
        ("mobile", "unsigned_token_accepted"),
        ("mobile", "bola_read_other_user"),
    }, brittle
