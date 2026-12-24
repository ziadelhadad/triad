"""GRC Pillar I governance gaps: policy hierarchy (G-ING-03), AI model register (G-ING-04),
SLA audit (G-BIA-04)."""
from grc.app.triad_grc.governance import (audit_sla, default_ai_model_register,
                                          generate_policy_hierarchy)


def test_policy_hierarchy_four_tiers_traceable():
    tiers = generate_policy_hierarchy("A.9.4", "Access Control", "access is restricted to authorised users")
    assert [t["level"] for t in tiers] == ["executive_mandate", "policy", "standard", "procedure"]
    assert all(t["traces_to"] == "ISO27001:A.9.4" for t in tiers)
    assert all(t["owner_role"] for t in tiers)


def test_ai_model_register_governs_own_models():
    reg = default_ai_model_register()
    systems = {e["system"] for e in reg}
    assert {"red", "blue", "grc"} <= systems
    red = next(e for e in reg if e["model_id"] == "red-planner")
    assert "oracle" in red["autonomy_boundary"].lower()   # ties to anti-hallucination
    assert red["iso42001_risk_tier"] in {"low", "limited", "high"}
    assert red["model_risks"]


def test_sla_audit_flags_vague_and_accepts_measurable():
    vague = audit_sla("The vendor will use commercially reasonable efforts to restore service promptly.")
    assert vague["enforceable"] is False
    assert vague["vague_terms"]

    good = audit_sla("The vendor shall restore service within 4 hours (RTO) with 99.9% monthly uptime.")
    assert good["has_measurable_commitment"] is True
    assert good["enforceable"] is True
