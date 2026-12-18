from grc.app.triad_grc.bia import recommend_site, validate_bia


def test_valid_recovery_and_rpo():
    r = validate_bia("AST-PAY-SRV", rto_minutes=30, wrt_minutes=20, mtd_minutes=60, rpo_minutes=0)
    assert r.valid and r.recovery_ok and r.rpo_defined and r.slack_minutes == 10


def test_recovery_violation():
    r = validate_bia("AST-X", rto_minutes=90, wrt_minutes=60, mtd_minutes=120, rpo_minutes=15)
    assert not r.recovery_ok and not r.valid
    assert any("EXCEEDS" in m for m in r.messages)


def test_rpo_must_be_defined():
    r = validate_bia("AST-X", rto_minutes=10, wrt_minutes=5, mtd_minutes=60, rpo_minutes=None)
    assert not r.rpo_defined and not r.valid


def test_site_recommendation_respects_rto_and_budget():
    fast = recommend_site(rto_minutes=20, monthly_budget=10000)
    assert fast["site"] == "Mirrored"
    tight_budget = recommend_site(rto_minutes=20, monthly_budget=1000)
    assert tight_budget.get("budget_exceeded") or tight_budget["site"] is None
