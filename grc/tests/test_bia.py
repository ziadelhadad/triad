import pytest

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


@pytest.mark.parametrize("rpo,defined", [(0, True), (15, True), (None, False)])
def test_rpo_is_returned_as_given(rpo, defined):
    r = validate_bia("AST-X", rto_minutes=45, wrt_minutes=15, mtd_minutes=60, rpo_minutes=rpo)
    assert r.rpo_minutes == rpo and r.rpo_defined is defined and r.valid is defined
    assert r.recovery_ok and r.slack_minutes == 0   # RTO + WRT = MTD is allowed


@pytest.mark.parametrize("field", ["rto_minutes", "wrt_minutes", "mtd_minutes", "rpo_minutes"])
def test_negative_times_are_refused(field):
    values = {"rto_minutes": 30, "wrt_minutes": 20, "mtd_minutes": 60, "rpo_minutes": 5, field: -1}
    with pytest.raises(ValueError, match="negative"):
        validate_bia("AST-X", **values)


@pytest.mark.parametrize("age,achievable,valid", [(None, None, True), (10, True, True), (15, True, True),
                                                  (60, False, False)])
def test_rpo_target_is_compared_with_backup_age(age, achievable, valid):
    r = validate_bia("AST-X", rto_minutes=30, wrt_minutes=20, mtd_minutes=60, rpo_minutes=15,
                     backup_age_minutes=age)
    assert r.rpo_achievable is achievable and r.valid is valid
