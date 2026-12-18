from grc.app.triad_grc.optimizer import Safeguard, optimize


def test_knapsack_picks_highest_total_reduction_within_budget():
    sgs = [
        Safeguard("S1", "R1", "Mitigate", cost=400, risk_reduction=8),
        Safeguard("S2", "R2", "Mitigate", cost=600, risk_reduction=10),
        Safeguard("S3", "R3", "Transfer", cost=300, risk_reduction=4),
    ]
    plan = optimize(sgs, budget=700)
    ids = {s.safeguard_id for s in plan.chosen}
    assert plan.total_cost <= 700
    # best within 700 is S1+S3 (reduction 12) over S2 alone (10)
    assert ids == {"S1", "S3"} and plan.total_reduction == 12


def test_uncovered_risks_flagged_for_signoff():
    sgs = [
        Safeguard("S1", "R1", "Mitigate", cost=400, risk_reduction=8),
        Safeguard("S2", "R2", "Mitigate", cost=600, risk_reduction=10),
    ]
    plan = optimize(sgs, budget=400)
    assert "R2" in plan.accepted_risks  # couldn't afford -> accept -> sign-off
