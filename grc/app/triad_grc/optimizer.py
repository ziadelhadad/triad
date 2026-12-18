"""Budget-constrained risk-treatment optimizer (G-TRT-02).

Given a risk register and a hard budget cap, choose the set of safeguards that removes the most
risk (highest total residual-risk reduction) for the money — a 0/1 knapsack solved exactly by
DP. The four treatment strategies (G-TRT-01) are first-class: Mitigate buys a safeguard; Transfer
(insurance) and Avoid also cost and reduce risk; Accept is the zero-cost, zero-reduction default
that a Risk Owner must sign off (G-TRT-03).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Safeguard:
    safeguard_id: str
    risk_id: str
    strategy: str            # Mitigate | Transfer | Avoid | Accept
    cost: int
    risk_reduction: float    # expected residual-risk points removed
    requires_signoff: bool = False

    @property
    def roi(self) -> float:
        return self.risk_reduction / self.cost if self.cost else float("inf")


@dataclass
class Plan:
    chosen: list[Safeguard]
    total_cost: int
    total_reduction: float
    budget: int
    accepted_risks: list[str]   # risk_ids left to Accept -> need CISO sign-off

    @property
    def residual_within_budget(self) -> bool:
        return self.total_cost <= self.budget


def optimize(safeguards: list[Safeguard], budget: int) -> Plan:
    """Exact 0/1 knapsack maximising risk_reduction subject to cost<=budget.
    Costs are scaled to integers already. Accept-strategy items (cost 0, reduction 0) are not
    'bought' but their risks are surfaced as needing sign-off."""
    buyable = [s for s in safeguards if s.cost > 0 and s.risk_reduction > 0]
    # DP over integer budget.
    n = len(buyable)
    # Scale reductions to ints (x100) for a clean DP table.
    red = [int(round(s.risk_reduction * 100)) for s in buyable]
    cost = [s.cost for s in buyable]
    dp = [[0] * (budget + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        ci, ri = cost[i - 1], red[i - 1]
        for b in range(budget + 1):
            dp[i][b] = dp[i - 1][b]
            if ci <= b:
                dp[i][b] = max(dp[i][b], dp[i - 1][b - ci] + ri)
    # Back-track chosen items.
    chosen: list[Safeguard] = []
    b = budget
    for i in range(n, 0, -1):
        if dp[i][b] != dp[i - 1][b]:
            chosen.append(buyable[i - 1])
            b -= cost[i - 1]
    chosen.reverse()
    covered = {s.risk_id for s in chosen}
    accepted = sorted({s.risk_id for s in safeguards} - covered)
    return Plan(chosen=chosen, total_cost=sum(s.cost for s in chosen),
                total_reduction=round(sum(s.risk_reduction for s in chosen), 2),
                budget=budget, accepted_risks=accepted)
