"""Business Impact Analysis validation (G-BIA-01/02).

The handout is explicit and corrects a common error:
    RTO + WRT <= MTD                 (recovery timeline must fit within tolerable downtime)
    RPO is a SEPARATE constraint     (max tolerable data loss, measured back from failure)

Both must be validated and shown — never left as an empty placeholder. A resumption-site
recommendation (G-BIA-03) follows from how tight RTO is relative to MTD and the budget.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class BIAResult:
    asset_id: str
    rto_minutes: int
    wrt_minutes: int
    mtd_minutes: int
    rpo_minutes: int | None      # None = not defined; 0 = no data loss tolerated
    recovery_ok: bool
    rpo_defined: bool
    slack_minutes: int
    messages: list[str]
    rpo_achievable: bool | None = None   # None = no backup evidence was supplied

    @property
    def valid(self) -> bool:
        """The objectives are set and consistent, and no supplied backup evidence contradicts them.
        This does not prove recovery works: check rpo_achievable for that."""
        return self.recovery_ok and self.rpo_defined and self.rpo_achievable is not False


def validate_bia(asset_id: str, *, rto_minutes: int, wrt_minutes: int, mtd_minutes: int,
                 rpo_minutes: int | None, backup_age_minutes: int | None = None) -> BIAResult:
    """backup_age_minutes: age of the newest usable recovery point. Leave it out when there is no
    evidence; the result then says the RPO is a target that nobody has verified."""
    for name, value in (("rto", rto_minutes), ("wrt", wrt_minutes), ("mtd", mtd_minutes),
                        ("rpo", rpo_minutes), ("backup_age", backup_age_minutes)):
        if value is not None and value < 0:
            raise ValueError(f"{name}_minutes cannot be negative (got {value})")
    messages: list[str] = []
    recovery_sum = rto_minutes + wrt_minutes
    recovery_ok = recovery_sum <= mtd_minutes
    slack = mtd_minutes - recovery_sum
    if recovery_ok:
        messages.append(f"RTO+WRT = {recovery_sum} min <= MTD {mtd_minutes} min (slack {slack} min)")
    else:
        messages.append(f"VIOLATION: RTO+WRT = {recovery_sum} min EXCEEDS MTD {mtd_minutes} min "
                        f"by {-slack} min — recovery architecture cannot meet tolerable downtime")
    rpo_defined = rpo_minutes is not None
    if not rpo_defined:
        messages.append("VIOLATION: RPO not defined — data-loss tolerance must be set, not left blank")
    else:
        messages.append(f"RPO = {rpo_minutes} min (independent data-loss bound)")
    rpo_achievable = None
    if rpo_defined and backup_age_minutes is not None:
        rpo_achievable = backup_age_minutes <= rpo_minutes
        messages.append(f"newest recovery point is {backup_age_minutes} min old: RPO "
                        + ("met" if rpo_achievable else "VIOLATION, more data would be lost than allowed"))
    elif rpo_defined:
        messages.append("RPO is a target only: no backup evidence supplied, capability not verified")
    return BIAResult(asset_id, rto_minutes, wrt_minutes, mtd_minutes, rpo_minutes,
                     recovery_ok, rpo_defined, slack, messages, rpo_achievable)


# Resumption strategies ordered by how fast they bring service back (and cost).
SITES = [
    ("Cold", 48 * 60, 1), ("Warm", 12 * 60, 2), ("Hot", 2 * 60, 4),
    ("Mirrored", 15, 8), ("Shared", 24 * 60, 2),
]


def recommend_site(rto_minutes: int, monthly_budget: int, cost_unit: int = 1000) -> dict:
    """Cheapest site whose typical recovery time meets RTO and whose cost fits the budget."""
    affordable_fast = [
        (name, recov, cost) for name, recov, cost in SITES
        if recov <= rto_minutes and cost * cost_unit <= monthly_budget and name != "Shared"
    ]
    if affordable_fast:
        name, recov, cost = min(affordable_fast, key=lambda s: s[2])
        return {"site": name, "typical_recovery_min": recov, "monthly_cost": cost * cost_unit,
                "rationale": f"meets RTO {rto_minutes} min within budget"}
    # Nothing both fast enough and affordable: flag the trade-off for a human.
    cheapest_meeting = [s for s in SITES if s[1] <= rto_minutes]
    if cheapest_meeting:
        name, recov, cost = min(cheapest_meeting, key=lambda s: s[2])
        return {"site": name, "typical_recovery_min": recov, "monthly_cost": cost * cost_unit,
                "rationale": f"meets RTO but exceeds budget — escalate to Risk Owner",
                "budget_exceeded": True}
    return {"site": None, "rationale": f"no standard site meets RTO {rto_minutes} min — review RTO/MTD"}
