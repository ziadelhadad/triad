"""Automated After-Action Review (G-BIA-06) from Blue incident timelines, and breach-notification
clock (G-BIA-05). MTTD/MTTC/MTTR come straight from the incident record; the AAR turns them into
a structured review with findings that feed policy updates."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

# Statutory notification windows (hours) from detection of a personal-data breach.
NOTIFY_WINDOWS_H = {"GDPR": 72, "PDPL": 72}


@dataclass
class AAR:
    incident_id: str
    asset_id: str
    mttd_sec: float
    mttc_sec: float | None
    mttr_sec: float | None
    what_happened: str
    what_worked: list[str]
    what_to_improve: list[str]
    policy_actions: list[str]
    notification_deadlines: dict[str, str]


def _fmt(seconds: float | None) -> str:
    if seconds is None:
        return "n/a"
    return f"{seconds:.0f}s ({seconds/60:.1f} min)"


def build_aar(incident: dict, *, standards: list[str], detected_at: datetime | None = None) -> AAR:
    p = incident["payload"] if "payload" in incident else incident
    mttd, mttc, mttr = p["mttd_sec"], p.get("mttc_sec"), p.get("mttr_sec")
    worked, improve, policy = [], [], []

    worked.append(f"Detected in {_fmt(mttd)} via {', '.join(p['explanation'].get('rule_ids', ['ML'])) }")
    if p.get("approved_by"):
        worked.append(f"Human-in-the-loop sign-off by {p['approved_by']} before high-impact action")
    if mttc is not None:
        worked.append(f"Contained in {_fmt(mttc)} ({p['containment_action']} via {p.get('containment_vendor','n/a')})")
    else:
        improve.append("Not contained — no containment action recorded")
    if mttd > 60:
        improve.append(f"MTTD {mttd:.0f}s is high; tune detection for this technique ({p['mitre_technique_id']})")
        policy.append(f"Add/adjust detection rule for {p['mitre_technique_id']}")
    if mttr is None:
        improve.append("Recovery not yet complete; track MTTR to close the incident")
    policy.append(f"Review controls on asset {p['target_asset']} given residual_status={p['residual_status']}")

    deadlines: dict[str, str] = {}
    det = detected_at or datetime.now(timezone.utc)
    for std in standards:
        if std in NOTIFY_WINDOWS_H and p["residual_status"] not in {"false_positive"}:
            deadlines[std] = (det + timedelta(hours=NOTIFY_WINDOWS_H[std])).isoformat().replace("+00:00", "Z")

    return AAR(
        incident_id=p["incident_id"], asset_id=p["target_asset"], mttd_sec=mttd, mttc_sec=mttc, mttr_sec=mttr,
        what_happened=p["explanation"]["summary"], what_worked=worked, what_to_improve=improve,
        policy_actions=policy, notification_deadlines=deadlines,
    )
