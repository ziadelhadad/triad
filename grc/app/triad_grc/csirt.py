"""CSIRT escalation matrix (G-RESP / incident response). Maps an incident severity to who is
notified, the notification window, the response action, and the next escalation tier. Deterministic
and auditable; the dashboard and the AAR reference it so containment never stalls on "who do I call".
"""
from __future__ import annotations

# Ordered most severe first. Windows are deliberately tight for P1 and relax down the scale.
_MATRIX = [
    {"severity": "critical", "priority": "P1",
     "notify_roles": ["CISO", "Incident Commander", "On-call SecOps"],
     "notify_within": "15 minutes", "channel": "phone + pager + war room",
     "action": "Activate CSIRT, isolate affected assets, begin evidence preservation",
     "escalate_to": "Executive crisis team + legal (breach counsel)"},
    {"severity": "high", "priority": "P2",
     "notify_roles": ["Incident Commander", "On-call SecOps", "Asset Owner"],
     "notify_within": "1 hour", "channel": "pager + incident channel",
     "action": "Contain within SLA, assess blast radius, open incident record",
     "escalate_to": "CISO if not contained within 4 hours"},
    {"severity": "medium", "priority": "P3",
     "notify_roles": ["On-call SecOps", "Asset Owner"],
     "notify_within": "4 hours", "channel": "incident channel + ticket",
     "action": "Queue for analyst review this shift, monitor for escalation",
     "escalate_to": "Incident Commander if scope grows"},
    {"severity": "low", "priority": "P4",
     "notify_roles": ["SecOps queue"],
     "notify_within": "1 business day", "channel": "ticket",
     "action": "Log for trend analysis; no immediate response",
     "escalate_to": "Re-triage if repeated"},
]

# Regulatory notification duties that ride on top of the internal matrix (data-breach cases).
_REG_DEADLINES = {"GDPR": "72 hours to the supervisory authority (Art. 33)",
                  "PDPL": "72 hours to the competent authority (Art. 7)"}


def escalation_matrix() -> list[dict]:
    """The full internal escalation table, most severe first."""
    return [dict(row) for row in _MATRIX]


def escalation_for(severity: str) -> dict:
    """The escalation row for one severity (defaults to medium if unknown), with the regulatory
    breach-notification deadlines attached for convenience."""
    sev = (severity or "").lower()
    row = next((r for r in _MATRIX if r["severity"] == sev), None)
    if row is None:
        row = next(r for r in _MATRIX if r["severity"] == "medium")
    out = dict(row)
    out["regulatory_breach_deadlines"] = dict(_REG_DEADLINES)
    return out
