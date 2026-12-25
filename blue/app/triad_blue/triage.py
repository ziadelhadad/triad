"""AI-assisted alert triage (B-SOAR / AI-driven SOC). The LLM writes an analyst-facing summary and
suggests a priority and next action for a detected alert. As with the Red planner, the model NEVER
overrides detection: a severity-derived floor means a critical alert can never be triaged below P1,
so the model cannot hide a real incident. With no key, or on any error, get_llm() returns the offline
EchoLLM and triage falls back to a deterministic rule, so the SOC pipeline runs either way.
"""
from __future__ import annotations

import json

from triad_red.llm import (EchoLLM, complete_with_diagnostics, describe_llm_error,
                           get_llm)
from triad_red.planner import active_provider

# Highest urgency first. P1 must page; P4 is informational.
_SEV_FLOOR = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}
_ORDER = ["P1", "P2", "P3", "P4"]

_SYSTEM = (
    "You are the triage module of a blue-team SOC assistant for an authorised, synthetic lab. "
    "Given one detection alert, return STRICT JSON "
    '{"priority": "P1|P2|P3|P4", "summary": "one sentence for an analyst", '
    '"recommended_action": "one short imperative step"}. '
    "Base priority on impact and confidence. Output only JSON."
)


def _as_dict(alert) -> dict:
    if hasattr(alert, "to_explanation"):
        return {"rule_id": alert.rule_id, "technique_id": alert.technique_id,
                "title": alert.title, "severity": alert.severity,
                "confidence": alert.confidence, "explanation": alert.explanation}
    return dict(alert)


def _floor_priority(severity: str) -> str:
    return _SEV_FLOOR.get((severity or "").lower(), "P3")


def _clamp(model_priority: str, floor: str) -> str:
    """Return the more urgent (lower-numbered) of the model's choice and the severity floor."""
    if model_priority not in _ORDER:
        return floor
    return model_priority if _ORDER.index(model_priority) <= _ORDER.index(floor) else floor


def triage_alert(alert, llm=None) -> dict:
    """Triage a single alert. Returns {provider, used_model, priority, floor, summary,
    recommended_action}. `priority` is never less urgent than the severity floor."""
    a = _as_dict(alert)
    floor = _floor_priority(a.get("severity", ""))
    summary, action, model_priority, ok, reason = "", "", "", False, ""
    if llm is None:
        # Demo path: call the provider directly so a rejected request shows its HTTP status and the
        # provider's own error body (redacted), instead of silently falling back with no cause.
        raw, reason = complete_with_diagnostics(_SYSTEM, json.dumps(a))
        offline = active_provider() == "offline"
        try:
            plan = json.loads(raw) if raw and not reason else {}
            summary = str(plan.get("summary", "")).strip()
            action = str(plan.get("recommended_action", "")).strip()
            model_priority = str(plan.get("priority", "")).strip().upper()
            ok = bool(summary and action)
        except Exception:
            ok = False
        if not reason and raw and not ok:
            reason = "reply not readable (model did not return the expected JSON)"
        used_model = ok and not offline
    else:
        # Explicit provider (tests): call it directly, capturing a key-free cause on failure.
        try:
            plan = json.loads(llm.complete(_SYSTEM, json.dumps(a)))
            summary = str(plan.get("summary", "")).strip()
            action = str(plan.get("recommended_action", "")).strip()
            model_priority = str(plan.get("priority", "")).strip().upper()
            ok = bool(summary and action)
        except Exception as e:
            reason = f"request rejected ({describe_llm_error(e)})"
            ok = False
        used_model = ok and not isinstance(llm, EchoLLM)
    if not ok:
        summary = a.get("explanation", {}).get("summary") or a.get("title", "alert")
        action = _DEFAULT_ACTION.get(floor, "Review and assign to an analyst.")
    return {
        "provider": active_provider(),
        "used_model": used_model,
        "priority": _clamp(model_priority, floor) if used_model else floor,
        "floor": floor,
        "summary": summary,
        "recommended_action": action,
        "mitre": attack_mapping(a.get("technique_id", "")),
        "reason": reason or "ok",
    }


# Minimal MITRE ATT&CK lookup so triage maps each alert to a technique + tactic (B-ARC-05).
_ATTACK = {
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1557.002": ("ARP Cache Poisoning", "Credential Access"),
    "T1110.003": ("Password Spraying", "Credential Access"),
    "T1558.003": ("Kerberoasting", "Credential Access"),
    "T1548.003": ("Sudo and Sudo Caching", "Privilege Escalation"),
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistence"),
    "T1078": ("Valid Accounts", "Defense Evasion"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1565": ("Data Manipulation", "Impact"),
}


def attack_mapping(technique_id: str) -> dict:
    """Map a detector technique id to its ATT&CK technique name and tactic (B-ARC-05)."""
    name, tactic = _ATTACK.get(technique_id, ("Uncategorised technique", "Unknown"))
    return {"technique_id": technique_id, "technique": name, "tactic": tactic}


_DEFAULT_ACTION = {
    "P1": "Page on-call now; isolate the affected asset and preserve evidence.",
    "P2": "Escalate to tier-2 within the SLA; contain the source.",
    "P3": "Queue for analyst review this shift.",
    "P4": "Log for trend analysis; no immediate action.",
}
