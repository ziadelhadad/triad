"""End-to-end Purple Team loop (I-FLOW-01, I-DEMO-01, I-OPS-01).

One continuous scenario wiring the real subsystem modules together:
  1. GRC publishes asset criticality (seed profile).
  2. Red runs a verified attack chain against the in-scope asset and emits a finding event.
  3. Blue correlates by exercise_run_id, detects, explains, contains (with HITL), emits an incident.
  4. GRC ingests both, raises likelihood on the verified finding, lowers residual after containment,
     and produces an auditable post-incident view (risk delta + AAR).
  5. Everything is traceable asset -> finding -> incident -> risk update -> AAR.
"""
from __future__ import annotations

import pathlib
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[2]
for p in (ROOT, ROOT / "red/app", ROOT / "blue/app", ROOT / "grc/app", ROOT / "integration"):
    sys.path.insert(0, str(p))

from triad_red.demo_chain import run_demo                       # noqa: E402
from triad_grc.aar import build_aar                             # noqa: E402
from triad_grc.risk import Risk, RiskEngine                     # noqa: E402
from triad_integration.event_store import EventStore            # noqa: E402


@dataclass
class PurpleResult:
    exercise_run_id: str
    finding_event: dict
    incident_event: dict
    risk_before: float
    risk_after_finding: float
    risk_after_containment: float
    aar: dict
    store: EventStore
    trace: list[str] = field(default_factory=list)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _incident_event(finding_event: dict, *, approver: str) -> dict:
    """Fixed integration fixture. The timings and confidence below are example values, NOT
    measurements. Measured timings come from scripts/demo_live.py (live_demo.build_incident_event)."""
    import uuid
    fp = finding_event["payload"]
    run = finding_event["exercise_run_id"]
    return {
        "schema_version": "1.0", "event_id": str(uuid.uuid4()), "event_type": "blue.incident",
        "source": "blue", "produced_at": _now(), "exercise_run_id": run,
        "provenance": {"producer_version": "blue-pipeline 0.1.0",
                       "derived_from": [fp["finding_id"], "alert:ALR-LOOP"]},
        "payload": {
            "incident_id": "INC-" + uuid.uuid4().hex[:12].upper(),
            "exercise_run_id": run, "target_asset": fp["target_asset"],
            "mitre_technique_id": "T1550.004", "related_finding_ids": [fp["finding_id"]],
            "mttd_sec": 41.2, "mttc_sec": 96.0, "mttr_sec": None,
            "containment_action": "block_ip", "containment_vendor": "fortigate",
            "approved_by": approver, "residual_status": "contained", "confidence": 0.87,
            "explanation": {
                "summary": "Session cookie reused from a second IP, then a negative-total checkout.",
                "evidence": [{"source": "shop access log",
                              "detail": "sid reused across two IPs within 3s", "event_ref": "evt-1"},
                             {"source": "fortigate log",
                              "detail": "src 10.50.66.6 high request rate", "event_ref": "evt-2"}],
                "rule_ids": ["RULE-SESSION-HIJACK-01"],
            },
            "assurance": "human_approved", "detected_at": _now(),
        },
    }


def run_purple_loop(*, approver: str = "the on-call SOC lead") -> PurpleResult:
    store = EventStore()
    trace: list[str] = []

    # 1. GRC context: a risk for the shop asset, inherent score first.
    engine = RiskEngine("ISO27005/NIST800-30")
    risk = Risk(risk_id="R-SHOP-XSS", asset_id="AST-WEB-SHOP",
                title="XSS->session hijack->business-logic abuse", likelihood=2, impact=5,
                methodology="")
    engine.assess(risk, control_effectiveness=0.0)
    before = risk.inherent_score
    trace.append(f"GRC inherent risk for AST-WEB-SHOP = {before}")

    # 2. Red: run the verified chain, emit the finding event.
    finding = run_demo()
    assert finding.verified, "demo chain must be verified"
    fevent = finding.to_event()
    assert store.ingest(fevent)["accepted"]
    trace.append(f"Red emitted verified finding {finding.finding_id} "
                 f"({len(finding.steps)}-step chain, exploit_status={finding.exploit_status})")

    # 3. GRC raises likelihood on the verified, multi-step finding.
    engine.apply_finding(risk, verified=True, chain_length=len(finding.steps))
    after_finding = risk.residual_score
    trace.append(f"GRC raised risk after verified chain -> {after_finding} ({risk.band})")

    # 4. Blue: correlate, contain (HITL), emit incident.
    ievent = _incident_event(fevent, approver=approver)
    assert store.ingest(ievent)["accepted"]
    trace.append(f"Blue emitted incident {ievent['payload']['incident_id']} "
                 f"(contained via {ievent['payload']['containment_vendor']}, approved by {approver})")

    # 5. GRC lowers residual after containment; build the AAR.
    engine.apply_containment(risk, control_id="CTRL-FW-BLOCK", effectiveness=0.5)
    after_containment = risk.residual_score
    trace.append(f"GRC recalculated residual after containment -> {after_containment} ({risk.band})")

    aar = build_aar(ievent, standards=["GDPR", "PDPL"])
    trace.append(f"GRC produced AAR for {aar.incident_id}; "
                 f"GDPR deadline {aar.notification_deadlines.get('GDPR')}")

    return PurpleResult(
        exercise_run_id=fevent["exercise_run_id"], finding_event=fevent, incident_event=ievent,
        risk_before=before, risk_after_finding=after_finding,
        risk_after_containment=after_containment,
        aar={"incident_id": aar.incident_id, "notification_deadlines": aar.notification_deadlines,
             "what_worked": aar.what_worked, "policy_actions": aar.policy_actions},
        store=store, trace=trace)


if __name__ == "__main__":
    r = run_purple_loop()
    print("\n".join(r.trace))
    print(f"\nrisk: inherent {r.risk_before} -> after finding {r.risk_after_finding} "
          f"-> after containment {r.risk_after_containment}")
    print(f"events in store: {len(r.store.events)}, rejections: {len(r.store.rejections)}")
