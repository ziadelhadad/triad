"""GRC side of the live Purple demo: publish Red's finding, then Blue's incident.

Containment is emulated (the SOAR adapters return the vendor command, they do not run it). An asset
GRC marks `protected_from_auto_containment` needs a named human approver; without one the incident
is recorded as open / pending approval, so GRC does not lower the residual risk.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import httpx


class GRCRejected(Exception):
    """GRC refused an event (contract violation or unknown asset)."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def publish(client: httpx.Client, kind: str, event: dict) -> dict:
    """POST an event to GRC; `kind` is 'findings' or 'incidents'."""
    r = client.post(f"/api/v1/{kind}", json=event)
    if r.status_code != 200:
        raise GRCRejected(f"GRC rejected {kind} ({r.status_code}): {r.text}")
    return r.json()


def warn_if_not_stored(reply: dict) -> None:
    """HTTP 200 also covers a repeated or outdated event, which GRC acknowledges but does not store."""
    if not reply.get("accepted"):
        why = "duplicate" if reply.get("duplicate") else "older than the record GRC already holds"
        print(f"!! GRC did not store this event ({why}); the risk below does not include it.")


def asset_profile(client: httpx.Client, asset_id: str) -> dict:
    r = client.get("/api/v1/assets/profile", params={"asset_id": asset_id})
    r.raise_for_status()
    return r.json()


def risk_row(client: httpx.Client, asset_id: str) -> dict:
    r = client.get("/api/v1/risk/register")
    r.raise_for_status()
    return next(row for row in r.json() if row["asset_id"] == asset_id)


def contain(soar, alert, asset: dict, approver: str | None, *, vendor: str = "fortigate"):
    """Ask the SOAR to block the alert's source, honouring GRC's protection flag for the asset."""
    return soar.act(action="block_ip", target=alert.src_ip, vendor=vendor,
                    asset_tier=asset["criticality_tier"],
                    protected=asset["protected_from_auto_containment"],
                    explanation=alert.to_explanation(), approver=approver)


def build_incident_event(alert, finding_payload: dict, soar_result, *, mttd_sec: float,
                         mttc_sec: float | None) -> dict:
    """Blue's incident record for a detected finding, in the shared v1 contract."""
    contained = soar_result.status == "executed"
    run_id = finding_payload["exercise_run_id"]
    return {
        "schema_version": "1.0", "event_id": str(uuid.uuid4()), "event_type": "blue.incident",
        "source": "blue", "produced_at": _now(), "exercise_run_id": run_id,
        "provenance": {"producer_version": "blue-pipeline 0.1.0",
                       "derived_from": [finding_payload["finding_id"], f"alert:{alert.rule_id}"]},
        "payload": {
            "incident_id": "INC-" + uuid.uuid4().hex[:12].upper(),
            "exercise_run_id": run_id,
            "target_asset": finding_payload["target_asset"],
            "mitre_technique_id": alert.technique_id,
            "related_finding_ids": [finding_payload["finding_id"]],
            "mttd_sec": round(max(0.0, mttd_sec), 1),
            "mttc_sec": round(max(0.0, mttc_sec), 1) if contained and mttc_sec is not None else None,
            "mttr_sec": None,
            "containment_action": soar_result.action if contained else "pending_approval",
            "containment_vendor": soar_result.vendor,
            "approved_by": soar_result.approved_by,
            "residual_status": "contained" if contained else "open",
            "confidence": alert.confidence,
            "explanation": alert.to_explanation(),
            "assurance": "human_approved" if soar_result.approved_by else "verified",
            "detected_at": _now(),
        },
    }
