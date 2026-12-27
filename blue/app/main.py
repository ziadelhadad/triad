"""Blue service API (CNC 411): the rule detector, alert triage and the SOAR approval gate over HTTP.

The ML detector is not served here. It is trained and evaluated offline (blue/datasets/), and
/health says so. Containment is simulated: the reply holds the vendor command, nothing is sent to a
device. The scripted demo (scripts/demo_live.py) calls the same modules directly, not this API.
"""
from __future__ import annotations

import os
from dataclasses import asdict
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .triad_blue import parsers
from .triad_blue.detect import Detector
from .triad_blue.soar import default_soar
from .triad_blue.triage import active_provider, triage_alert

app = FastAPI(title="Cyber Pulse blue", version="0.1.0")
SOAR = default_soar()

PARSERS = {
    "web": parsers.parse_web_access, "suricata": parsers.parse_suricata, "windows": parsers.parse_windows,
    "fortigate": parsers.parse_fortigate, "cisco_asa": parsers.parse_cisco_asa,
    "linux_auth": parsers.parse_linux_auth, "auditd": parsers.parse_auditd,
}
_JSON_SOURCES = {"web", "suricata", "windows"}   # the others are plain text lines


class DetectRequest(BaseModel):
    source: Literal["web", "suricata", "windows", "fortigate", "cisco_asa", "linux_auth", "auditd"]
    records: list[dict | str] = Field(max_length=10_000)


class ContainmentRequest(BaseModel):
    action: Literal["block_ip", "isolate_host", "disable_account"]
    target: str = Field(min_length=1)
    vendor: str
    target_asset: str
    approved_by: str | None = None   # a name we record, not a verified identity: there is no login
    explanation: dict = Field(default_factory=dict)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "blue", "live_detector": "rules + DNS entropy check",
            "ml_detector": "offline evaluation only", "triage_provider": active_provider(),
            "containment": "simulated"}


@app.post("/api/v1/detect")
def detect(req: DetectRequest) -> dict:
    wanted = dict if req.source in _JSON_SOURCES else str
    if not all(isinstance(r, wanted) for r in req.records):
        raise HTTPException(422, f"source {req.source!r} needs a list of "
                                 f"{'JSON objects' if wanted is dict else 'text lines'}")
    alerts = Detector().detect([PARSERS[req.source](r) for r in req.records])
    return {"events": len(req.records), "alerts": [
        {"rule_id": a.rule_id, "technique_id": a.technique_id, "title": a.title, "severity": a.severity,
         "confidence": a.confidence, "src_ip": a.src_ip, "user": a.user,
         "explanation": a.to_explanation()} for a in alerts]}


@app.post("/api/v1/triage")
def triage(alert: dict) -> dict:
    return triage_alert(alert)


def _asset(asset_id: str) -> dict | None:
    """The asset's profile from GRC, or None when GRC cannot be reached."""
    try:
        r = httpx.get(os.getenv("GRC_URL", "http://grc-api:8000") + "/api/v1/assets/profile",
                      params={"asset_id": asset_id}, timeout=5)
        if r.status_code == 404:
            raise HTTPException(404, "unknown target_asset")
        r.raise_for_status()
        return r.json()
    except (httpx.HTTPError, ValueError):
        return None


@app.post("/api/v1/containment/execute")
def execute_containment(req: ContainmentRequest) -> dict:
    """Runs the approval gate. Without GRC data the asset counts as protected, so a person must decide."""
    asset = _asset(req.target_asset)
    result = SOAR.act(action=req.action, target=req.target, vendor=req.vendor,
                      asset_tier=asset["criticality_tier"] if asset else None,
                      protected=asset.get("protected_from_auto_containment", True) if asset else True,
                      explanation=req.explanation, approver=(req.approved_by or "").strip() or None)
    return {**asdict(result), "target_asset": req.target_asset,
            "asset_profile": "current" if asset else "unavailable"}


@app.get("/api/v1/containment/audit")
def containment_audit() -> list[dict]:
    """Every decision since the service started (kept in memory)."""
    return SOAR.audit
