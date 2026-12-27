"""GRC API — v0 integration surface (CNC 419).

Serves the three cross-course contracts so Red and Blue can integrate from day one:
  GET  /api/v1/assets/profile   asset criticality profiles (GRC -> Red, Blue)
  POST /api/v1/findings         verified Red findings     (Red -> GRC)
  POST /api/v1/incidents        Blue incident records     (Blue -> GRC)

Every inbound event is schema-validated and idempotent on event_id (requirement I-DATA-02).
Storage is in-memory for now; the risk engine, RAG mapping and dashboard come next.
"""
from __future__ import annotations

import json
import os
import pathlib
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

APP_DIR = pathlib.Path(__file__).resolve().parent
SCHEMA_DIR = pathlib.Path(os.getenv("TRIAD_SCHEMA_DIR", "/app/schemas"))
SEED_ASSETS = pathlib.Path(os.getenv("TRIAD_SEED_ASSETS", "/app/mocks/assets.json"))
CATALOGUE = pathlib.Path(os.getenv("TRIAD_CATALOGUE",
                                   str(APP_DIR.parent / "standards/catalogue.json")))


def _registry() -> Registry:
    pairs = []
    for p in SCHEMA_DIR.glob("*.schema.json"):
        doc = json.loads(p.read_text())
        res = Resource.from_contents(doc)
        pairs += [(doc["$id"], res), (p.name, res)]
    return Registry().with_resources(pairs)


REGISTRY = _registry()


def _validator(ref: str) -> Draft202012Validator:
    return Draft202012Validator({"$ref": ref}, registry=REGISTRY, format_checker=FormatChecker())


BASE = "https://triad.local/schemas/v1/"
ENVELOPE = _validator(BASE + "common.schema.json#/$defs/envelope")
FINDING = _validator(BASE + "finding.schema.json")
INCIDENT = _validator(BASE + "incident.schema.json")

app = FastAPI(title="Cyber Pulse GRC API", version="0.1.0")

ASSETS: dict[str, dict] = {a["asset_id"]: a for a in json.loads(SEED_ASSETS.read_text())}
SEEN_EVENTS: set[str] = set()
FINDINGS: dict[str, dict] = {}
INCIDENTS: dict[str, dict] = {}
RISK_ACCEPTANCES: dict[str, dict] = {}


def _errors(v: Draft202012Validator, doc: dict) -> list[str]:
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in v.iter_errors(doc)]


def _when(event: dict) -> datetime:
    return datetime.fromisoformat(event["produced_at"].upper().replace("Z", "+00:00"))


def _ingest(event: dict, expected_type: str, payload_validator: Draft202012Validator, store: dict, key: str) -> dict:
    errs = _errors(ENVELOPE, event)
    if not errs and event["event_type"] != expected_type:
        errs = [f"event_type must be {expected_type}"]
    if not errs:
        errs = _errors(payload_validator, event["payload"])
    if errs:
        raise HTTPException(status_code=422, detail={"rejected": True, "errors": errs})
    if event["event_id"] in SEEN_EVENTS:
        return {"accepted": False, "duplicate": True, "event_id": event["event_id"]}
    payload = event["payload"]
    if payload["target_asset"] not in ASSETS:
        raise HTTPException(status_code=422, detail={"rejected": True, "errors": [f"unknown target_asset {payload['target_asset']}"]})
    SEEN_EVENTS.add(event["event_id"])
    # Late delivery: an older version of a record must not replace the newer one we already hold.
    held = store.get(payload[key])
    if held and _when(event) < _when(held):
        return {"accepted": False, "duplicate": False, "stale": True, "event_id": event["event_id"],
                key: payload[key]}
    store[payload[key]] = {**event, "received_at": datetime.now(timezone.utc).isoformat()}
    return {"accepted": True, "duplicate": False, "event_id": event["event_id"], key: payload[key]}


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "grc-api"}


@app.get("/api/v1/assets/profile")
def asset_profiles(asset_id: str | None = None) -> list[dict] | dict:
    if asset_id is None:
        return list(ASSETS.values())
    if asset_id not in ASSETS:
        raise HTTPException(status_code=404, detail="unknown asset_id")
    return ASSETS[asset_id]


@app.post("/api/v1/findings")
def post_finding(event: dict) -> dict:
    return _ingest(event, "red.finding", FINDING, FINDINGS, "finding_id")


@app.post("/api/v1/incidents")
def post_incident(event: dict) -> dict:
    return _ingest(event, "blue.incident", INCIDENT, INCIDENTS, "incident_id")


# --- Dashboard-backing read endpoints (CNC 419 demo, G-DEL / I-OPS) ----------
# Lazy imports keep the three cross-course endpoints working even if the GRC
# domain modules are not on the path (e.g. the minimal integration image).
def _grc():
    import sys
    sys.path.insert(0, str(APP_DIR))
    import triad_grc.mapping as mapping
    import triad_grc.rag as rag
    import triad_grc.risk as risk
    import triad_grc.threat_model as tm
    return rag, mapping, risk, tm


@app.get("/api/v1/risk/register")
def risk_register() -> list[dict]:
    """Live risk view: inherent risk per in-scope asset, raised by any verified finding received
    and lowered by any containment recorded in received incidents. Recomputed on each call."""
    _, _, risk, _ = _grc()
    engine = risk.RiskEngine("ISO27005/NIST800-30")
    rows = []
    for asset in ASSETS.values():
        if not asset.get("in_scope_for_testing", True):
            continue
        tier = asset["criticality_tier"]
        r = risk.Risk(risk_id=f"R-{asset['asset_id']}", asset_id=asset["asset_id"],
                      title=f"Aggregate risk for {asset['name']}",
                      likelihood=2, impact=6 - tier, methodology="")
        engine.assess(r, 0.0)
        # Score after each step, so the dashboard can draw how the risk moved and who moved it.
        history = [{"by": "grc", "cause": "Assigned from asset criticality", "score": r.residual_score}]
        verified = [f for f in FINDINGS.values()
                    if f["payload"]["target_asset"] == asset["asset_id"]
                    and f["payload"]["exploit_status"] == "verified"]
        for f in verified:
            engine.apply_finding(r, verified=True,
                                 chain_length=len(f["payload"].get("chain", [1])))
            history.append({"by": "red", "cause": f["payload"]["title"], "score": r.residual_score})
        for inc in INCIDENTS.values():
            p = inc["payload"]
            if p["target_asset"] == asset["asset_id"] and p["residual_status"] in {"contained", "remediated"}:
                engine.apply_containment(r, control_id=p.get("containment_action", "containment"),
                                         effectiveness=0.5)
                history.append({"by": "blue", "cause": p.get("containment_action", "containment"),
                                "score": r.residual_score})
        rows.append({"asset_id": r.asset_id, "title": r.title, "tier": tier,
                     "inherent": r.inherent_score, "residual": r.residual_score, "band": r.band,
                     "drivers": r.drivers, "findings": len(verified),
                     "name": asset["name"], "likelihood": r.likelihood, "impact": r.impact,
                     "history": history})
    return sorted(rows, key=lambda x: -x["residual"])


@app.get("/api/v1/mappings")
def mappings(source: str = "GDPR", target: str = "ISO27001") -> list[dict]:
    rag, mapping, _, _ = _grc()
    store = rag.ControlStore.from_catalogue(CATALOGUE)
    return [m.as_dict() for m in mapping.MappingEngine(store).map_frameworks(source, target)]


@app.get("/api/v1/conflicts")
def conflicts() -> list[dict]:
    rag, mapping, _, _ = _grc()
    store = rag.ControlStore.from_catalogue(CATALOGUE)
    return [{"source": c.source, "target": c.target, "reason": c.reason,
             "concepts": list(c.concepts)} for c in mapping.MappingEngine(store).conflicts()]


@app.get("/api/v1/spofs")
def spofs() -> list[dict]:
    _, _, _, tm = _grc()
    return tm.find_spofs(list(ASSETS.values()))


@app.get("/api/v1/incidents")
def list_incidents() -> list[dict]:
    return [i["payload"] for i in INCIDENTS.values()]


@app.get("/api/v1/findings")
def list_findings() -> list[dict]:
    """Read-only list of Red findings received by GRC (for the operations dashboard Red view)."""
    return [f["payload"] for f in FINDINGS.values()]


@app.get("/api/v1/governance/policy-hierarchy")
def policy_hierarchy(control_id: str = "A.9.4", framework: str = "ISO27001") -> list[dict]:
    """Pillar I (G-ING-03): generate the executive-mandate -> policy -> standard -> procedure tiers
    for a control from the catalogue (falls back to a generic access-control title if unknown)."""
    import sys
    sys.path.insert(0, str(APP_DIR))
    import triad_grc.governance as gov
    import triad_grc.rag as rag
    store = rag.ControlStore.from_catalogue(CATALOGUE)
    ctrl = next((c for c in store.controls if c.control_id == control_id and c.framework == framework),
                None)
    title = ctrl.title if ctrl else "Access Control"
    text = ctrl.text if ctrl else "access is restricted to authorised users"
    return gov.generate_policy_hierarchy(control_id, title, text, framework)


@app.get("/api/v1/governance/ai-models")
def ai_models() -> list[dict]:
    """Pillar I (G-ING-04): ISO 42001 register of the platform's own Red/Blue/GRC AI models."""
    import sys
    sys.path.insert(0, str(APP_DIR))
    import triad_grc.governance as gov
    return gov.default_ai_model_register()


@app.post("/api/v1/governance/sla-audit")
def sla_audit(body: dict) -> dict:
    """Pillar IV (G-BIA-04): flag vague/unenforceable terms in a third-party SLA clause."""
    import sys
    sys.path.insert(0, str(APP_DIR))
    import triad_grc.governance as gov
    return gov.audit_sla(str(body.get("clause", "")))


@app.post("/api/v1/compliance/ingest-document")
def ingest_document(body: dict) -> dict:
    """G-MAP-06/08: ingest an unseen regulatory document (raw ``document`` text, or ``pdf_base64``)
    and immediately return the extracted requirements, their mappings to a target framework, the
    coverage gaps, and any cross-framework conflicts. This is the 'upload a document we have never
    seen' challenge: nothing about the document is known ahead of time."""
    rag, mapping, _, _ = _grc()
    framework_name = str(body.get("framework_name") or "UPLOADED").strip()
    target = str(body.get("target_framework") or "ISO27001").strip()
    document = body.get("document")
    if not document and body.get("pdf_base64"):
        document = _pdf_to_text(str(body["pdf_base64"]))
    document = str(document or "").strip()
    if not document:
        raise HTTPException(status_code=400, detail="provide 'document' text or 'pdf_base64'")
    reqs = rag.extract_requirements(document, framework_name)
    if not reqs:
        raise HTTPException(status_code=422, detail="no requirement units found in the document")
    store = rag.ControlStore.from_catalogue(CATALOGUE)
    for c in reqs:
        store.ingest(c)
    engine = mapping.MappingEngine(store)
    mps = []
    for c in reqs:
        mps += engine.map_control(c, target)
    # Conflicts the uploaded document introduces against ANY framework in the corpus
    # (e.g. an erasure duty here vs a minimum-retention duty elsewhere).
    confs = [{"source": c.source, "target": c.target, "reason": c.reason,
              "concepts": list(c.concepts)} for c in engine.conflicts()
             if c.source.startswith(f"{framework_name}:") or c.target.startswith(f"{framework_name}:")]
    return {
        "framework": framework_name,
        "target_framework": target,
        "requirements": [{"control_id": c.control_id, "title": c.title,
                          "concepts": list(c.concepts)} for c in reqs],
        "mappings": [m.as_dict() for m in mps],
        "gaps": engine.gaps(framework_name, target),
        "conflicts": confs,
    }


_RISK_SIGNOFF_ROLES = {"ciso", "risk owner", "risk_owner"}


@app.post("/api/v1/risk/acceptance")
def request_risk_acceptance(body: dict) -> dict:
    """G-RISK: record a decision to ACCEPT a residual risk. It stays ``pending`` until a named
    CISO / Risk Owner approves it; every step is written to an audit trail (who, when, what)."""
    risk_id = str(body.get("risk_id") or "").strip()
    if not risk_id:
        raise HTTPException(status_code=400, detail="risk_id is required")
    requested_by = str(body.get("requested_by") or "unknown").strip()
    acc_id = f"RA-{len(RISK_ACCEPTANCES)+1:04d}"
    now = datetime.now(timezone.utc).isoformat()
    acc = {
        "acceptance_id": acc_id, "risk_id": risk_id, "status": "pending",
        "rationale": str(body.get("rationale") or ""), "requested_by": requested_by,
        "requested_at": now, "approved_by": None, "approved_role": None, "approved_at": None,
        "audit": [{"at": now, "actor": requested_by, "action": "requested acceptance"}],
    }
    RISK_ACCEPTANCES[acc_id] = acc
    return acc


@app.post("/api/v1/risk/acceptance/{acceptance_id}/approve")
def approve_risk_acceptance(acceptance_id: str, body: dict) -> dict:
    """Approve a pending acceptance. Only a named CISO / Risk Owner may sign off."""
    acc = RISK_ACCEPTANCES.get(acceptance_id)
    if not acc:
        raise HTTPException(status_code=404, detail="acceptance not found")
    approver = str(body.get("approved_by") or "").strip()
    role = str(body.get("role") or "").strip()
    if not approver or role.lower() not in _RISK_SIGNOFF_ROLES:
        raise HTTPException(status_code=403,
                            detail="a named CISO or Risk Owner must approve (send approved_by and role)")
    if acc["status"] == "accepted":
        return acc
    now = datetime.now(timezone.utc).isoformat()
    acc.update(status="accepted", approved_by=approver, approved_role=role, approved_at=now)
    acc["audit"].append({"at": now, "actor": approver, "action": f"approved as {role}"})
    return acc


@app.get("/api/v1/risk/acceptances")
def list_risk_acceptances() -> list[dict]:
    return list(RISK_ACCEPTANCES.values())


def _pdf_to_text(pdf_base64: str) -> str:
    """Best-effort PDF text extraction for the document-ingest endpoint. Optional dependency."""
    import base64
    import io
    try:
        from pypdf import PdfReader
    except Exception:
        raise HTTPException(status_code=415, detail="PDF ingestion needs pypdf; send 'document' text instead")
    try:
        raw = base64.b64decode(pdf_base64)
        reader = PdfReader(io.BytesIO(raw))
        return "\n".join((page.extract_text() or "") for page in reader.pages)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="could not read the uploaded PDF")


@app.get("/api/v1/csirt/escalation")
def csirt_escalation(severity: str | None = None) -> list[dict] | dict:
    """CSIRT escalation matrix (who to notify, window, action, next tier). With ?severity=, returns
    the single row for that severity plus the regulatory breach-notification deadlines."""
    import sys
    sys.path.insert(0, str(APP_DIR))
    import triad_grc.csirt as csirt
    return csirt.escalation_for(severity) if severity else csirt.escalation_matrix()


app.mount("/dashboard/static", StaticFiles(directory=APP_DIR / "dashboard/static"), name="dashboard-static")


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard() -> str:
    return (APP_DIR / "dashboard/index.html").read_text(encoding="utf-8")
