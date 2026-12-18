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
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

SCHEMA_DIR = pathlib.Path(os.getenv("TRIAD_SCHEMA_DIR", "/app/schemas"))
SEED_ASSETS = pathlib.Path(os.getenv("TRIAD_SEED_ASSETS", "/app/mocks/assets.json"))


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

app = FastAPI(title="TRIAD GRC API", version="0.1.0")

ASSETS: dict[str, dict] = {a["asset_id"]: a for a in json.loads(SEED_ASSETS.read_text())}
SEEN_EVENTS: set[str] = set()
FINDINGS: dict[str, dict] = {}
INCIDENTS: dict[str, dict] = {}


def _errors(v: Draft202012Validator, doc: dict) -> list[str]:
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in v.iter_errors(doc)]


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
