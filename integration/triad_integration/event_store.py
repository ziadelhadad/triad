"""Shared event store (I-DATA-02/03). The one place every cross-service event lands. It is
idempotent on event_id, validates against the v1 schemas, orders by the event's own timestamp
(so late / out-of-order delivery is safe), and keeps provenance so any record can be traced back.
Malformed events are rejected and recorded, never silently dropped into the enterprise record.
"""
from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass, field
from datetime import datetime

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

SCHEMAS = pathlib.Path(__file__).resolve().parents[1] / "schemas"
BASE = "https://triad.local/schemas/v1/"


def _registry() -> Registry:
    pairs = []
    for p in SCHEMAS.glob("*.schema.json"):
        doc = json.loads(p.read_text())
        res = Resource.from_contents(doc)
        pairs += [(doc["$id"], res), (p.name, res)]
    return Registry().with_resources(pairs)


_REG = _registry()
_ENVELOPE = Draft202012Validator({"$ref": BASE + "common.schema.json#/$defs/envelope"},
                                 registry=_REG, format_checker=FormatChecker())
_PAYLOAD = {
    "red.finding": Draft202012Validator(json.loads((SCHEMAS / "finding.schema.json").read_text()),
                                        registry=_REG, format_checker=FormatChecker()),
    "blue.incident": Draft202012Validator(json.loads((SCHEMAS / "incident.schema.json").read_text()),
                                          registry=_REG, format_checker=FormatChecker()),
}


@dataclass
class Rejection:
    event_id: str | None
    errors: list[str]


@dataclass
class EventStore:
    events: list[dict] = field(default_factory=list)
    _seen: set[str] = field(default_factory=set)
    rejections: list[Rejection] = field(default_factory=list)

    def ingest(self, event: dict) -> dict:
        errs = [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
                for e in _ENVELOPE.iter_errors(event)]
        if not errs:
            v = _PAYLOAD.get(event.get("event_type"))
            if v is None:
                errs = [f"no payload validator for event_type {event.get('event_type')!r}"]
            else:
                errs += [f"payload/{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
                         for e in v.iter_errors(event["payload"])]
        if errs:
            self.rejections.append(Rejection(event.get("event_id"), errs))
            return {"accepted": False, "rejected": True, "errors": errs}
        if event["event_id"] in self._seen:
            return {"accepted": False, "duplicate": True}
        self._seen.add(event["event_id"])
        self.events.append(event)
        return {"accepted": True}

    def _key(self, e: dict) -> datetime:
        p = e["payload"]
        ts = p.get("observed_at") or p.get("detected_at") or e["produced_at"]
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))

    def timeline(self) -> list[dict]:
        """Chronological by the event's own time, regardless of arrival order (I-DATA conventions)."""
        return sorted(self.events, key=self._key)

    def by_type(self, event_type: str) -> list[dict]:
        return [e for e in self.events if e["event_type"] == event_type]

    def by_run(self, exercise_run_id: str) -> list[dict]:
        return [e for e in self.events if e.get("exercise_run_id") == exercise_run_id]
