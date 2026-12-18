import copy
import json
import pathlib

from triad_integration.event_store import EventStore

ROOT = pathlib.Path(__file__).resolve().parents[1]
FINDING = json.loads((ROOT / "mocks/finding_chain.json").read_text())
INCIDENT = json.loads((ROOT / "mocks/incident.json").read_text())


def test_duplicate_event_ignored():
    s = EventStore()
    assert s.ingest(copy.deepcopy(FINDING))["accepted"]
    assert s.ingest(copy.deepcopy(FINDING)).get("duplicate")
    assert len(s.events) == 1


def test_malformed_event_rejected_not_dropped_silently():
    s = EventStore()
    bad = copy.deepcopy(INCIDENT)
    del bad["payload"]["explanation"]
    r = s.ingest(bad)
    assert r["rejected"] and s.rejections and not s.events


def test_out_of_order_events_sorted_by_own_timestamp():
    s = EventStore()
    late = copy.deepcopy(FINDING)       # observed_at 13:05:10
    early = copy.deepcopy(FINDING)
    early["event_id"] = "11111111-1111-4111-8111-111111111111"
    early["payload"]["finding_id"] = "FND-AAAAAAAAAAAA"
    early["payload"]["observed_at"] = "2026-12-18T12:00:00Z"
    s.ingest(late)
    s.ingest(early)
    tl = s.timeline()
    assert tl[0]["payload"]["finding_id"] == "FND-AAAAAAAAAAAA"  # earlier by its own ts, ingested second


def test_unknown_event_type_rejected():
    s = EventStore()
    bad = copy.deepcopy(FINDING)
    bad["event_type"] = "red.finding"  # valid; now break it
    bad2 = copy.deepcopy(FINDING)
    bad2["event_type"] = "asset.profile"
    assert s.ingest(bad2)["rejected"]
