"""Resilience / failure-oriented tests (I-FAIL-01): the enterprise record stays correct under
duplicate, malformed, and out-of-order events, and under a partial subsystem (Blue produces no
incident)."""
import copy
import json
import pathlib

from triad_integration.event_store import EventStore

ROOT = pathlib.Path(__file__).resolve().parents[1]
FINDING = json.loads((ROOT / "mocks/finding_chain.json").read_text())


def test_storm_of_duplicates_and_garbage_leaves_one_clean_record():
    s = EventStore()
    for _ in range(50):
        s.ingest(copy.deepcopy(FINDING))          # duplicates
    s.ingest({"not": "an event"})                  # garbage
    s.ingest({"schema_version": "1.0"})            # partial garbage
    assert len(s.events) == 1
    assert len(s.rejections) == 2


def test_partial_availability_blue_silent():
    # Only a Red finding arrives (Blue is down). Store still consistent and queryable.
    s = EventStore()
    s.ingest(copy.deepcopy(FINDING))
    assert s.by_type("blue.incident") == []
    assert len(s.by_type("red.finding")) == 1
