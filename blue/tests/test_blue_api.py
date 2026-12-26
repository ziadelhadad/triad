"""The Blue HTTP service: detection, triage and the approval gate, including GRC being down."""
import httpx
import pytest
from fastapi.testclient import TestClient

from blue.app import main

client = TestClient(main.app)
REQ = {"action": "block_ip", "target": "10.10.0.9", "vendor": "fortigate", "target_asset": "AST-MOBILE-API"}
OPEN = {"criticality_tier": 3, "protected_from_auto_containment": False}


@pytest.fixture
def grc(monkeypatch):
    def set_reply(reply):
        def get(url, **_):
            if isinstance(reply, Exception):
                raise reply
            return httpx.Response(reply[0], json=reply[1], request=httpx.Request("GET", url))
        monkeypatch.setattr(main.httpx, "get", get)
    return set_reply


def test_detect_then_triage():
    lines = [f"Dec 18 13:00:{i:02d} pay-srv sshd[2211]: Failed password for root from 10.50.66.22 port 4 ssh2"
             for i in range(10)]
    alerts = client.post("/api/v1/detect", json={"source": "linux_auth", "records": lines}).json()["alerts"]
    assert alerts[0]["rule_id"] == "RULE-SSH-BRUTE-01" and alerts[0]["explanation"]["evidence"]
    assert client.post("/api/v1/triage", json=alerts[0]).json()["priority"] in {"P1", "P2", "P3"}


def test_wrong_record_shape_is_refused():
    assert client.post("/api/v1/detect", json={"source": "web", "records": ["text"]}).status_code == 422


def test_containment_follows_the_grc_profile(grc):
    grc((200, OPEN))
    r = client.post("/api/v1/containment/execute", json=REQ).json()
    assert r["status"] == "executed" and r["simulated"] and r["asset_profile"] == "current"
    grc((200, {**OPEN, "protected_from_auto_containment": True}))
    assert client.post("/api/v1/containment/execute", json=REQ).json()["status"] == "pending_approval"
    r = client.post("/api/v1/containment/execute", json={**REQ, "approved_by": "Habiba"}).json()
    assert r["status"] == "executed" and r["approved_by"] == "Habiba"


@pytest.mark.parametrize("reply", [httpx.ConnectError("down"), (503, {})])
def test_grc_down_means_a_person_must_decide(grc, reply):
    grc(reply)
    r = client.post("/api/v1/containment/execute", json={**REQ, "approved_by": "  "}).json()
    assert r["status"] == "pending_approval" and r["asset_profile"] == "unavailable"


def test_unknown_asset_is_404(grc):
    grc((404, {"detail": "unknown asset_id"}))
    assert client.post("/api/v1/containment/execute", json=REQ).status_code == 404
