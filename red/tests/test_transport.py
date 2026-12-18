import pytest

from red.app.triad_red.allowlist import Allowlist, TargetNotAllowed
from red.app.triad_red.transport import RequestBudgetExceeded, Transport


def test_offlimits_request_blocked_before_send():
    t = Transport(Allowlist.from_env("127.0.0.1"), "EXR-20261218-TEST")
    with pytest.raises(TargetNotAllowed):
        t.request("GET", "http://evil.example.com/")
    assert t.requests_made == 0  # never counted, never sent


def test_budget_enforced():
    class DummyClient:
        def request(self, *a, **k):
            class R: status_code = 200
            return R()
    t = Transport(Allowlist.from_env("127.0.0.1"), "EXR-20261218-TEST", max_requests=2)
    c = DummyClient()
    t.request("GET", "http://127.0.0.1/", client=c)
    t.request("GET", "http://127.0.0.1/", client=c)
    with pytest.raises(RequestBudgetExceeded):
        t.request("GET", "http://127.0.0.1/", client=c)


def test_exercise_header_tagged():
    captured = {}

    class DummyClient:
        def request(self, method, url, headers=None, **k):
            captured.update(headers or {})
            class R: status_code = 200
            return R()
    t = Transport(Allowlist.from_env("127.0.0.1"), "EXR-20261218-A7K2")
    t.request("GET", "http://127.0.0.1/", client=DummyClient())
    assert captured["X-Exercise-Run-ID"] == "EXR-20261218-A7K2"
