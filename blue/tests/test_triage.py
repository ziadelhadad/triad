from triad_blue.detect import Alert
from triad_blue.triage import triage_alert

_CRIT = Alert("RULE-WEBATTACK-01", "T1190", "Web-app exploitation chain", "critical", 0.9,
              {"summary": "5 web attack classes", "evidence": []}, src_ip="10.0.0.9")


def test_offline_fallback_follows_severity():
    out = triage_alert(_CRIT)  # no key -> EchoLLM
    assert out["used_model"] is False
    assert out["priority"] == "P1" and out["floor"] == "P1"
    assert out["recommended_action"] and out["summary"]


class _Downgrader:
    """A model that tries to call a critical alert low-priority."""
    def complete(self, system, user):
        return '{"priority": "P4", "summary": "looks benign", "recommended_action": "ignore"}'


def test_model_cannot_downgrade_below_floor():
    out = triage_alert(_CRIT, llm=_Downgrader())
    assert out["priority"] == "P1"  # clamped up to the severity floor


class _GoodModel:
    def complete(self, system, user):
        return '{"priority": "P1", "summary": "active web exploitation", "recommended_action": "isolate host"}'


def test_model_summary_used_when_sane():
    out = triage_alert(_CRIT, llm=_GoodModel())
    assert out["used_model"] is True
    assert out["summary"] == "active web exploitation"
    assert out["priority"] == "P1"


def test_triage_maps_alert_to_mitre_attack():
    out = triage_alert(_CRIT)  # T1190
    assert out["mitre"]["technique_id"] == "T1190"


class _HttpRaiser:
    """A provider whose chat request is rejected with a 400 (the Groq case from the PC demo)."""
    def complete(self, system, user):
        import httpx
        req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
        resp = httpx.Response(400, request=req, text='{"error":{"message":"invalid_request"}}')
        raise httpx.HTTPStatusError("400", request=req, response=resp)


def test_triage_surfaces_http_error_reason_but_keeps_floor():
    out = triage_alert(_CRIT, llm=_HttpRaiser())
    assert out["used_model"] is False
    assert "HTTP 400" in out["reason"] and "invalid_request" in out["reason"]
    assert out["priority"] == "P1"  # severity floor still protects the incident
    assert out["mitre"]["tactic"] == "Initial Access"
    assert "Exploit" in out["mitre"]["technique"]
