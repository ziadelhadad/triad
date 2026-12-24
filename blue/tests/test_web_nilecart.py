"""Web-access parsing + the NileCart web-exploitation detector (T1190)."""
import time

from blue.app.triad_blue.detect import Detector
from blue.app.triad_blue.parsers import parse_web_access


def _rec(path, note, status=200, query="", ip="10.50.9.9", run="EXR-20261224-DEMO"):
    return {"ts": time.time(), "source_type": "web", "host": "nilecart", "src_ip": ip,
            "method": "POST", "path": path, "query": query, "status": status,
            "ua": "triad-red/1.0", "note": note, "exercise_run_id": run}


def test_parse_classifies_attack_actions():
    assert parse_web_access(_rec("/api/reviews", "xss_reflected")).action == "xss_attempt"
    assert parse_web_access(_rec("/api/login", "login_ok sqli_bypass")).action == "sqli_attempt"
    assert parse_web_access(_rec("/api/orders/ORD-1001", "bola_cross_tenant")).action == "bola_attempt"
    assert parse_web_access(_rec("/api/checkout", "neg_qty_checkout")).action == "logic_abuse"
    e = parse_web_access(_rec("/api/checkout", "checkout_ok"))
    assert e.action == "request" and e.source_type == "web"


def test_parse_preserves_run_id_and_outcome():
    e = parse_web_access(_rec("/api/login", "login_fail", status=401))
    assert e.exercise_run_id == "EXR-20261224-DEMO"
    assert e.outcome == "failure"


def test_detector_flags_multiclass_chain_critical():
    events = [parse_web_access(r) for r in [
        _rec("/api/reviews", "xss_reflected"),
        _rec("/api/login", "login_ok sqli_bypass"),
        _rec("/api/checkout", "neg_qty_checkout"),
    ]]
    alerts = [a for a in Detector().detect(events) if a.rule_id == "RULE-WEBATTACK-01"]
    assert len(alerts) == 1
    a = alerts[0]
    assert a.severity == "critical" and a.technique_id == "T1190"
    assert "EXR-20261224-DEMO" in a.explanation["summary"]
    assert len(a.explanation["evidence"]) == 3


def test_detector_silent_on_benign_traffic():
    events = [parse_web_access(_rec("/api/checkout", "checkout_ok")),
              parse_web_access(_rec("/health", ""))]
    assert [a for a in Detector().detect(events) if a.rule_id == "RULE-WEBATTACK-01"] == []
