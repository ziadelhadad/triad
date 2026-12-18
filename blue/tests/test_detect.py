from datetime import datetime, timezone

from blue.app.triad_blue.detect import Detector
from blue.app.triad_blue.schema import Event


def _e(**kw):
    kw.setdefault("ts", datetime.now(timezone.utc))
    return Event(**kw)


def test_password_spray_detected_with_explanation():
    evs = [_e(source_type="windows", category="auth", action="login_failure", outcome="failure",
              src_ip="10.50.66.6", user=f"user{i}") for i in range(7)]
    alerts = Detector().detect(evs)
    spray = [a for a in alerts if a.rule_id == "RULE-PWSPRAY-01"]
    assert spray
    a = spray[0]
    assert a.technique_id == "T1110.003"
    assert a.explanation["evidence"] and a.explanation["top_features"]
    assert 0 < a.confidence <= 1


def test_single_user_failures_not_flagged_as_spray():
    evs = [_e(source_type="windows", category="auth", action="login_failure", outcome="failure",
              src_ip="10.50.66.6", user="bob") for _ in range(10)]
    assert not [a for a in Detector().detect(evs) if a.rule_id == "RULE-PWSPRAY-01"]


def test_kerberoasting_rc4_burst():
    evs = [_e(source_type="windows", category="auth", action="kerberos_tgs", user="svc_sql",
              raw={"ServiceName": "MSSQLSvc", "TicketEncryptionType": "0x17"}) for _ in range(6)]
    alerts = [a for a in Detector().detect(evs) if a.technique_id == "T1558.003"]
    assert alerts and alerts[0].severity == "high"


def test_dns_tunnel_entropy_anomaly():
    import secrets
    evs = [_e(source_type="linux", category="dns", action="query", src_ip="10.50.20.20",
              raw={"qname": f"{secrets.token_urlsafe(24).replace("_","a").replace("-","b")}.exfil.example"}) for _ in range(15)]
    alerts = [a for a in Detector().detect(evs) if a.technique_id == "T1071.004"]
    assert alerts
    # Normal low-entropy domains should not trigger.
    normal = [_e(source_type="linux", category="dns", action="query", src_ip="10.50.20.21",
                 raw={"qname": "www.google.com"}) for _ in range(15)]
    assert not [a for a in Detector().detect(normal) if a.technique_id == "T1071.004"]
