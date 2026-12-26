from blue.app.triad_blue.parsers import (parse_cisco_asa, parse_fortigate,
                                          parse_linux_auth, parse_windows)


def test_fortigate_kv():
    e = parse_fortigate('date=2026-12-18 time=13:05:51 devname="FG" srcip=10.50.66.6 dstip=10.50.20.10 dstport=3000 action=deny')
    assert e.source_type == "fortigate" and e.src_ip == "10.50.66.6"
    assert e.dst_port == 3000 and e.outcome == "deny"


def test_cisco_asa_deny():
    e = parse_cisco_asa("%ASA-4-106023: Deny tcp src outside:10.50.66.6/5331 dst inside:10.50.20.10/3000 by access-group")
    assert e.src_ip == "10.50.66.6" and e.dst_ip == "10.50.20.10" and e.dst_port == 3000
    assert e.outcome == "deny"


def test_windows_kerberos_tgs():
    e = parse_windows({"EventID": "4769", "TargetUserName": "svc_sql", "ServiceName": "MSSQLSvc",
                       "TicketEncryptionType": "0x17", "Computer": "DC01"})
    assert e.action == "kerberos_tgs" and e.user == "svc_sql"
    assert e.raw["TicketEncryptionType"] == "0x17"


def test_windows_failed_login():
    e = parse_windows({"EventID": "4625", "TargetUserName": "admin", "IpAddress": "10.50.66.6"})
    assert e.action == "login_failure" and e.outcome == "failure"


def test_linux_failed_and_sudo():
    f = parse_linux_auth("Dec 18 13:05:51 pay-srv sshd[2211]: Failed password for root from 10.50.66.6 port 5331 ssh2")
    assert f.action == "login_failure" and f.user == "root" and f.src_ip == "10.50.66.6"
    s = parse_linux_auth("Dec 18 13:06:01 pay-srv sudo:   bob : TTY=pts/0 ; USER=root ; COMMAND=/bin/bash")
    assert s.action == "sudo" and s.user == "root"


def test_web_record_with_broken_status_does_not_stop_the_pipeline():
    from triad_blue.parsers import parse_web_access
    for bad in ("not-a-number", None, {}):
        e = parse_web_access({"path": "/api/login", "status": bad, "note": "sqli_bypass"})
        assert e.outcome == "failure" and e.action == "sqli_attempt"
