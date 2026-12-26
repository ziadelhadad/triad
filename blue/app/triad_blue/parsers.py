"""Vendor/OS log parsers -> unified Event (B-TEL-01..05).

These parse the *real* log formats each vendor emits, so pointing the pipeline at a genuine
FortiGate/Cisco or a Windows host is a config change, not a rewrite (see ADR-0001). Only a
representative, high-signal subset of fields is parsed — the artifacts that matter for the
attacks we detect (B-ARC-01).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from .schema import Event


def _now_from(epoch: str | None) -> datetime:
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc)
    except (TypeError, ValueError):
        return datetime.now(timezone.utc)


def parse_fortigate(line: str) -> Event:
    """FortiGate key=value traffic/event log, e.g.:
    date=2026-12-18 time=13:05:51 devname=FG srcip=10.50.66.6 dstip=10.50.20.10 dstport=3000 action=deny ..."""
    d = {k: (q or u) for k, q, u in re.findall(r'(\w+)=(?:"([^"]*)"|(\S+))', line)}
    return Event(
        ts=datetime.now(timezone.utc), source_type="fortigate", category="firewall",
        action=d.get("action", "unknown"), src_ip=d.get("srcip"), dst_ip=d.get("dstip"),
        dst_port=int(d["dstport"]) if d.get("dstport", "").isdigit() else None,
        outcome="deny" if d.get("action") == "deny" else "accept", raw=d,
    )


def parse_cisco_asa(line: str) -> Event:
    """Cisco ASA syslog, e.g.:
    %ASA-4-106023: Deny tcp src outside:10.50.66.6/5331 dst inside:10.50.20.10/3000 ..."""
    m = re.search(r'%ASA-\d-(\d+):\s+(Deny|Built|Teardown)?\s*\w*\s*src \S+:(\d+\.\d+\.\d+\.\d+)\S*\s+dst \S+:(\d+\.\d+\.\d+\.\d+)/(\d+)', line)
    if not m:
        return Event(ts=datetime.now(timezone.utc), source_type="cisco_asa", category="firewall",
                     action="unknown", raw={"line": line})
    code, verb, src, dst, port = m.groups()
    return Event(ts=datetime.now(timezone.utc), source_type="cisco_asa", category="firewall",
                 action=(verb or "unknown").lower(), src_ip=src, dst_ip=dst, dst_port=int(port),
                 outcome="deny" if verb == "Deny" else "accept", raw={"asa_code": code})


WIN_ACTION = {
    "4624": ("auth", "login_success", "success"),
    "4625": ("auth", "login_failure", "failure"),
    "4769": ("auth", "kerberos_tgs", "success"),   # Kerberoasting signal
    "4768": ("auth", "kerberos_tgt", "success"),
    "4720": ("auth", "account_created", "success"),
}


def parse_windows(evt: dict) -> Event:
    """Windows Security event as a dict (as produced from EVTX/XML). Key field: EventID."""
    eid = str(evt.get("EventID"))
    category, action, outcome = WIN_ACTION.get(eid, ("process", "event", None))
    return Event(
        ts=_now_from(evt.get("TimeCreatedEpoch")), source_type="windows", category=category,
        action=action, outcome=outcome, user=evt.get("TargetUserName") or evt.get("SubjectUserName"),
        host=evt.get("Computer"), src_ip=evt.get("IpAddress"),
        raw={"EventID": eid, "ServiceName": evt.get("ServiceName"),
             "TicketEncryptionType": evt.get("TicketEncryptionType")},
    )


def parse_linux_auth(line: str) -> Event:
    """Linux /var/log/auth.log, e.g.:
    Dec 18 13:05:51 pay-srv sshd[2211]: Failed password for root from 10.50.66.6 port 5331 ssh2"""
    host = (line.split()[3] if len(line.split()) > 3 else None)
    m_fail = re.search(r'Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)', line)
    m_ok = re.search(r'Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)', line)
    m_sudo = re.search(r'sudo:.*USER=(\S+).*COMMAND=(.+)$', line)
    if m_fail:
        u, ip = m_fail.groups()
        return Event(ts=datetime.now(timezone.utc), source_type="linux", category="auth",
                     action="login_failure", outcome="failure", user=u, src_ip=ip, host=host, raw={})
    if m_ok:
        u, ip = m_ok.groups()
        return Event(ts=datetime.now(timezone.utc), source_type="linux", category="auth",
                     action="login_success", outcome="success", user=u, src_ip=ip, host=host, raw={})
    if m_sudo:
        u, cmd = m_sudo.groups()
        return Event(ts=datetime.now(timezone.utc), source_type="linux", category="process",
                     action="sudo", outcome="success", user=u, host=host, raw={"command": cmd})
    return Event(ts=datetime.now(timezone.utc), source_type="linux", category="auth",
                 action="other", host=host, raw={"line": line})


def _status_code(value) -> int:
    """HTTP status as a number. A malformed value counts as a server error, so one broken log line is
    recorded as a failed request and never stops the pipeline or passes as a success."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return 500


def parse_web_access(rec: dict) -> Event:
    """NileCart (or any JSON web access log) record, e.g. the line NileCart writes to stdout:
    {"ts":..,"source_type":"web","host":"nilecart","src_ip":"10.10.0.9","method":"POST",
     "path":"/api/reviews","query":"","status":200,"ua":"triad-red/1.0","note":"xss_reflected"}
    Detection keys off path/query/note; no payload is trusted blindly."""
    path = str(rec.get("path", ""))
    query = str(rec.get("query", ""))
    note = str(rec.get("note", ""))
    blob = f"{path}?{query}".lower()
    action = "request"
    if "<script" in blob or "onerror=" in blob or "xss" in note or "unsafe_output" in note:
        action = "xss_attempt"
    elif "' or '1'='1" in blob or "or 1=1" in blob or "sqli" in note:
        action = "sqli_attempt"
    elif "bola" in note or "cross_tenant" in note:
        action = "bola_attempt"
    elif "neg_qty" in note or "qty=-" in blob:
        action = "logic_abuse"
    elif "promptinject" in note or "internal_token_accepted" in note:
        action = "llm_injection"
    elif "ssrf" in note:
        action = "ssrf_attempt"
    elif "privesc" in note or "admin_access" in note:
        action = "privesc_attempt"
    elif "workflow_bypass" in note:
        action = "workflow_bypass"
    return Event(
        ts=_now_from(str(rec["ts"]) if "ts" in rec else None),
        source_type="web", category="web", action=action,
        src_ip=rec.get("src_ip"), host=rec.get("host"),
        user=rec.get("user"),
        outcome="success" if _status_code(rec.get("status", 0)) < 400 else "failure",
        exercise_run_id=rec.get("exercise_run_id") or None,
        raw={"method": rec.get("method"), "path": path, "query": query,
             "status": rec.get("status"), "note": note, "ua": rec.get("ua")},
    )


def parse_suricata(rec: dict) -> Event:
    """Suricata/Zeek EVE-JSON network record (network metadata — ARP, DNS), e.g.:
    {"event_type":"anomaly","anomaly":{"event":"arp_mac_conflict"},"src_ip":"10.50.30.9"} or
    {"event_type":"dns","dns":{"rrname":"<long-label>.exfil.example"},"src_ip":"10.50.30.9"}"""
    et = rec.get("event_type")
    if et == "dns":
        q = str(rec.get("dns", {}).get("rrname", rec.get("qname", "")))
        return Event(ts=_now_from(rec.get("ts")), source_type="suricata", category="dns",
                     action="query", src_ip=rec.get("src_ip"), raw={"qname": q})
    if et in {"anomaly", "arp"} and ("arp" in str(rec).lower()):
        return Event(ts=_now_from(rec.get("ts")), source_type="suricata", category="network",
                     action="arp_conflict", src_ip=rec.get("src_ip"), dst_ip=rec.get("dst_ip"),
                     raw={"detail": rec.get("anomaly", rec)})
    return Event(ts=_now_from(rec.get("ts")), source_type="suricata", category="network",
                 action="other", src_ip=rec.get("src_ip"), raw={"rec": rec})


def parse_auditd(line: str) -> Event:
    """Linux auditd line for privilege abuse / persistence, e.g.:
    type=USER_CMD ... cwd="/root" cmd=... terminal=? res=success  (sudo misconfig abuse) or
    type=SYSCALL ... exe="/usr/bin/crontab" key="persistence"      (cron persistence)"""
    host = None
    if "crontab" in line or 'key="persistence"' in line or "cron" in line.lower():
        return Event(ts=datetime.now(timezone.utc), source_type="linux", category="process",
                     action="cron_install", outcome="success", host=host,
                     raw={"detail": "crontab/cron persistence", "line": line[:200]})
    if "USER_CMD" in line or "sudo" in line.lower():
        m = re.search(r'\bauid=(\S+)|\buid=(\S+)', line)
        return Event(ts=datetime.now(timezone.utc), source_type="linux", category="process",
                     action="sudo", outcome="success", host=host,
                     raw={"detail": "sudo/privilege command", "line": line[:200]})
    return Event(ts=datetime.now(timezone.utc), source_type="linux", category="process",
                 action="auditd_other", raw={"line": line[:200]})
