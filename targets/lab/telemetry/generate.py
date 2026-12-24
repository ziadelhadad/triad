"""Lab telemetry generator (CNC 411 §2.4, B-SIM-01): emits three multi-stage attack scenarios as
real vendor-format logs, labeled by exercise_run_id, so the Blue pipeline has reproducible
non-web telemetry without EVE-NG (ADR-0001). Each record is one of the formats the Blue parsers
accept (FortiGate / Cisco ASA / Windows EventID / Linux auth / auditd / Suricata EVE).

Scenarios (proposal §4.2):
  S1 network: ARP cache poisoning (T1557.002) -> DNS tunnelling exfiltration (T1071.004)
  S2 Windows/AD: password spraying (T1110.003) -> Kerberoasting (T1558.003) -> privileged logon
  S3 Linux: SSH brute force -> sudo misconfig abuse (T1548.003) -> cron persistence (T1053.003)

Run as a container entrypoint (writes JSONL to stdout) or import generate_all() in tests.
"""
from __future__ import annotations

import json
import secrets
import sys


def _rec(source: str, payload) -> dict:
    """A transport envelope: source names which Blue parser consumes `data`."""
    return {"source": source, "data": payload}


def s1_network(run: str, attacker="10.50.66.20", victim="10.50.30.9") -> list[dict]:
    out = [_rec("suricata", {"event_type": "anomaly", "anomaly": {"event": "arp_mac_conflict"},
                             "src_ip": attacker, "dst_ip": victim, "ts": None})
           for _ in range(4)]
    # DNS tunnelling: long high-entropy labels to an exfil domain.
    for _ in range(14):
        label = secrets.token_hex(16)
        out.append(_rec("suricata", {"event_type": "dns",
                                     "dns": {"rrname": f"{label}.exfil.example"},
                                     "src_ip": victim, "ts": None}))
    # Perimeter saw the egress attempts (FortiGate denies).
    for _ in range(3):
        out.append(_rec("fortigate",
                        f'date=2026-12-24 time=19:00:00 devname=FG srcip={victim} '
                        f'dstip=203.0.113.9 dstport=53 action=deny'))
    return out


def s2_windows_ad(run: str, attacker="10.50.66.21") -> list[dict]:
    out = []
    # Password spraying: one source, many distinct users, failures (4625).
    for i in range(10):
        out.append(_rec("windows", {"EventID": "4625", "TargetUserName": f"user{i}",
                                    "IpAddress": attacker, "Computer": "DC01"}))
    # Kerberoasting: burst of RC4 TGS requests (4769).
    for _ in range(8):
        out.append(_rec("windows", {"EventID": "4769", "TargetUserName": "svc_sql",
                                    "ServiceName": "MSSQLSvc", "TicketEncryptionType": "0x17",
                                    "Computer": "DC01"}))
    # Privileged logon on a server (4624).
    out.append(_rec("windows", {"EventID": "4624", "TargetUserName": "svc_sql",
                                "IpAddress": attacker, "Computer": "SQL01"}))
    return out


def s3_linux(run: str, attacker="10.50.66.22", host="pay-srv") -> list[dict]:
    out = []
    # SSH brute force.
    for _ in range(14):
        out.append(_rec("linux_auth",
                        f"Dec 24 19:05:51 {host} sshd[2211]: Failed password for root "
                        f"from {attacker} port 5331 ssh2"))
    out.append(_rec("linux_auth",
                    f"Dec 24 19:06:10 {host} sshd[2211]: Accepted password for deploy "
                    f"from {attacker} port 5332 ssh2"))
    # sudo misconfiguration abuse (auditd).
    out.append(_rec("auditd",
                    'type=USER_CMD msg=audit(1766600000.0:42): cwd="/home/deploy" '
                    'cmd=2F62696E2F6261736820 terminal=pts/0 res=success auid=1001 uid=0'))
    # cron persistence (auditd).
    out.append(_rec("auditd",
                    'type=SYSCALL msg=audit(1766600001.0:43): exe="/usr/bin/crontab" '
                    'key="persistence" success=yes auid=1001'))
    return out


def generate_all(run: str | None = None) -> dict:
    run = run or f"EXR-20261224-{secrets.token_hex(2).upper()}"
    return {"exercise_run_id": run,
            "S1_network": s1_network(run),
            "S2_windows_ad": s2_windows_ad(run),
            "S3_linux": s3_linux(run)}


def main(argv: list[str]) -> int:
    run = argv[0] if argv else None
    data = generate_all(run)
    for scenario, recs in data.items():
        if scenario == "exercise_run_id":
            continue
        for r in recs:
            print(json.dumps({"exercise_run_id": data["exercise_run_id"],
                              "scenario": scenario, **r}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
