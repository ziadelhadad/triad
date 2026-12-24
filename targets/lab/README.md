# Docker lab (CNC 411) — no EVE-NG

Provides the non-web telemetry for the Blue scenarios. Everything is on the isolated `targets`
network (ADR-0001: Docker replaces EVE-NG).

## Primary: telemetry generator (reproducible, format-accurate)
`lab-telemetry` emits the three multi-stage scenarios as **real vendor-format logs** labeled by
`exercise_run_id`, so the Blue pipeline has deterministic ground-truth telemetry on any machine:

| Scenario | Stages (MITRE) | Formats emitted |
|---|---|---|
| S1 network | ARP poisoning T1557.002 → DNS tunnel T1071.004 | Suricata EVE, FortiGate |
| S2 Windows/AD | password spray T1110.003 → Kerberoast T1558.003 → priv logon | Windows 4625/4769/4624 |
| S3 Linux | SSH brute force → sudo abuse T1548.003 → cron persistence T1053.003 | Linux auth.log, auditd |

```bash
docker compose --profile lab run --rm lab-telemetry EXR-20261224-LAB \
  | python -m triad_blue.replay    # or pipe into the Blue pipeline
```

## Optional: live hosts (best-effort, lab profile only)
`samba-ad` (Samba Active Directory DC) and `linux-host` are included under the `lab` profile for teams
who want telemetry from live services. They are **not required** for the demo — the generator above
produces the same byte-format logs the Blue parsers consume, so `docker compose up` never depends on
these heavier images. The "firewall" (FortiGate/Cisco) is simulated by the generator's perimeter logs.
