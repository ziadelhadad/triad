# ADR-0001 — Docker-only lab; EVE-NG not used

- Status: Accepted (2026-12-18)
- Requirements: X-07, X-08, B-TEL-01..05, B-SIM-01, B-SAFE-01

## Context
Dr. Hataba's notice allows EVE-NG *only* as the CNC 411 network/victim-endpoint lab, and requires
every Red, Blue AI/SOAR, GRC service and application/LLM target to run reproducibly from
`docker-compose.yml`. The team works on personal laptops with no hosted workstation and has
roughly one week. We decided not to use EVE-NG at all.

CNC 411 still requires telemetry from Fortinet/Cisco perimeter devices and Windows/AD and Linux
endpoints, and SOAR containment across vendors (30% of its rubric).

## Decision
Everything runs from `docker-compose.yml`:

| Need | How it is met in Docker |
|---|---|
| Linux endpoints | Real Linux containers producing auth.log, syslog and auditd-style events |
| Active Directory | Samba AD DC container (`nilecart.local`) — real Kerberos, so Kerberoasting (T1558.003) and password spraying (T1110.003) generate genuine logs |
| Windows event logs | Parser for Windows Security events (4624/4625/4769/4720…); fed by replayed public EVTX attack samples and generated events. Optional: one VirtualBox Windows VM for a live demo |
| FortiGate / Cisco | Firewall emulator container that emits FortiGate- and Cisco ASA-format logs and exposes a FortiOS-style REST API and a Cisco-style CLI; SOAR adapters are real clients of those interfaces |
| Real enforcement | nftables / Suricata container on the lab network (handout: "or open-source firewalls/IDS") |

## Consequences
- One command brings up the whole capstone; CI can test it.
- Vendor appliances are **emulated**. The CNC 411 report states this openly and explains that the
  adapters target the documented FortiOS REST and Cisco CLI interfaces, so pointing them at real
  devices is a configuration change, not a rewrite.
- Laptop RAM is the constraint: compose profiles (`llm`, `lab`) let members run subsets.
