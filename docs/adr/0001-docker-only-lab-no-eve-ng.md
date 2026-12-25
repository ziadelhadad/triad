# ADR-0001 — Docker-only lab; EVE-NG not used

- Status: Accepted (2026-12-18)
- Requirements: X-07, X-08, B-TEL-01..05, B-SIM-01, B-SAFE-01

## Context
Dr. Hataba's notice (posted 2026-12-14) states, verbatim:

> EVE-NG may be used only as the underlying network and victim-endpoint lab for CNC 411
> (FortiGate/Cisco appliances and Windows AD/Linux VMs) — all Red Team, Blue Team AI/SOAR, GRC
> services, and application/LLM targets must run reproducibly via docker-compose.yml. Attempting to
> cut corners by stuffing the entire capstone into EVE-NG or skipping required microservices will
> result in severe grade penalties. You are strictly required to implement every specification in
> the SRS and submit all deliverables exactly as defined in the rubric.

We read this as: EVE-NG *may* be used for the CNC 411 lab but is **not required**, while everything
else **must** run from `docker-compose.yml`. The SRS/handout itself never mentions EVE-NG; it
requires each project to ship `Dockerfile/docker-compose.yml`, says all attack simulations "must run
strictly within isolated virtual networks or Dockerized lab environments," names log sources as
"Fortinet, Cisco, **or open-source firewalls/IDS**," and uses the words "**simulate** realistic
attacks" and "Multi-Platform Attack **Simulation**." So a fully Dockerized, simulated lab is
explicitly within scope — provided we still implement every SRS spec and skip no microservice.

The team works on personal laptops with no hosted workstation and has roughly one week. We decided
not to use EVE-NG at all and to meet every CNC 411 need in Docker (final team decision, 2026-12-24).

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

## Update (2026-12-25): as built
- FortiGate, Cisco and Windows telemetry comes from format-accurate generators
  (`targets/lab/telemetry/generate.py`). There is no emulated device API.
- SOAR adapters produce the vendor command but do not send it. Using real devices would still need
  credentials and a client for each vendor.
