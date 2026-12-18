"""Unified telemetry schema (B-TEL-06). Heterogeneous logs (FortiGate, Cisco ASA, Windows
Security events, Linux auth/auditd) are normalised into one event so detection and correlation
never care about the source vendor or OS."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Event:
    ts: datetime
    source_type: str          # fortigate | cisco_asa | windows | linux | suricata
    category: str             # auth | network | process | dns | firewall
    action: str               # accept | deny | login_success | login_failure | kerberos_tgs | ...
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    user: str | None = None
    host: str | None = None
    outcome: str | None = None  # success | failure
    raw: dict = field(default_factory=dict)
    # Enrichment added at ingest from the GRC asset profile (B-INT-01).
    asset_id: str | None = None
    criticality_tier: int | None = None
    exercise_run_id: str | None = None   # from X-Exercise-Run-ID tag correlation (B-INT-02)
