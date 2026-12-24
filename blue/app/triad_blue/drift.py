"""Concept-drift experiment (B-EVAL-04) and evasion-variant generator.

After the detector is validated on known scenarios, we introduce *modified* variants the rules were
not tuned for — a low-and-slow password spray under the volume threshold, a Kerberoast using AES
(not RC4) tickets, a DNS-tunnel with padded low-entropy labels. The requirement is NOT that we catch
everything, but that the system **flags low-confidence or fails safe** (no disruptive auto-containment)
rather than silently misclassifying, and that we can explain the blind spot with our own metrics.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timezone

from .detect import Detector
from .schema import Event


def _e(**kw):
    kw.setdefault("ts", datetime.now(timezone.utc))
    return Event(**kw)


def evasive_password_spray(rng: random.Random) -> list[Event]:
    """Low-and-slow: only 4 distinct users (rule needs >=5) — evades the signature threshold."""
    src = f"10.50.66.{rng.randint(2, 50)}"
    return [_e(source_type="windows", category="auth", action="login_failure", outcome="failure",
               src_ip=src, user=f"user{i}") for i in range(4)]


def evasive_kerberoast(rng: random.Random) -> list[Event]:
    """AES tickets instead of RC4 (0x12, not 0x17) — the RC4 signature does not fire."""
    return [_e(source_type="windows", category="auth", action="kerberos_tgs", user="svc_sql",
               raw={"ServiceName": "MSSQLSvc", "TicketEncryptionType": "0x12"})
            for _ in range(6)]


def evasive_dns_tunnel(rng: random.Random) -> list[Event]:
    """Padded, dictionary-ish labels to lower per-label entropy below the anomaly threshold."""
    words = ["update", "sync", "cache", "node", "data", "api"]
    return [_e(source_type="linux", category="dns", action="query", src_ip="10.50.66.9",
               raw={"qname": f"{rng.choice(words)}{rng.randint(1,99)}.cdn.example"})
            for _ in range(15)]


EVASIONS = {
    "password_spray_slow": (evasive_password_spray, "T1110.003"),
    "kerberoast_aes": (evasive_kerberoast, "T1558.003"),
    "dns_tunnel_padded": (evasive_dns_tunnel, "T1071.004"),
}


@dataclass
class DriftResult:
    variant: str
    technique_id: str
    detected: bool
    max_confidence: float
    fail_safe: bool            # True if undetected -> no auto-containment would fire
    blind_spot: str


def run_drift(variant: str, *, seed: int = 99) -> DriftResult:
    rng = random.Random(seed)
    gen, technique = EVASIONS[variant]
    alerts = Detector().detect(gen(rng))
    hit = [a for a in alerts if a.technique_id == technique]
    detected = bool(hit)
    conf = max((a.confidence for a in hit), default=0.0)
    blind = {
        "password_spray_slow": "signature requires >=5 distinct users; 4 slips under it",
        "kerberoast_aes": "signature keys on RC4 (0x17); AES tickets (0x12) are not flagged",
        "dns_tunnel_padded": "entropy anomaly needs mean >=3.5 bits; padded dictionary labels stay below",
    }[variant]
    # Fail-safe: an undetected attack produces no alert, so NO auto-containment fires (safe default),
    # and a low-confidence detection routes to human approval rather than auto-blocking.
    fail_safe = (not detected) or conf < 0.7
    return DriftResult(variant, technique, detected, round(conf, 2), fail_safe, blind)
