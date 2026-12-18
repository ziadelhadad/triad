"""Balanced synthetic labeled dataset (B-ARC-04, B-EVAL-01): benign baseline vs malicious
multi-stage activity, deterministic by seed so the confusion matrix is reproducible. Each sample
is a window of events scored by the Detector; label 1 = contains a real attack, 0 = benign.
"""
from __future__ import annotations

import random
from datetime import datetime, timezone

from .detect import Detector
from .schema import Event


def _e(**kw):
    kw.setdefault("ts", datetime.now(timezone.utc))
    return Event(**kw)


def _benign_window(rng: random.Random) -> list[Event]:
    evs = []
    users = ["alice", "bob", "carol", "dave"]
    for _ in range(rng.randint(3, 8)):
        u = rng.choice(users)
        evs.append(_e(source_type="windows", category="auth",
                      action="login_success", outcome="success",
                      src_ip=f"10.50.30.{rng.randint(2, 20)}", user=u))
    for _ in range(rng.randint(5, 12)):
        evs.append(_e(source_type="linux", category="dns", action="query",
                      src_ip="10.50.30.9", raw={"qname": rng.choice(
                          ["www.google.com", "api.nilecart.local", "update.ubuntu.com"])}))
    # a stray failed login is normal
    if rng.random() < 0.5:
        evs.append(_e(source_type="linux", category="auth", action="login_failure",
                      outcome="failure", src_ip="10.50.30.5", user="bob"))
    return evs


def _malicious_window(rng: random.Random) -> list[Event]:
    kind = rng.choice(["spray", "kerberoast", "ssh_brute", "dns_tunnel"])
    src = f"10.50.66.{rng.randint(2, 50)}"
    if kind == "spray":
        return [_e(source_type="windows", category="auth", action="login_failure",
                   outcome="failure", src_ip=src, user=f"user{i}") for i in range(rng.randint(6, 15))]
    if kind == "kerberoast":
        return [_e(source_type="windows", category="auth", action="kerberos_tgs", user="svc_sql",
                   raw={"ServiceName": "MSSQLSvc", "TicketEncryptionType": "0x17"})
                for _ in range(rng.randint(6, 12))]
    if kind == "ssh_brute":
        return [_e(source_type="linux", category="auth", action="login_failure", outcome="failure",
                   src_ip=src, user="root") for _ in range(rng.randint(8, 20))]
    import secrets
    return [_e(source_type="linux", category="dns", action="query", src_ip=src,
               raw={"qname": secrets.token_urlsafe(24).replace("_", "a").replace("-", "b") + ".exfil.example"})
            for _ in range(rng.randint(12, 25))]


def generate(n: int = 200, *, seed: int = 1337, malicious_ratio: float = 0.5
             ) -> tuple[list[list[Event]], list[int]]:
    rng = random.Random(seed)
    windows, labels = [], []
    for _ in range(n):
        if rng.random() < malicious_ratio:
            windows.append(_malicious_window(rng)); labels.append(1)
        else:
            windows.append(_benign_window(rng)); labels.append(0)
    return windows, labels


def score_windows(windows: list[list[Event]]) -> list[float]:
    """A window's anomaly score = max alert confidence (0 if no alert fired)."""
    det = Detector()
    out = []
    for w in windows:
        alerts = det.detect(w)
        out.append(max((a.confidence for a in alerts), default=0.0))
    return out
