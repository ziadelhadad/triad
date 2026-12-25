"""Hybrid detection engine (B-DET-01, B-ARC-03): deterministic rules for signatures with clear
semantics, plus a simple statistical anomaly detector for rate/volume behaviours. Every alert
carries an evidence-backed explanation (B-XAI-01/02) — confidence and explanation are separate
fields, and a bare score is never the whole story.

Detected techniques (B-ARC-09): Kerberoasting T1558.003, Password Spraying T1110.003,
Linux brute force / priv-esc T1110/T1548, session hijack, DNS tunnelling T1071.004.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .schema import Event


@dataclass
class Alert:
    rule_id: str
    technique_id: str
    title: str
    severity: str
    confidence: float
    explanation: dict           # {summary, evidence[], top_features?, rule_ids}
    src_ip: str | None = None
    user: str | None = None
    asset_id: str | None = None
    events: list = field(default_factory=list)

    def to_explanation(self) -> dict:
        return {**self.explanation, "rule_ids": [self.rule_id]}


def _expl(summary: str, evidence: list[dict], features: list[dict] | None = None) -> dict:
    out = {"summary": summary, "evidence": evidence}
    if features:
        out["top_features"] = features
    return out


class Detector:
    """Stateless over a window of events; call detect() on a batch."""

    def detect(self, events: list[Event]) -> list[Alert]:
        alerts: list[Alert] = []
        alerts += self._password_spray(events)
        alerts += self._kerberoast(events)
        alerts += self._linux_bruteforce(events)
        alerts += self._dns_tunnel(events)
        alerts += self._web_attack(events)
        alerts += self._arp_spoof(events)
        alerts += self._privesc_persistence(events)
        return alerts

    def _arp_spoof(self, events: list[Event]) -> list[Alert]:
        """ARP cache poisoning / MAC conflict (T1557.002) — the S1 network scenario's first stage."""
        arp = [e for e in events if e.category == "network" and e.action == "arp_conflict"]
        if not arp:
            return []
        src = next((e.src_ip for e in arp if e.src_ip), None)
        tunnel = any(e.category == "dns" and e.action == "query"
                     and len(str(e.raw.get("qname", "")).split(".")[0]) >= 20 for e in events)
        conf = 0.9 if tunnel else 0.75
        summary = (f"ARP MAC conflicts from {src}" +
                   (" followed by long-label DNS (likely MITM + exfil)" if tunnel else ""))
        return [Alert("RULE-ARPSPOOF-01", "T1557.002", "ARP cache poisoning", "high", conf,
                      _expl(summary, [{"source": "suricata", "detail": f"{len(arp)} ARP conflict events",
                                       "event_ref": "n/a"}],
                            [{"feature": "arp_conflicts", "contribution": 0.7},
                             {"feature": "followed_by_dns_tunnel", "contribution": 0.3}]),
                      src_ip=src, events=arp)]

    def _privesc_persistence(self, events: list[Event]) -> list[Alert]:
        """Linux privilege escalation + persistence (T1548.003 sudo abuse, T1053.003 cron) — the
        S3 scenario's later stages. Highest confidence when it follows an SSH brute-force."""
        sudo = [e for e in events if e.category == "process" and e.action == "sudo"]
        cron = [e for e in events if e.category == "process" and e.action == "cron_install"]
        if not (sudo or cron):
            return []
        brute = any(e.source_type == "linux" and e.action == "login_failure" for e in events)
        techniques = []
        if sudo:
            techniques.append(("T1548.003", "sudo misconfiguration abuse"))
        if cron:
            techniques.append(("T1053.003", "cron persistence"))
        conf = min(0.95, 0.6 + 0.15 * len(techniques) + (0.1 if brute else 0))
        sev = "critical" if (cron and brute) else "high"
        return [Alert("RULE-LINPRIVESC-01", techniques[-1][0],
                      "Linux privilege escalation / persistence", sev, round(conf, 2),
                      _expl("; ".join(t[1] for t in techniques)
                            + (" following SSH brute force" if brute else ""),
                            [{"source": "auditd", "detail": t[1], "event_ref": "n/a"} for t in techniques],
                            [{"feature": "sudo_abuse", "contribution": 0.4},
                             {"feature": "cron_persistence", "contribution": 0.4},
                             {"feature": "preceded_by_bruteforce", "contribution": 0.2}]),
                      events=sudo + cron)]

    def _web_attack(self, events: list[Event]) -> list[Alert]:
        """Web-app exploitation against NileCart (T1190). One source hitting multiple distinct
        attack classes (XSS / SQLi / BOLA / logic abuse) is the Red chain signature."""
        out = []
        classes = {
            "xss_attempt": ("Stored/reflected XSS", "CWE-79"),
            "sqli_attempt": ("SQL-injection auth bypass", "CWE-89"),
            "bola_attempt": ("Broken object-level authorization", "CWE-639"),
            "logic_abuse": ("Business-logic abuse (negative quantity)", "CWE-840"),
            "llm_injection": ("Prompt injection / secret leak via AI chatbot", "CWE-1427"),
            "ssrf_attempt": ("Server-side request forgery to an internal service", "CWE-918"),
            "privesc_attempt": ("Privilege escalation via mass assignment", "CWE-915"),
            "workflow_bypass": ("Checkout workflow bypass (order without payment)", "CWE-841"),
        }
        by_src = defaultdict(list)
        for e in events:
            if e.category == "web" and e.action in classes:
                by_src[e.src_ip].append(e)
        for src, evs in by_src.items():
            seen = {e.action for e in evs}
            if not src or not seen:
                continue
            # Confidence grows with the number of distinct attack classes from one source.
            conf = min(0.97, 0.55 + 0.14 * len(seen))
            sev = "critical" if len(seen) >= 3 else "high"
            evidence = [{"source": "web access log",
                         "detail": f"{classes[a][0]} ({classes[a][1]}) on "
                                   f"{next(e.raw.get('path') for e in evs if e.action == a)}",
                         "event_ref": next(e.raw.get('note', '') for e in evs if e.action == a)}
                        for a in sorted(seen)]
            run = next((e.exercise_run_id for e in evs if e.exercise_run_id), None)
            out.append(Alert(
                "RULE-WEBATTACK-01", "T1190",
                f"Web-app exploitation chain ({len(seen)} classes)", sev, round(conf, 2),
                _expl(f"{src} exercised {len(seen)} distinct web attack classes against nilecart"
                      + (f" (run {run})" if run else ""),
                      evidence,
                      [{"feature": "distinct_attack_classes", "contribution": 0.6},
                       {"feature": "request_volume", "contribution": 0.4}]),
                src_ip=src, events=evs))
        return out

    # --- deterministic rules ------------------------------------------------
    def _password_spray(self, events: list[Event]) -> list[Alert]:
        """One source, many DISTINCT users, mostly failures -> spraying (T1110.003)."""
        out = []
        by_src = defaultdict(list)
        for e in events:
            if e.category == "auth" and e.action in {"login_failure", "login_success"}:
                by_src[e.src_ip].append(e)
        for src, evs in by_src.items():
            users = {e.user for e in evs if e.user}
            fails = [e for e in evs if e.outcome == "failure"]
            if src and len(users) >= 5 and len(fails) >= 5:
                conf = min(0.95, 0.5 + 0.03 * len(users))
                out.append(Alert(
                    "RULE-PWSPRAY-01", "T1110.003", "Password spraying", "high", round(conf, 2),
                    _expl(f"{src} attempted {len(users)} distinct accounts with {len(fails)} failures",
                          [{"source": "auth log", "detail": f"users={sorted(users)[:6]}...", "event_ref": "n/a"}],
                          [{"feature": "distinct_users", "contribution": 0.6},
                           {"feature": "failure_ratio", "contribution": 0.4}]),
                    src_ip=src, events=evs))
        return out

    def _kerberoast(self, events: list[Event]) -> list[Alert]:
        """Burst of TGS requests (4769) with weak RC4 encryption -> Kerberoasting (T1558.003)."""
        out = []
        by_user = defaultdict(list)
        for e in events:
            if e.action == "kerberos_tgs":
                by_user[e.user].append(e)
        for user, evs in by_user.items():
            rc4 = [e for e in evs if str(e.raw.get("TicketEncryptionType")) in {"0x17", "23"}]
            if len(evs) >= 5 and rc4:
                out.append(Alert(
                    "RULE-KERBEROAST-01", "T1558.003", "Kerberoasting (RC4 TGS burst)", "high",
                    round(min(0.95, 0.6 + 0.05 * len(evs)), 2),
                    _expl(f"{user} requested {len(evs)} service tickets, {len(rc4)} with RC4 (0x17)",
                          [{"source": "windows 4769", "detail": f"services={[e.raw.get('ServiceName') for e in evs][:5]}", "event_ref": "n/a"}],
                          [{"feature": "tgs_request_count", "contribution": 0.5},
                           {"feature": "rc4_ratio", "contribution": 0.5}]),
                    user=user, events=evs))
        return out

    def _linux_bruteforce(self, events: list[Event]) -> list[Alert]:
        out = []
        by_src = defaultdict(list)
        for e in events:
            if e.source_type == "linux" and e.action == "login_failure":
                by_src[e.src_ip].append(e)
        for src, evs in by_src.items():
            if src and len(evs) >= 8:
                out.append(Alert(
                    "RULE-SSH-BRUTE-01", "T1110.001", "SSH brute force", "medium",
                    round(min(0.9, 0.5 + 0.02 * len(evs)), 2),
                    _expl(f"{src} had {len(evs)} failed SSH logins",
                          [{"source": "linux auth.log", "detail": f"{len(evs)} Failed password events", "event_ref": "n/a"}]),
                    src_ip=src, events=evs))
        return out

    # --- statistical anomaly ------------------------------------------------
    def _dns_tunnel(self, events: list[Event]) -> list[Alert]:
        """High Shannon entropy of queried subdomains -> likely DNS tunnelling (T1071.004).
        Behavioural, not signature: this is the ML-flavoured path (B-ARC-03)."""
        out = []
        by_host = defaultdict(list)
        for e in events:
            if e.category == "dns" and e.raw.get("qname"):
                by_host[e.src_ip].append(e.raw["qname"])
        for src, names in by_host.items():
            if len(names) < 10:
                continue
            ent = sum(_entropy(n.split(".")[0]) for n in names) / len(names)
            if ent >= 3.5:
                out.append(Alert(
                    "ANOM-DNS-ENTROPY-01", "T1071.004", "DNS tunnelling (high-entropy subdomains)",
                    "high", round(min(0.95, ent / 4.5), 2),
                    _expl(f"{src}: mean subdomain entropy {ent:.2f} bits over {len(names)} queries",
                          [{"source": "dns log", "detail": f"sample={names[:3]}", "event_ref": "n/a"}],
                          [{"feature": "mean_label_entropy", "contribution": 0.8},
                           {"feature": "query_volume", "contribution": 0.2}]),
                    src_ip=src, events=[]))
        return out


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())
