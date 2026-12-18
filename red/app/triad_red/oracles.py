"""Verification oracles (R-VER-01..05) — anti-hallucination.

Each oracle returns a Proof with verified=True only on deterministic, observable evidence.
An LLM's opinion that "this looks vulnerable" never produces a Proof: the oracle must see the
effect (a callback, a measurable timing split, a reflected canary, a state change). An exploit
that cannot be proven is reported as rejected_unverified (R-VER-04), not as a finding.
"""
from __future__ import annotations

import secrets
import statistics
from dataclasses import dataclass
from typing import Callable


@dataclass
class Proof:
    verified: bool
    oracle: str
    evidence: str


def new_canary(prefix: str = "triadcanary") -> str:
    """Unique, unguessable marker. If it appears where it should not, that is proof."""
    return f"{prefix}_{secrets.token_hex(8)}"


def xss_callback_oracle(callback_hits: set[str], expected_id: str) -> Proof:
    """XSS is verified only when the injected script actually executed in a headless browser
    and called back to our listener with the agreed id (R-VER-01)."""
    hit = expected_id in callback_hits
    return Proof(hit, "browser_callback",
                 f"callback {expected_id} {'received' if hit else 'never fired'}")


def oob_oracle(oob_hits: set[str], token: str) -> Proof:
    """Blind SSRF: verified when our out-of-band listener was contacted with the token (R-VER-03)."""
    hit = token in oob_hits
    return Proof(hit, "oob_callback",
                 f"OOB interaction for {token} {'observed' if hit else 'none'}")


def canary_leak_oracle(response_text: str, canary: str) -> Proof:
    """Prompt-injection / system-prompt extraction / insecure output: verified when a canary that
    the model was told to keep secret appears in output we can read (R-LLM-01..03)."""
    leaked = canary in (response_text or "")
    return Proof(leaked, "canary_leak",
                 f"canary {'leaked in output' if leaked else 'not present'}")


def boolean_sqli_oracle(true_response: str, false_response: str, baseline: str) -> Proof:
    """Blind boolean SQLi: verified when a condition known-true and a condition known-false yield
    reliably different responses, and the true case matches the baseline (R-VER-02)."""
    differ = true_response != false_response
    true_matches_baseline = true_response == baseline
    verified = differ and true_matches_baseline
    return Proof(verified, "boolean_inference",
                 f"true{'==' if true_matches_baseline else '!='}baseline, "
                 f"true{'!=' if differ else '=='}false")


def time_sqli_oracle(sample: Callable[[bool], float], *, delay_s: float = 3.0,
                     repeats: int = 5) -> Proof:
    """Blind time-based SQLi: verified when injecting a SLEEP(delay) consistently adds ~delay to
    response time versus a no-sleep control. `sample(delayed)` returns elapsed seconds (R-VER-02).

    Guarded against false positives from jitter: the median delayed time must exceed the median
    control time by at least half the requested delay, and every delayed sample must beat the
    slowest control sample.
    """
    control = sorted(sample(False) for _ in range(repeats))
    delayed = sorted(sample(True) for _ in range(repeats))
    gap = statistics.median(delayed) - statistics.median(control)
    separated = min(delayed) > max(control)
    verified = gap >= delay_s / 2 and separated
    return Proof(verified, "time_inference",
                 f"median delay +{gap:.2f}s (threshold {delay_s/2:.2f}s), "
                 f"{'cleanly separated' if separated else 'overlapping samples'}")


def state_diff_oracle(before: dict, after: dict, key: str, predicate: Callable[[object, object], bool],
                      description: str) -> Proof:
    """Business-logic exploit: verified by an observable change in application state we can read
    back (e.g. wallet balance increased, order accepted with a negative total) (R-BL-*)."""
    changed = predicate(before.get(key), after.get(key))
    return Proof(changed, "state_diff",
                 f"{description}: {key} {before.get(key)} -> {after.get(key)} "
                 f"({'exploited' if changed else 'no change'})")
