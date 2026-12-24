"""Closed-loop adversarial round (bonus I-ADV-01, extra credit).

Red is tasked with *evading* Blue's detector by varying the technique; Blue must detect, explain and
contain the variant — or, when its signature is evaded, **fail safe** (flag low-confidence / no
disruptive auto-containment) rather than silently miss it; and GRC updates residual risk in real
time to reflect the remaining uncertainty.

This tests whether the three systems' Section-3 enhancements interoperate under pressure, not just
in isolation. It deliberately uses an evasion the signature layer misses, to prove the safe-failure
behaviour the handout asks for.
"""
from __future__ import annotations

import pathlib
import sys
from dataclasses import dataclass

ROOT = pathlib.Path(__file__).resolve().parents[2]
for p in (ROOT, ROOT / "red/app", ROOT / "blue/app", ROOT / "grc/app", ROOT / "integration"):
    sys.path.insert(0, str(p))

from triad_blue.drift import run_drift                 # noqa: E402
from triad_grc.risk import Risk, RiskEngine            # noqa: E402


@dataclass
class ClosedLoopResult:
    variant: str
    detected: bool
    confidence: float
    fail_safe: bool
    auto_contained: bool
    residual_before: float
    residual_after: float
    narrative: list[str]


def run_closed_loop(variant: str = "kerberoast_aes", *, seed: int = 99) -> ClosedLoopResult:
    narrative: list[str] = []

    # GRC baseline residual for the AD asset.
    engine = RiskEngine("ISO27005/NIST800-30")
    risk = Risk(risk_id="R-AD", asset_id="AST-AD-DC01", title="AD credential attack",
                likelihood=2, impact=5, methodology="")
    engine.assess(risk, control_effectiveness=0.3)   # some baseline controls
    before = risk.residual_score
    narrative.append(f"GRC baseline residual for AST-AD-DC01 = {before}")

    # Red evades; Blue reacts.
    drift = run_drift(variant, seed=seed)
    narrative.append(f"Red launched evasive variant '{variant}' ({drift.technique_id}); "
                     f"Blue detection confidence {drift.max_confidence}")

    # SOAR policy: auto-contain ONLY on high-confidence detection; otherwise route to human / hold.
    auto_contained = drift.detected and drift.max_confidence >= 0.7
    if auto_contained:
        narrative.append("Blue auto-contained the variant (high confidence)")
        engine.apply_containment(risk, control_id="CTRL-AD-DISABLE", effectiveness=0.5)
    elif drift.detected:
        narrative.append("Blue flagged LOW confidence -> routed to human approval, no auto-containment")
    else:
        narrative.append(f"Blue signature evaded ({drift.blind_spot}); FAIL-SAFE: no disruptive "
                         f"auto-containment. GRC raises residual to reflect unverified exposure")
        # Unmitigated evasion => likelihood rises; residual goes up, flagging the blind spot to GRC.
        engine.apply_finding(risk, verified=False)   # no verified finding, but exposure acknowledged
        risk.likelihood = min(5, risk.likelihood + 1)
        engine.assess(risk, control_effectiveness=0.3)
    after = risk.residual_score
    narrative.append(f"GRC residual now {after} ({risk.band})")

    return ClosedLoopResult(variant, drift.detected, drift.max_confidence, drift.fail_safe,
                            auto_contained, before, after, narrative)


if __name__ == "__main__":
    for v in ("kerberoast_aes", "password_spray_slow", "dns_tunnel_padded"):
        r = run_closed_loop(v)
        print(f"\n=== {v} ===")
        print("\n".join(r.narrative))
