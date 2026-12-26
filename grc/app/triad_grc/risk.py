"""Pluggable ISRM risk engine (G-RSK-01).

An analyst selects a methodology; each is a strategy that turns qualitative or semi-quantitative
inputs into an inherent and a residual risk score on a common 0..25 scale, so results are
comparable across methods while each keeps its own logic. Two are implemented
(ISO 27005 / NIST SP 800-30 style, and OCTAVE-Allegro style); more can be registered.

Dynamic updates (G-RSK-03/04): a verified Red finding raises likelihood; a Blue containment
action lowers residual impact. Scores are recomputed, never hand-edited.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Protocol

SCALE_MAX = 25  # 5x5


@dataclass
class Risk:
    risk_id: str
    asset_id: str
    title: str
    likelihood: int           # 1..5
    impact: int               # 1..5
    methodology: str
    inherent_score: float | None = None   # None = not assessed yet; 0.0 is a real score
    residual_score: float | None = None
    drivers: list[str] = field(default_factory=list)   # explanation / evidence (G-SAFE-02)
    controls_applied: list[str] = field(default_factory=list)

    @property
    def band(self) -> str:
        s = self.residual_score if self.residual_score is not None else self.inherent_score
        if s is None:
            return "Unassessed"
        return ("Low" if s <= 5 else "Medium" if s <= 12 else "High" if s <= 19 else "Critical")


class Methodology(Protocol):
    name: str
    def score(self, likelihood: int, impact: int, control_effectiveness: float) -> tuple[float, float]: ...


class ISO27005:
    """Risk = likelihood x impact. Residual applies aggregate control effectiveness (0..1)."""
    name = "ISO27005/NIST800-30"

    def score(self, likelihood: int, impact: int, control_effectiveness: float) -> tuple[float, float]:
        inherent = likelihood * impact
        residual = inherent * (1 - min(max(control_effectiveness, 0.0), 1.0))
        return float(inherent), round(residual, 2)


class OctaveAllegro:
    """Relative-risk style: impact is weighted across areas; here we approximate with a mild
    convex emphasis on impact, reflecting Allegro's focus on information-asset consequences."""
    name = "OCTAVE-Allegro"

    def score(self, likelihood: int, impact: int, control_effectiveness: float) -> tuple[float, float]:
        inherent = likelihood * (impact ** 1.15) / (5 ** 0.15)   # normalised back to ~0..25
        residual = inherent * (1 - min(max(control_effectiveness, 0.0), 1.0))
        return round(float(inherent), 2), round(residual, 2)


REGISTRY: dict[str, Methodology] = {m.name: m for m in (ISO27005(), OctaveAllegro())}


def get_methodology(name: str) -> Methodology:
    if name not in REGISTRY:
        raise KeyError(f"unknown methodology {name!r}; have {sorted(REGISTRY)}")
    return REGISTRY[name]


def register(m: Methodology) -> None:
    REGISTRY[m.name] = m


class RiskEngine:
    def __init__(self, methodology: str = "ISO27005/NIST800-30"):
        self.methodology = get_methodology(methodology)

    def assess(self, risk: Risk, control_effectiveness: float = 0.0) -> Risk:
        risk.methodology = self.methodology.name
        risk.inherent_score, risk.residual_score = self.methodology.score(
            risk.likelihood, risk.impact, control_effectiveness)
        return risk

    def apply_finding(self, risk: Risk, *, verified: bool, chain_length: int = 1) -> Risk:
        """A verified exploit proves the threat is real: push likelihood toward 5, more for a chain."""
        if not verified:
            risk.drivers.append("unverified finding ignored (no likelihood change)")
            return risk
        bump = 1 + (1 if chain_length > 1 else 0)
        new_l = min(5, risk.likelihood + bump)
        risk.drivers.append(f"verified finding raised likelihood {risk.likelihood}->{new_l}"
                            f"{' (multi-step chain)' if chain_length > 1 else ''}")
        risk.likelihood = new_l
        return self.assess(risk, self._effectiveness(risk))

    def apply_containment(self, risk: Risk, *, control_id: str, effectiveness: float) -> Risk:
        """A Blue containment/patch reduces residual risk; recorded, not hidden in a score.

        Effectiveness = baseline for having controls in place (1 - 0.6^n, so 40% for one control)
        plus the measured/assumed effect of THIS containment, capped at 100%. The two parts are
        separate assumptions, not test results: one control at 0.5 gives 0.4 + 0.5 = 0.9. The same
        control_id counts once in n, so repeating a containment does not lower the risk again.
        Only the latest containment's own effect is added. A later finding re-scores with the
        baseline alone, so new attack evidence raises the risk again."""
        if control_id not in risk.controls_applied:
            risk.controls_applied.append(control_id)
        risk.drivers.append(f"containment {control_id} applied (effectiveness {effectiveness:.0%})")
        return self.assess(risk, min(1.0, self._effectiveness(risk) + effectiveness))

    @staticmethod
    def _effectiveness(risk: Risk) -> float:
        # Diminishing returns as controls stack.
        return 1 - 0.6 ** len(risk.controls_applied)
