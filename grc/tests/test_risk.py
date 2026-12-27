import pytest

from grc.app.triad_grc.risk import ISO27005, OctaveAllegro, Risk, RiskEngine, get_methodology


def _risk():
    return Risk(risk_id="R-1", asset_id="AST-WEB-SHOP", title="XSS->hijack",
                likelihood=2, impact=5, methodology="")


def test_iso_inherent_and_residual():
    e = RiskEngine("ISO27005/NIST800-30")
    r = e.assess(_risk(), control_effectiveness=0.0)
    assert r.inherent_score == 10 and r.residual_score == 10
    r2 = e.assess(_risk(), control_effectiveness=0.5)
    assert r2.residual_score == 5.0


def test_verified_finding_raises_likelihood_chain_more():
    e = RiskEngine()
    r = e.apply_finding(_risk(), verified=True, chain_length=3)
    assert r.likelihood == 4  # +2 for a chain
    assert any("multi-step chain" in d for d in r.drivers)


def test_unverified_finding_ignored():
    e = RiskEngine()
    before = _risk().likelihood
    r = e.apply_finding(_risk(), verified=False)
    assert r.likelihood == before


def test_containment_lowers_residual_and_is_recorded():
    e = RiskEngine()
    r = e.assess(_risk(), 0.0)
    high = r.residual_score
    r = e.apply_containment(r, control_id="CTRL-WAF", effectiveness=0.5)
    assert r.residual_score < high
    assert "CTRL-WAF" in r.controls_applied


def test_methodologies_comparable_scale():
    for name in ("ISO27005/NIST800-30", "OCTAVE-Allegro"):
        inh, _ = get_methodology(name).score(5, 5, 0.0)
        assert 0 < inh <= 25.5


def test_band():
    r = Risk("R", "A", "t", 5, 5, "")
    RiskEngine().assess(r, 0.0)
    assert r.band == "Critical"


@pytest.mark.parametrize("residual,band", [(0.0, "Low"), (5.0, "Low"), (5.1, "Medium"), (12.0, "Medium"),
                                           (19.0, "High"), (19.1, "Critical")])
def test_band_follows_residual_even_when_it_is_zero(residual, band):
    r = Risk("R", "A", "t", 5, 5, "", inherent_score=25.0, residual_score=residual)
    assert r.band == band


def test_unassessed_risk_has_no_band():
    assert _risk().band == "Unassessed"


def test_repeating_a_containment_does_not_lower_risk_again():
    e = RiskEngine()
    r = e.assess(Risk("R", "A", "t", 4, 5, ""), 0.0)
    first = e.apply_containment(r, control_id="CTRL-WAF", effectiveness=0.5).residual_score
    assert first == 2.0   # 20 x (1 - (0.4 baseline + 0.5 for this containment))
    assert e.apply_containment(r, control_id="CTRL-WAF", effectiveness=0.5).residual_score == first
    assert r.controls_applied == ["CTRL-WAF"]


def test_effectiveness_never_passes_100_percent_and_new_evidence_raises_risk():
    e = RiskEngine()
    r = e.assess(Risk("R", "A", "t", 4, 5, ""), 0.0)
    for control in ("A", "B", "C"):
        e.apply_containment(r, control_id=control, effectiveness=0.9)
    assert r.residual_score == 0.0 and r.band == "Low"
    assert e.apply_finding(r, verified=True).residual_score > 0.0
