"""Behavioural ML detector: feature extraction, fit/predict, explanation, and that ML recovers
evasive attacks the rules miss. SHAP is optional — these tests pass with or without it."""
from blue.app.triad_blue.dataset import generate
from blue.app.triad_blue.detect import Detector
from blue.app.triad_blue.ml import FEATURES, MLDetector, featurize


def test_featurize_shape_and_order():
    w, _ = generate(2, seed=1, hard=False)
    x = featurize(w[0])
    assert x.shape == (len(FEATURES),)
    assert x.dtype == float


def test_fit_predict_and_explanation():
    w, y = generate(300, seed=1337, hard=True)
    ml = MLDetector().fit(w, y)
    r = ml.predict(w[0])
    assert 0.0 <= r.confidence <= 1.0
    assert r.method in {"shap", "importances"}
    assert 1 <= len(r.top_features) <= 4
    assert all({"feature", "value", "contribution"} <= set(f) for f in r.top_features)
    assert all(f["feature"] in FEATURES for f in r.top_features)


def test_ml_beats_rules_on_recall():
    """On the hard slice the ML detector should catch at least as many true attacks as rules alone."""
    w, y = generate(400, seed=1337, hard=True)
    ml = MLDetector().fit(w[:200], y[:200])
    det = Detector()
    pos = [i for i in range(200, 400) if y[i] == 1]
    ml_hits = sum(ml.predict(w[i]).malicious for i in pos)
    rule_hits = sum(bool(det.detect(w[i])) for i in pos)
    assert ml_hits >= rule_hits
