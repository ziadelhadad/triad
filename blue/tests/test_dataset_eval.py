from blue.app.triad_blue.dataset import generate, score_windows
from blue.app.triad_blue.evaluate import best_threshold, confusion


def test_detector_separates_benign_from_malicious():
    windows, labels = generate(200, seed=7)
    scores = score_windows(windows)
    best = best_threshold(scores, labels, max_fpr=0.1)
    # The hybrid detector should be strong on these labeled scenarios.
    assert best["recall"] >= 0.9
    assert best["false_positive_rate"] <= 0.1
    assert best["f1"] >= 0.9


def test_reproducible():
    a, la = generate(50, seed=1)
    b, lb = generate(50, seed=1)
    assert la == lb and score_windows(a) == score_windows(b)
