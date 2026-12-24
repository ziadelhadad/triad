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


def test_hard_dataset_is_not_trivially_separable():
    """The hard slice must produce real FP and FN (not a fake 1.0) so the evaluation is defensible."""
    from blue.app.triad_blue.dataset import generate, score_windows
    from blue.app.triad_blue.evaluate import best_threshold, confusion
    w, y = generate(300, seed=1337, hard=True)
    s = score_windows(w)
    bt = best_threshold(s, y, max_fpr=0.1)
    cm = confusion(s, y, bt["threshold"])
    assert cm.fp > 0 and cm.fn > 0            # genuine false alarms and misses
    assert 0.4 < cm.recall < 0.95             # not perfect, not useless
    assert 0.4 < cm.precision < 0.95


def test_best_threshold_never_degenerate():
    """Selection must discriminate: never 'flag everything' or 'flag nothing'."""
    from blue.app.triad_blue.dataset import generate, score_windows
    from blue.app.triad_blue.evaluate import best_threshold, confusion
    w, y = generate(300, seed=1337, hard=True)
    s = score_windows(w)
    bt = best_threshold(s, y, max_fpr=0.1)
    cm = confusion(s, y, bt["threshold"])
    assert cm.tp > 0 and cm.tn > 0
