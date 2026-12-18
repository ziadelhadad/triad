from blue.app.triad_blue.evaluate import best_threshold, confusion, threshold_sweep


def test_confusion_metrics():
    scores = [0.9, 0.8, 0.2, 0.1, 0.6, 0.3]
    labels = [1, 1, 0, 0, 1, 0]
    cm = confusion(scores, labels, 0.5)
    assert cm.tp == 3 and cm.tn == 3 and cm.fp == 0 and cm.fn == 0
    assert cm.precision == 1.0 and cm.recall == 1.0 and cm.f1 == 1.0 and cm.accuracy == 1.0


def test_sweep_and_best_threshold_caps_fpr():
    # perfect separation except one benign at 0.55
    scores = [0.95, 0.9, 0.85, 0.55, 0.2, 0.1, 0.05]
    labels = [1, 1, 1, 0, 0, 0, 0]
    rows = threshold_sweep(scores, labels)
    assert len(rows) == 11
    best = best_threshold(scores, labels, max_fpr=0.1)
    assert best["false_positive_rate"] <= 0.1 and best["recall"] == 1.0
