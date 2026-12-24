"""Confusion-matrix evaluation against a labeled dataset (B-EVAL-01/02). Mandatory experimental
result, not an appendix screenshot: computes TP/TN/FP/FN and Precision/Recall/F1/Accuracy, plus a
threshold sweep to show the sensitivity vs false-alarm trade-off (B-EVAL-03)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ConfusionMatrix:
    tp: int
    tn: int
    fp: int
    fn: int

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def accuracy(self) -> float:
        total = self.tp + self.tn + self.fp + self.fn
        return (self.tp + self.tn) / total if total else 0.0

    @property
    def fpr(self) -> float:
        return self.fp / (self.fp + self.tn) if (self.fp + self.tn) else 0.0

    def as_dict(self) -> dict:
        return {"tp": self.tp, "tn": self.tn, "fp": self.fp, "fn": self.fn,
                "precision": round(self.precision, 3), "recall": round(self.recall, 3),
                "f1": round(self.f1, 3), "accuracy": round(self.accuracy, 3),
                "false_positive_rate": round(self.fpr, 3)}


def confusion(scores: list[float], labels: list[int], threshold: float) -> ConfusionMatrix:
    """labels: 1 = malicious, 0 = benign. A sample is predicted malicious if score >= threshold."""
    tp = tn = fp = fn = 0
    for s, y in zip(scores, labels):
        pred = 1 if s >= threshold else 0
        if pred == 1 and y == 1:
            tp += 1
        elif pred == 1 and y == 0:
            fp += 1
        elif pred == 0 and y == 1:
            fn += 1
        else:
            tn += 1
    return ConfusionMatrix(tp, tn, fp, fn)


def threshold_sweep(scores: list[float], labels: list[int],
                    thresholds: list[float] | None = None) -> list[dict]:
    thresholds = thresholds or [i / 10 for i in range(0, 11)]
    return [{"threshold": t, **confusion(scores, labels, t).as_dict()} for t in thresholds]


def best_threshold(scores: list[float], labels: list[int], *, max_fpr: float = 0.1) -> dict:
    """Pick the threshold with the best F1 among those keeping FPR under a cap, so we don't
    buy recall with a self-DoS of false containments (B-ARC-06). We never select a degenerate
    detect-nothing point (F1 = 0) just to satisfy the cap: if the cap leaves only useless
    thresholds, we relax it and report the real false-alarm rate instead of hiding it."""
    sweep = threshold_sweep(scores, labels)
    # A usable operating point must actually discriminate: catch some attacks (tp>0) AND leave
    # some benign alone (tn>0). "Flag everything" (threshold 0) and "flag nothing" are both useless.
    discriminating = [r for r in sweep if r["tp"] > 0 and r["tn"] > 0]
    under_cap = [r for r in discriminating if r["false_positive_rate"] <= max_fpr]
    pool = under_cap or discriminating or sweep
    return max(pool, key=lambda r: r["f1"])
