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
    buy recall with a self-DoS of false containments (B-ARC-06)."""
    candidates = [row for row in threshold_sweep(scores, labels) if row["false_positive_rate"] <= max_fpr]
    pool = candidates or threshold_sweep(scores, labels)
    return max(pool, key=lambda r: r["f1"])
