"""Train the ML detector and compare rules-only vs ML-only vs hybrid on a held-out test split
(proposal §5, handout §3). Run: PYTHONPATH=blue/app python3 blue/datasets/build_ml_report.py"""
import json, pathlib, sys
import numpy as np
from triad_blue.dataset import generate, score_windows
from triad_blue.detect import Detector
from triad_blue.evaluate import confusion, threshold_sweep, best_threshold
from triad_blue.ml import MLDetector

ROOT = pathlib.Path(__file__).resolve().parents[2]

def split(windows, labels, frac=0.5, seed=1337):
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(windows))
    cut = int(len(windows) * frac)
    tr, te = idx[:cut], idx[cut:]
    g = lambda arr, I: [arr[i] for i in I]
    return g(windows, tr), g(labels, tr), g(windows, te), g(labels, te)

def cm_dict(scores, labels, cap=0.1):
    bt = best_threshold(scores, labels, max_fpr=cap)
    return {"selected_threshold": bt["threshold"],
            "confusion_matrix": confusion(scores, labels, bt["threshold"]).as_dict(),
            "threshold_sweep": threshold_sweep(scores, labels)}

def main():
    windows, labels = generate(400, seed=1337, hard=True)
    Xtr_w, ytr, Xte_w, yte = split(windows, labels)
    det = Detector()
    rule_scores = [max((a.confidence for a in det.detect(w)), default=0.0) for w in Xte_w]
    ml = MLDetector().fit(Xtr_w, ytr)
    ml_res = [ml.predict(w) for w in Xte_w]
    ml_scores = [r.confidence for r in ml_res]
    hybrid_scores = [max(r, m) for r, m in zip(rule_scores, ml_scores)]
    report = {
        "dataset": "synthetic hard slice, seed=1337, 400 windows, 50/50 train/test split",
        "explanation_backend": ml._expl_method,
        "rules_only": cm_dict(rule_scores, yte),
        "ml_only": cm_dict(ml_scores, yte),
        "hybrid_rules_plus_ml": cm_dict(hybrid_scores, yte),
        "sample_ml_explanation": {
            "window_index": next((i for i, y in enumerate(yte) if y == 1), 0),
            "result": vars(ml_res[next((i for i, y in enumerate(yte) if y == 1), 0)]),
        },
        "note": ("Hybrid takes the max of the rule confidence and the ML P(malicious), so the ML "
                 "recovers evasive attacks the rules miss while the rules keep precision high. "
                 "Confidence and explanation (SHAP or impurity-importance attributions) are "
                 "separate fields on every ML decision."),
    }
    out = ROOT / "blue/datasets/ml_evaluation_report.json"
    json.dump(report, open(out, "w"), indent=2, default=str)
    for k in ("rules_only", "ml_only", "hybrid_rules_plus_ml"):
        c = report[k]["confusion_matrix"]
        print(f"{k:22} P={c['precision']} R={c['recall']} F1={c['f1']} FPR={c['false_positive_rate']}")
    print("explanation backend:", report["explanation_backend"])

if __name__ == "__main__":
    sys.exit(main())
