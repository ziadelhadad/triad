"""How much did choosing the threshold on the test half flatter the ML result? Pick it again with
5-fold cross-validation on the TRAINING half only, then score the untouched test half once.
The published report is not changed. Run: PYTHONPATH=blue/app python blue/datasets/check_threshold_choice.py"""
import numpy as np
from sklearn.model_selection import StratifiedKFold

from build_ml_report import split
from triad_blue.dataset import generate
from triad_blue.evaluate import best_threshold, confusion
from triad_blue.ml import MLDetector


def main() -> None:
    train_w, train_y, test_w, test_y = split(*generate(400, seed=1337, hard=True))
    held_out = np.zeros(len(train_w))
    folds = StratifiedKFold(5, shuffle=True, random_state=1337)
    for fit_idx, val_idx in folds.split(train_w, train_y):
        ml = MLDetector().fit([train_w[i] for i in fit_idx], [train_y[i] for i in fit_idx])
        held_out[val_idx] = [ml.predict(train_w[i]).confidence for i in val_idx]
    chosen = best_threshold(list(held_out), train_y)["threshold"]
    ml = MLDetector().fit(train_w, train_y)
    scores = [ml.predict(w).confidence for w in test_w]
    for label, t in (("chosen on training half", chosen), ("published, chosen on test half", 0.4),
                     ("default in MLDetector.predict", 0.5)):
        print(f"{label:31} threshold={t}  {confusion(scores, test_y, t).as_dict()}")


if __name__ == "__main__":
    main()
