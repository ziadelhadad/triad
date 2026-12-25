"""Behavioural ML detection with explainability (B-DET-01, B-ARC-03, handout §3).

Proposal stack: scikit-learn (IsolationForest for unsupervised anomaly, a supervised classifier
over windowed features) plus SHAP feature attributions. scikit-learn is a hard dependency (it is in
blue/requirements.txt and the Blue image). SHAP is used when importable and falls back to the
classifier's own impurity-based feature importances otherwise, so the explanation is always real and
tests never require the heavy SHAP/numba stack.

The ML detector complements — it does not replace — the deterministic rules in detect.py. Confidence
(a score) and explanation (feature attributions + the raw driver values) are kept as separate fields,
per the handout's explainability requirement.
"""
from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from .schema import Event

# Feature order is fixed so a trained model, its importances and any SHAP values line up by index.
FEATURES = [
    "n_events", "n_auth_fail", "n_auth_success", "fail_ratio",
    "distinct_users", "distinct_src_ips", "n_kerberos_tgs", "rc4_tgs_ratio",
    "n_dns", "max_dns_entropy", "mean_dns_len", "n_web_attack",
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def featurize(window: list[Event]) -> np.ndarray:
    """Turn one window of events into the fixed-length numeric feature vector the models consume."""
    users, src_ips, dns_entropies, dns_lens = set(), set(), [], []
    n_fail = n_ok = n_tgs = n_rc4 = n_dns = n_web = 0
    for e in window:
        if e.user:
            users.add(e.user)
        if e.src_ip:
            src_ips.add(e.src_ip)
        if e.action == "login_failure":
            n_fail += 1
        elif e.action == "login_success":
            n_ok += 1
        elif e.action == "kerberos_tgs":
            n_tgs += 1
            if str(e.raw.get("TicketEncryptionType")) in {"0x17", "23"}:
                n_rc4 += 1
        if e.category == "dns" and e.action == "query":
            n_dns += 1
            q = str(e.raw.get("qname", ""))
            dns_entropies.append(_entropy(q.split(".")[0]))
            dns_lens.append(len(q))
        if e.category == "web" and e.action in {"xss_attempt", "sqli_attempt", "bola_attempt", "logic_abuse"}:
            n_web += 1
    n = len(window)
    return np.array([
        n, n_fail, n_ok, (n_fail / n if n else 0.0),
        len(users), len(src_ips), n_tgs, (n_rc4 / n_tgs if n_tgs else 0.0),
        n_dns, (max(dns_entropies) if dns_entropies else 0.0),
        (sum(dns_lens) / len(dns_lens) if dns_lens else 0.0), n_web,
    ], dtype=float)


@dataclass
class MLResult:
    malicious: bool
    confidence: float                 # P(malicious) from the supervised classifier
    anomaly_score: float              # IsolationForest (higher = more anomalous)
    top_features: list[dict] = field(default_factory=list)   # [{feature, value, contribution}]
    method: str = "sklearn"           # which explanation backend was used


@dataclass
class MLDetector:
    """IsolationForest (anomaly) + RandomForest (supervised). fit() on a labeled dataset, then
    predict()/explain() per window. Deterministic via random_state for a reproducible report."""
    random_state: int = 1337
    clf: RandomForestClassifier = None
    iso: IsolationForest = None
    _explainer: object = None
    _expl_method: str = "importances"

    def fit(self, windows: list[list[Event]], labels: list[int]) -> "MLDetector":
        X = np.vstack([featurize(w) for w in windows])
        y = np.asarray(labels)
        self.clf = RandomForestClassifier(n_estimators=120, random_state=self.random_state)
        self.clf.fit(X, y)
        self.iso = IsolationForest(random_state=self.random_state, contamination="auto")
        self.iso.fit(X[y == 0] if (y == 0).any() else X)   # learn "normal" from benign windows
        self._build_explainer(X)
        return self

    def _build_explainer(self, X: np.ndarray) -> None:
        try:
            import shap  # optional; heavy (numba). Used when present for exact tree SHAP values.
            self._explainer = shap.TreeExplainer(self.clf)
            self._expl_method = "shap"
        except Exception:
            self._explainer = None
            self._expl_method = "importances"

    def _attributions(self, x: np.ndarray) -> list[dict]:
        if self._explainer is not None:
            try:
                sv = self._explainer.shap_values(x.reshape(1, -1))
                # Older SHAP returns one array per class; newer returns (samples, features, classes).
                # Keep the "malicious" class only, so each value lines up with its own feature.
                vals = np.asarray(sv[1])[0] if isinstance(sv, list) else np.asarray(sv)[0]
                if vals.ndim == 2:
                    vals = vals[:, 1]
            except Exception:
                vals = self.clf.feature_importances_ * x
        else:
            # Transparent fallback: global impurity importance scaled by this window's values.
            vals = self.clf.feature_importances_ * x
        order = np.argsort(np.abs(vals))[::-1][:4]
        return [{"feature": FEATURES[i], "value": round(float(x[i]), 3),
                 "contribution": round(float(vals[i]), 4)} for i in order]

    def predict(self, window: list[Event]) -> MLResult:
        x = featurize(window)
        prob = float(self.clf.predict_proba(x.reshape(1, -1))[0][1])
        # IsolationForest: decision_function is higher for normal; negate so higher = more anomalous.
        anomaly = float(-self.iso.decision_function(x.reshape(1, -1))[0])
        return MLResult(malicious=prob >= 0.5, confidence=round(prob, 3),
                        anomaly_score=round(anomaly, 4), top_features=self._attributions(x),
                        method=self._expl_method)
