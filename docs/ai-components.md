# AI components — selection, prompts, context, evaluation, failure modes (I-AI-01)

This documents every place Cyber Pulse uses AI/ML, why that model was chosen, what context it is given, how
it is evaluated, and how it fails safe. It is the companion to the ISO 42001 model register
(`grc/app/triad_grc/governance.py::default_ai_model_register`).

## 1. Red planner (LLM)
- **Model & why.** Provider-agnostic (`red/app/triad_red/llm.py`). Default **Groq `openai/gpt-oss-120b`**
  (free tier, OpenAI-compatible) for planning quality at zero cost; **Ollama** as a local alternative;
  an offline **`EchoLLM`** fallback so the agent and CI run with no key.
- **Role (bounded).** The LLM *plans and proposes* attack steps and payloads. It **never** decides an
  exploit succeeded — a deterministic oracle does (see §4). This is the core anti-hallucination design.
- **Context sources.** Recon output, the target's responses, and the GRC asset-criticality profile
  (so it prioritises high-value assets, no blind spraying). No real personal data is ever sent.
- **Evaluation.** Judged by whether its proposed steps lead to *oracle-verified* findings; unverifiable
  steps are discarded. Model cleverness is not on the critical path.
- **Failure modes & mitigations.** Hallucinated finding → rejected by the oracle. Prompt injection of
  the planner → it only ever acts on allow-listed targets, enforced before any request leaves. API
  limit / no key → `EchoLLM` fallback, client-side rate throttle.

## 2. Blue ML detector (classical ML)
- **Model & why.** scikit-learn **IsolationForest** (unsupervised anomaly) + **RandomForestClassifier**
  (supervised), over a 12-feature window vector (`blue/app/triad_blue/ml.py`). Chosen over deep models
  because the team runs on CPU laptops, the data is tabular, and tree models give cheap, inspectable
  **SHAP** attributions — the XAI requirement.
- **Context / features.** Login success/fail counts and ratios, distinct accounts and source IPs,
  RC4-ticket count and ratio, DNS counts with entropy/length stats, and a web-attack count. The
  full list is the 12-entry `FEATURES` in `ml.py`. The run id is deliberately **not** a feature, so the
  model cannot key on it.
- **Evaluation.** Confusion matrix on a balanced labeled set with a false-positive-rate-capped,
  F1-maximising threshold; reported on a *clean* and a deliberately *hard* slice so the number is
  credible (`blue/datasets/build_ml_report.py`, `ml_evaluation_report.json`).
- **Failure modes & mitigations.** False positives → hybrid rule∪ML with a human gate keeps operational
  FPR low. Evasion / concept drift → `drift.py` flags low-confidence or fails safe (holds containment
  for a human). Over-confidence on synthetic data → we present the hybrid, human-gated operating point.

## 3. GRC mapping (RAG + relationship classifier)
- **Model & why.** Pluggable embeddings with a deterministic **lexical fallback** (`rag.py`); mapping
  decisions are made on **shared concept tags**, with lexical similarity reported *separately and
  explicitly not used* as the basis — meeting "must not rely on keyword similarity alone".
- **Context sources.** The pre-loaded control catalogue and any uploaded regulatory document, split
  into requirement units and concept-tagged on ingest.
- **Evaluation.** Unit tests over known relationships (equivalent/overlapping/partial/conflict), the
  GDPR-vs-PDPL conflict, gap detection, and ingesting an unseen document.
- **Failure modes & mitigations.** Wrong mapping → every mapping carries a rationale and cited clause
  evidence for human review; conflicts are escalated to a human, never auto-resolved; low-confidence
  results on unfamiliar vocabulary are surfaced, not auto-accepted.

## 4. Verification oracles (deterministic, not AI)
The oracles (`red/app/triad_red/oracles.py`) are intentionally **not** AI: callback, boolean/time SQLi,
OOB, canary-leak and state-diff checks return true only on concrete evidence. They are the ground truth
that keeps the AI honest, and the reason a Cyber Pulse finding can be trusted.
