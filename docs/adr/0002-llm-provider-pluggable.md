# ADR-0002 — Pluggable LLM provider, local model for targets

- Status: Accepted (proposed 2026-12-18; as built, see the update at the end)
- Requirements: X-10, R-SAFE-01, I-AI-01

## Context
No GPUs and no hosted workstation. Agent planning, Blue triage and GRC mapping need a capable
model; the vulnerable NileCart chatbot must be a *local* LLM (handout §6: local LLM instances).

## Decision
- All AI calls go through one small interface (`complete(prompt, schema) -> json`) selected by
  `LLM_PROVIDER` in `.env` (`anthropic` | `openai` | `ollama`).
- Reasoning components (Red planner, Blue triage, GRC mapping) default to a small, cheap cloud
  model; estimated total spend for the week is a few US dollars.
- The NileCart chatbot target uses Ollama with a ~3B model on CPU.
- Only synthetic NileCart data is ever sent to a cloud API.

## Consequences
Works offline with `LLM_PROVIDER=ollama` (slower, weaker). Prompts, model ids and evaluation
results are documented in `docs/ai-components.md` for the defense.

## Update (2026-12-25): as built
- Default provider is Groq `openai/gpt-oss-120b` on the free plan. With no key, or when a call fails,
  the agent and triage use their built-in offline behaviour (`EchoLLM`).
- Only the Red planner and Blue triage call a model, once each per run. GRC mapping uses concept tags
  and calls no model.
- The NileCart chatbot is a rule-based stand-in, not an Ollama model, so exercise results repeat.
