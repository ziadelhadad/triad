# CNC 418 — AI Red Team agent

LLM-orchestrated offensive agent that plans GRC-prioritised attack chains, **verifies every step
with a deterministic oracle before logging it**, and exports findings as JSON and SARIF 2.1.0.

## Modules
| File | Requirement | Purpose |
|---|---|---|
| `allowlist.py` | R-SAFE-02 | Hard-coded target allowlist; off-scope requests raise before sending |
| `transport.py` | R-INT-02, R-NOI-01 | Allowlist-checked HTTP, `X-Exercise-Run-ID` tagging, request budget |
| `oracles.py` | R-VER-01..05 | Proof of exploitation: XSS callback, blind SQLi (boolean/time), SSRF OOB, canary leak, state diff |
| `reflection.py` | R-ARC-03 | Classify where input lands (HTML/attr/script/URL) and adapt the payload |
| `state.py` | R-ARC-02 | Memory across chain links: tokens, carried values, attempt log |
| `llm.py` | ADR-0002 | Pluggable provider (anthropic/openai/ollama); plans only, never verifies |
| `chain.py` | R-CHN-02, R-VER-05 | Ordered step executor; stops if a step can't be verified |
| `findings.py` | R-INT-03/04 | Finding + chain model; status = verified / partial / rejected_unverified |
| `sarif.py` | R-INT-03/04 | SARIF 2.1.0 with one codeFlow location per verified step |
| `grc_client.py` | R-INT-01/05 | Pull in-scope assets from GRC; push findings to peers |
| `demo_chain.py` | R-CHN-01/03 | Reproducible 3-step chain (XSS → session hijack → negative-qty checkout) |

## Run the demo chain
```bash
python -m red.app.triad_red.demo_chain     # prints verified=True and the SARIF head
python -m pytest red/tests -q              # 27 unit tests
```

## Anti-hallucination
The LLM proposes vectors and payloads; it never decides success. A `Finding.verified` is true only
when **every** step carries an oracle Proof backed by an observable effect (a callback fired, a
measurable timing split, a leaked canary, a state change). Unprovable exploits are reported as
`rejected_unverified` and are **not** exported to peers.
