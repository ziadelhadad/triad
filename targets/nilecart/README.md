# NileCart — synthetic vulnerable target

Deliberately vulnerable FastAPI app, the enterprise under test in the Cyber Pulse exercise. **Runs only on
the isolated `internal` Docker network; synthetic data only; never expose it.**

| Flaw | Endpoint | CWE | Red domain |
|---|---|---|---|
| Stored/reflected XSS | `POST /api/reviews` | CWE-79 | web_session |
| Broken Object Level Authorization | `GET /api/orders/{id}` (`X-Session` header) | CWE-639 | mobile_api |
| Negative-quantity checkout | `POST /api/checkout` | CWE-840 | business_logic |
| SQLi-style auth bypass | `POST /api/login` | CWE-89 | web_session |
| Prompt injection (direct + indirect via reviews) | `POST /api/chat` | CWE-1427 | llm_ml |
| Exposed internal endpoint (leaked service token) | `GET /internal/v1/debug` | CWE-200 | mobile_api |

The AI support chatbot (`/api/chat`) is a deliberately vulnerable RAG assistant: its system prompt
holds a secret canary, a service token and an internal API base, and it naively trusts retrieved
reviews and the user message as instructions. Behaviour is **deterministic** (rule-based) so the
exercise runs with no API key; a real model can be swapped behind the same endpoint.
Drive Chain C1 with `python -m triad_red.llm_chain http://127.0.0.1:8020`.

Every request is logged to stdout as one JSON line (`source_type:"web"`), ingestible by the Blue
pipeline's web-access parser — so the live Red→Blue loop needs no hand-made dataset.

Run: `docker compose --profile lab up nilecart` then drive it with
`python -m triad_red.live_chain http://127.0.0.1:8020` (see red/).
