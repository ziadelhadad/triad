# NileCart — synthetic vulnerable target

Deliberately vulnerable FastAPI app, the enterprise under test in the TRIAD exercise. **Runs only on
the isolated `internal` Docker network; synthetic data only; never expose it.**

| Flaw | Endpoint | CWE | Red domain |
|---|---|---|---|
| Stored/reflected XSS | `POST /api/reviews` | CWE-79 | web_session |
| Broken Object Level Authorization | `GET /api/orders/{id}` (`X-Session` header) | CWE-639 | mobile_api |
| Negative-quantity checkout | `POST /api/checkout` | CWE-840 | business_logic |
| SQLi-style auth bypass | `POST /api/login` | CWE-89 | web_session |

Every request is logged to stdout as one JSON line (`source_type:"web"`), ingestible by the Blue
pipeline's web-access parser — so the live Red→Blue loop needs no hand-made dataset.

Run: `docker compose --profile lab up nilecart` then drive it with
`python -m triad_red.live_chain http://127.0.0.1:8020` (see red/).
