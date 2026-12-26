# Business Model Canvas — Cyber Pulse

**Product:** Cyber Pulse — an integrated AI-driven Red–Blue–GRC cybersecurity platform.
**Context:** E-JUST capstone (CNC 418/411/419). The canvas frames Cyber Pulse as if it were a product for a
mid-size enterprise security team (the synthetic customer is "NileCart", an Egyptian e-commerce firm).

| Block | Content |
|---|---|
| **Customer Segments** | Mid-size enterprises with a small security team that must cover offensive testing, detection/response, and GRC/compliance at once; regulated sectors (e-commerce handling card + EU/Egyptian personal data); MSSPs running exercises for clients. |
| **Value Propositions** | One platform where offensive findings, defensive incidents and governance share a data model. **Verified, not hallucinated** findings; **explainable** detections; **live** risk that reacts to real events; **standard-neutral** compliance mapping that flags conflicting obligations. Reproducible from one `docker compose up`. |
| **Channels** | Self-hosted Docker deployment; GitHub repository; the GRC operations dashboard; machine-readable APIs (OpenAPI 3.0) for integration with existing SIEM/SOAR/GRC tooling. |
| **Customer Relationships** | Self-serve open-core deployment; human-in-the-loop approval workflows keep analysts in control; auditable evidence trail for compliance reviewers and CISOs. |
| **Revenue Streams** | (Illustrative) open-core + paid support/hosting; per-seat analyst licensing for the dashboard and triage; professional services for framework onboarding and lab build-out. |
| **Key Resources** | The shared schema/contract layer; the verification oracles; the cross-framework control catalogue; the detection models + labeled datasets; the engineering team. |
| **Key Activities** | Maintaining the attack/detection/mapping libraries; keeping framework coverage current (ISO, PCI, GDPR, PDPL, NIST, new uploads); model evaluation; safety/guardrail engineering. |
| **Key Partnerships** | LLM providers (pluggable); firewall/EDR vendors (FortiGate/Cisco API targets); standards bodies / regulators (as data sources); n8n for glue automation. |
| **Cost Structure** | LLM inference (kept low via small models + local Ollama); compute for detection/eval; engineering and maintenance; framework licensing (e.g. paid standard texts). |

## Why the three-in-one model is the differentiator
Enterprises today run Red, Blue and GRC as three disconnected groups with no shared data model. Cyber Pulse's
moat is the **integration layer**: shared identifiers, a validated event store, and traceability from
asset → finding → incident → risk → after-action review. The integrated bonus is, in product terms,
the actual product.
