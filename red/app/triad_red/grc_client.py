"""Consume GRC asset profiles (R-INT-01) and push verified findings to peers (R-INT-05).
Only in-scope assets are returned for testing; findings are prioritised by criticality_tier."""
from __future__ import annotations

import os

import httpx


class GRCClient:
    def __init__(self, base_url: str | None = None):
        self.base_url = base_url or os.getenv("GRC_URL", "http://grc-api:8000")

    def assets_in_scope(self) -> list[dict]:
        r = httpx.get(f"{self.base_url}/api/v1/assets/profile", timeout=15)
        r.raise_for_status()
        assets = [a for a in r.json() if a.get("in_scope_for_testing", True)]
        # Prioritise mission-critical first, then shortest tolerable downtime (R-ARC-01).
        return sorted(assets, key=lambda a: (a["criticality_tier"], a["mtd_minutes"]))

    def post_finding(self, event: dict, peers: list[str]) -> list[dict]:
        results = []
        for peer in peers:
            r = httpx.post(f"{peer}/api/v1/findings", json=event, timeout=15)
            results.append({"peer": peer, "status": r.status_code, "body": r.json()})
        return results
