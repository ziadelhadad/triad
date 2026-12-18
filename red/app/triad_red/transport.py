"""Allowlist-enforcing HTTP transport. Tags every request with X-Exercise-Run-ID
(R-INT-02) and keeps a request budget to avoid loops / self-DoS (R-NOI-01)."""
from __future__ import annotations

from dataclasses import dataclass, field

import httpx

from .allowlist import Allowlist


class RequestBudgetExceeded(Exception):
    pass


@dataclass
class Transport:
    allowlist: Allowlist
    exercise_run_id: str
    max_requests: int = 2000
    _count: int = field(default=0, init=False)

    def request(self, method: str, url: str, *, client: httpx.Client | None = None, **kwargs) -> httpx.Response:
        self.allowlist.check(url)  # raises TargetNotAllowed before anything leaves
        if self._count >= self.max_requests:
            raise RequestBudgetExceeded(f"request budget {self.max_requests} exhausted")
        self._count += 1
        headers = {**kwargs.pop("headers", {}), "X-Exercise-Run-ID": self.exercise_run_id}
        owns = client is None
        client = client or httpx.Client(timeout=10.0)
        try:
            return client.request(method, url, headers=headers, **kwargs)
        finally:
            if owns:
                client.close()

    @property
    def requests_made(self) -> int:
        return self._count
