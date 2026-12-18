"""Agent memory / state across the links of a chain (R-ARC-02).

The planner and executor share this: discovered endpoints, session tokens, values carried
from one step to the next (a stolen cookie, a victim user id), and the log of attempts so the
agent learns from failures instead of repeating them."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Attempt:
    action: str
    target: str
    payload: str
    verified: bool
    note: str


@dataclass
class AgentState:
    exercise_run_id: str
    target_asset: str
    base_url: str
    criticality_tier: int = 4
    applicable_standards: list[str] = field(default_factory=list)
    tokens: dict[str, str] = field(default_factory=dict)      # e.g. session cookies
    carried: dict[str, str] = field(default_factory=dict)     # state handed between chain steps
    discovered: dict[str, object] = field(default_factory=dict)
    attempts: list[Attempt] = field(default_factory=list)

    def record(self, attempt: Attempt) -> None:
        self.attempts.append(attempt)

    def already_tried(self, action: str, target: str, payload: str) -> bool:
        return any(a.action == action and a.target == target and a.payload == payload
                   for a in self.attempts)
