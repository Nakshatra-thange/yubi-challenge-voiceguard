from __future__ import annotations

import re
from typing import Any

from ..models import Call, Severity, Violation
from ..normalize import TurnView, alpha_view
from ..pii import redact
from ..policy import PhraseMatcher, Policy

_SENTENCE_SPLIT = re.compile(r"[.?!;]+(?:\s|$)")


class Shared:
    def __init__(self, policy: Policy) -> None:
        raw = policy.raw
        self.negators = frozenset(raw["negators"])
        self.breakers = frozenset(raw.get("negation_breakers", []))
        self.sales = PhraseMatcher(raw["sales_cues"])
        self.products = raw["products"]


def token_index(alpha: str, char_pos: int) -> int:
    return alpha.count(" ", 0, char_pos)


def negated(tokens: list[str], position: int, window: int, shared: Shared) -> bool:
    if window <= 0:
        return False
    lo = max(0, position - window)
    for j in range(position - 1, lo - 1, -1):
        if tokens[j] in shared.negators:
            nxt = tokens[j + 1] if j + 1 < len(tokens) else ""
            if nxt in shared.breakers:
                continue
            return True
    return False


def sentences(tv: TurnView) -> list[str]:
    parts = [alpha_view(p) for p in _SENTENCE_SPLIT.split(tv.folded)]
    return [p for p in parts if p]


class Monitor:
    __slots__ = ()

    def step(self, tv: TurnView) -> list[Violation]:
        return []

    def close(self) -> list[Violation]:
        return []


class Rule:
    kind = ""

    def __init__(self, spec: dict[str, Any], policy: Policy, shared: Shared) -> None:
        self.spec = spec
        self.rule_id: str = spec["id"]
        self.category: str = spec["category"]
        self.severity = Severity[spec["severity"]]
        self.description: str = spec.get("description", "")
        self.policy = policy
        self.shared = shared

    def monitor(self, call: Call) -> Monitor:
        raise NotImplementedError

    def violation(self, turn_index: int, message: str, evidence: str = "", severity: Severity | None = None) -> Violation:
        return Violation(
            rule_id=self.rule_id,
            category=self.category,
            severity=severity if severity is not None else self.severity,
            turn_index=turn_index,
            message=message,
            evidence=redact(evidence),
        )
