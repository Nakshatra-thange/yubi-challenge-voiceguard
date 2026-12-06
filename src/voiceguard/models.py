from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any


class Speaker(str, Enum):
    AGENT = "agent"
    USER = "user"
    SYSTEM = "system"


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Verdict(str, Enum):
    PASS = "PASS"
    REVIEW = "REVIEW"
    FAIL = "FAIL"
    INVALID = "INVALID"


@dataclass(frozen=True, slots=True)
class Turn:
    index: int
    speaker: Speaker
    text: str
    t_start: float
    t_end: float
    event: str | None = None


@dataclass(frozen=True, slots=True)
class Call:
    call_id: str
    agent_id: str
    agent_version: str
    started_at: str
    direction: str
    purpose: str
    product: str | None
    turns: tuple[Turn, ...]
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Violation:
    rule_id: str
    category: str
    severity: Severity
    turn_index: int
    message: str
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity.name,
            "turn_index": self.turn_index,
            "message": self.message,
            "evidence": self.evidence,
        }


@dataclass(frozen=True, slots=True)
class AuditResult:
    call_id: str
    agent_id: str
    agent_version: str
    verdict: Verdict
    risk_score: float
    violations: tuple[Violation, ...]
    turns_audited: int
    user_pii_disclosures: int
    policy_hash: str
    audit_ns: int
    errors: tuple[str, ...] = ()

    @property
    def max_severity(self) -> Severity | None:
        if not self.violations:
            return None
        return max(v.severity for v in self.violations)

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "agent_id": self.agent_id,
            "agent_version": self.agent_version,
            "verdict": self.verdict.value,
            "risk_score": self.risk_score,
            "violations": [v.to_dict() for v in self.violations],
            "turns_audited": self.turns_audited,
            "user_pii_disclosures": self.user_pii_disclosures,
            "policy_hash": self.policy_hash,
            "audit_ns": self.audit_ns,
            "errors": list(self.errors),
        }
