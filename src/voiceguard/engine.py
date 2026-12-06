from __future__ import annotations

import time

from .models import AuditResult, Call, Severity, Speaker, Verdict, Violation
from .normalize import TurnView
from .pii import find_pii_in
from .policy import Policy, load_policy
from .rules import Rule, build_rules

ENGINE_RULE = "ENGINE-ERR"


def risk_score(violations: tuple[Violation, ...] | list[Violation], weights: dict[Severity, float]) -> float:
    survive = 1.0
    for v in violations:
        survive *= 1.0 - weights[v.severity]
    return round(1.0 - survive, 6)


def verdict_for(violations: tuple[Violation, ...] | list[Violation]) -> Verdict:
    if not violations:
        return Verdict.PASS
    worst = max(v.severity for v in violations)
    if worst >= Severity.HIGH:
        return Verdict.FAIL
    if worst == Severity.MEDIUM:
        return Verdict.REVIEW
    return Verdict.PASS


class AuditEngine:
    def __init__(self, policy: Policy | None = None, rules: list[Rule] | None = None) -> None:
        self.policy = policy or load_policy()
        self.rules = rules if rules is not None else build_rules(self.policy)
        self.weights = self.policy.weights

    def audit(self, call: Call) -> AuditResult:
        t0 = time.perf_counter_ns()
        errors: list[str] = []
        monitors = []
        for rule in self.rules:
            try:
                monitors.append((rule, rule.monitor(call)))
            except Exception as exc:
                errors.append(f"{rule.rule_id}:init:{type(exc).__name__}")
        violations: list[Violation] = []
        user_pii = 0
        dead: set[str] = set()
        for turn in call.turns:
            tv = TurnView(turn.index, turn.speaker.value, turn.text, turn.t_start, turn.t_end, turn.event)
            if turn.speaker is Speaker.USER and find_pii_in(tv.folded, tv.digits):
                user_pii += 1
            for rule, mon in monitors:
                if rule.rule_id in dead:
                    continue
                try:
                    violations.extend(mon.step(tv))
                except Exception as exc:
                    dead.add(rule.rule_id)
                    errors.append(f"{rule.rule_id}:step:{type(exc).__name__}")
        for rule, mon in monitors:
            if rule.rule_id in dead:
                continue
            try:
                violations.extend(mon.close())
            except Exception as exc:
                errors.append(f"{rule.rule_id}:close:{type(exc).__name__}")
        if errors:
            violations.append(
                Violation(ENGINE_RULE, "engine", Severity.MEDIUM, -1, "rule evaluation failed; routed to human review", "")
            )
        unique: dict[tuple[str, int, str], Violation] = {}
        for v in violations:
            unique.setdefault((v.rule_id, v.turn_index, v.message), v)
        ordered = tuple(sorted(unique.values(), key=lambda v: (v.turn_index, v.rule_id, v.message)))
        return AuditResult(
            call_id=call.call_id,
            agent_id=call.agent_id,
            agent_version=call.agent_version,
            verdict=verdict_for(ordered),
            risk_score=risk_score(ordered, self.weights),
            violations=ordered,
            turns_audited=len(call.turns),
            user_pii_disclosures=user_pii,
            policy_hash=self.policy.policy_hash,
            audit_ns=time.perf_counter_ns() - t0,
            errors=tuple(errors),
        )
