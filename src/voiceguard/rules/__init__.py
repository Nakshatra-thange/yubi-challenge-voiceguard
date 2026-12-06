from __future__ import annotations

from ..policy import Policy, PolicyError
from .base import Monitor, Rule, Shared
from .contextual import CallingWindowRule, DNCRule, LatencyRule, RateGroundingRule, RepetitionLoopRule
from .lexical import CredentialSolicitationRule, PIIUtteranceRule, ProhibitedRule, RequiredWithinRule
from .temporal import ConsentBeforeCollectionRule, EscalationRule, OptOutRule, VulnerabilityRule

REGISTRY: dict[str, type[Rule]] = {
    cls.kind: cls
    for cls in (
        RequiredWithinRule,
        ProhibitedRule,
        CredentialSolicitationRule,
        PIIUtteranceRule,
        ConsentBeforeCollectionRule,
        OptOutRule,
        EscalationRule,
        VulnerabilityRule,
        CallingWindowRule,
        DNCRule,
        RateGroundingRule,
        RepetitionLoopRule,
        LatencyRule,
    )
}


def build_rules(policy: Policy) -> list[Rule]:
    shared = Shared(policy)
    rules: list[Rule] = []
    for spec in policy.rules:
        if spec.get("enabled", True) is False:
            continue
        cls = REGISTRY.get(spec["kind"])
        if cls is None:
            raise PolicyError(f"unknown rule kind {spec['kind']!r} for {spec['id']}")
        rules.append(cls(spec, policy, shared))
    return rules


__all__ = ["Monitor", "Rule", "Shared", "REGISTRY", "build_rules"]
