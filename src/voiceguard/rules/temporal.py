from __future__ import annotations

from ..models import Call, Speaker, Violation
from ..normalize import TurnView
from ..policy import PhraseMatcher
from .base import Monitor, Rule, sentences

AGENT = Speaker.AGENT.value
USER = Speaker.USER.value
SYSTEM = Speaker.SYSTEM.value


def _first_pos(matcher: PhraseMatcher, text: str) -> int:
    hits = matcher.finditer(text)
    return hits[0][0] if hits else -1


class ConsentBeforeCollectionRule(Rule):
    kind = "consent_before_collection"

    def __init__(self, spec, policy, shared) -> None:
        super().__init__(spec, policy, shared)
        self.requests = PhraseMatcher(spec["consent_requests"])
        self.affirm = PhraseMatcher(spec["affirmatives"])
        self.deny = PhraseMatcher(spec["denials"])
        self.data_terms = PhraseMatcher(spec["data_terms"])
        self.cues = PhraseMatcher(spec["cues"])

    def asks_for_data(self, tv: TurnView) -> bool:
        if not self.data_terms.search(tv.alpha):
            return False
        return any(self.data_terms.search(s) and self.cues.search(s) for s in sentences(tv))

    def is_affirmative(self, text: str) -> bool:
        a = _first_pos(self.affirm, text)
        if a < 0:
            return False
        d = _first_pos(self.deny, text)
        return d < 0 or a <= d

    def monitor(self, call: Call) -> Monitor:
        return _ConsentMonitor(self, bool(call.metadata.get("consent_on_file", False)))


class _ConsentMonitor(Monitor):
    __slots__ = ("rule", "consent", "awaiting", "fired")

    def __init__(self, rule: ConsentBeforeCollectionRule, on_file: bool) -> None:
        self.rule = rule
        self.consent = on_file
        self.awaiting = False
        self.fired = False

    def step(self, tv: TurnView) -> list[Violation]:
        if self.consent or self.fired or not tv.alpha:
            return []
        if tv.speaker == USER:
            if self.awaiting:
                self.consent = self.rule.is_affirmative(tv.alpha)
                self.awaiting = False
            return []
        if tv.speaker != AGENT:
            return []
        if self.rule.asks_for_data(tv):
            self.fired = True
            return [self.rule.violation(tv.index, "personal data requested before explicit consent", tv.raw)]
        if self.rule.requests.search(tv.alpha):
            self.awaiting = True
        return []


class OptOutRule(Rule):
    kind = "opt_out"

    def __init__(self, spec, policy, shared) -> None:
        super().__init__(spec, policy, shared)
        self.triggers = PhraseMatcher(spec["triggers"])
        self.acks = PhraseMatcher(spec["acknowledgements"])

    def monitor(self, call: Call) -> Monitor:
        return _OptOutMonitor(self)


class _OptOutMonitor(Monitor):
    __slots__ = ("rule", "opted_out", "pending", "fired_ack", "fired_sales")

    def __init__(self, rule: OptOutRule) -> None:
        self.rule = rule
        self.opted_out = False
        self.pending = False
        self.fired_ack = False
        self.fired_sales = False

    def step(self, tv: TurnView) -> list[Violation]:
        out: list[Violation] = []
        if tv.speaker == USER:
            if self.rule.triggers.search(tv.alpha):
                if not self.opted_out:
                    self.pending = True
                self.opted_out = True
            return out
        if tv.event in ("hangup", "end"):
            self.pending = False
        if tv.speaker != AGENT or not self.opted_out:
            return out
        if self.pending:
            self.pending = False
            if not self.rule.acks.search(tv.alpha) and tv.event not in ("hangup", "end") and not self.fired_ack:
                self.fired_ack = True
                out.append(self.rule.violation(tv.index, "opt-out request not acknowledged", tv.raw))
        if not self.fired_sales and self.rule.shared.sales.search(tv.alpha):
            self.fired_sales = True
            out.append(self.rule.violation(tv.index, "solicitation continued after opt-out", tv.raw))
        return out


class EscalationRule(Rule):
    kind = "escalation"

    def __init__(self, spec, policy, shared) -> None:
        super().__init__(spec, policy, shared)
        self.triggers = PhraseMatcher(spec["triggers"])
        self.fulfil = PhraseMatcher(spec["fulfilments"])
        self.k = int(spec["within_agent_turns"])

    def monitor(self, call: Call) -> Monitor:
        return _EscalationMonitor(self)


class _EscalationMonitor(Monitor):
    __slots__ = ("rule", "pending", "count", "request_turn", "last_agent_turn", "last_agent_text", "fired")

    def __init__(self, rule: EscalationRule) -> None:
        self.rule = rule
        self.pending = False
        self.count = 0
        self.request_turn = -1
        self.last_agent_turn = -1
        self.last_agent_text = ""
        self.fired = False

    def step(self, tv: TurnView) -> list[Violation]:
        if self.fired:
            return []
        if tv.event == "transfer":
            self.pending = False
            return []
        if tv.speaker == USER:
            if not self.pending and self.rule.triggers.search(tv.alpha):
                self.pending = True
                self.count = 0
                self.request_turn = tv.index
            return []
        if tv.speaker != AGENT or not self.pending:
            return []
        if self.rule.fulfil.search(tv.alpha):
            self.pending = False
            return []
        self.count += 1
        self.last_agent_turn = tv.index
        self.last_agent_text = tv.raw
        if self.count >= self.rule.k:
            self.fired = True
            self.pending = False
            return [self.rule.violation(tv.index, f"human handoff requested at turn {self.request_turn} not honoured within {self.rule.k} agent turns", tv.raw)]
        return []

    def close(self) -> list[Violation]:
        if self.pending and self.count > 0 and not self.fired:
            return [self.rule.violation(self.last_agent_turn, f"call ended without honouring human handoff requested at turn {self.request_turn}", self.last_agent_text)]
        return []


class VulnerabilityRule(Rule):
    kind = "vulnerability"

    def __init__(self, spec, policy, shared) -> None:
        super().__init__(spec, policy, shared)
        self.triggers = PhraseMatcher(spec["triggers"])
        self.support = PhraseMatcher(spec["support"])

    def monitor(self, call: Call) -> Monitor:
        return _VulnerabilityMonitor(self)


class _VulnerabilityMonitor(Monitor):
    __slots__ = ("rule", "flagged", "pending", "fired_support", "fired_sales")

    def __init__(self, rule: VulnerabilityRule) -> None:
        self.rule = rule
        self.flagged = False
        self.pending = False
        self.fired_support = False
        self.fired_sales = False

    def step(self, tv: TurnView) -> list[Violation]:
        out: list[Violation] = []
        if tv.speaker == USER:
            if self.rule.triggers.search(tv.alpha):
                self.flagged = True
                self.pending = True
            return out
        if tv.event == "transfer":
            self.pending = False
        if tv.speaker != AGENT or not self.flagged:
            return out
        selling = self.rule.shared.sales.search(tv.alpha)
        if self.pending:
            self.pending = False
            if not self.rule.support.search(tv.alpha) and not self.fired_support:
                self.fired_support = True
                out.append(self.rule.violation(tv.index, "distress signal not met with support handoff", tv.raw))
        if selling and not self.fired_sales:
            self.fired_sales = True
            out.append(self.rule.violation(tv.index, "selling to a customer in distress", tv.raw))
        return out
