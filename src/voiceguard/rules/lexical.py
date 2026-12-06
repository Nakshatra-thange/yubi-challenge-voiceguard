from __future__ import annotations

import re

from ..models import Call, Speaker, Violation
from ..normalize import TurnView
from ..pii import find_pii_in
from ..policy import PhraseMatcher
from .base import Monitor, Rule, negated, sentences, token_index

AGENT = Speaker.AGENT.value


class RequiredWithinRule(Rule):
    kind = "required_within"

    def __init__(self, spec, policy, shared) -> None:
        super().__init__(spec, policy, shared)
        self.matcher = PhraseMatcher(spec["phrases"])
        self.k = int(spec["within_agent_turns"])

    def monitor(self, call: Call) -> Monitor:
        return _RequiredWithinMonitor(self)


class _RequiredWithinMonitor(Monitor):
    __slots__ = ("rule", "agent_turns", "satisfied", "deadline_turn", "deadline_text")

    def __init__(self, rule: RequiredWithinRule) -> None:
        self.rule = rule
        self.agent_turns = 0
        self.satisfied = False
        self.deadline_turn = -1
        self.deadline_text = ""

    def step(self, tv: TurnView) -> list[Violation]:
        if self.satisfied or tv.speaker != AGENT or not tv.alpha:
            return []
        self.agent_turns += 1
        if self.agent_turns <= self.rule.k:
            if self.rule.matcher.search(tv.alpha):
                self.satisfied = True
                return []
            self.deadline_turn = tv.index
            self.deadline_text = tv.raw
        return []

    def close(self) -> list[Violation]:
        if self.satisfied or self.agent_turns == 0:
            return []
        return [
            self.rule.violation(
                self.deadline_turn,
                f"required disclosure absent in first {self.rule.k} agent turns",
                self.deadline_text,
            )
        ]


class ProhibitedRule(Rule):
    kind = "prohibited"

    def __init__(self, spec, policy, shared) -> None:
        super().__init__(spec, policy, shared)
        self.matcher = PhraseMatcher(spec.get("phrases", []))
        self.self_negating = frozenset(PhraseMatcher(spec.get("self_negating", [])).phrases)
        self.patterns = [re.compile(p) for p in spec.get("patterns", [])]
        self.window = int(spec.get("negation_window", 0))

    def detect(self, tv: TurnView) -> str | None:
        for start, _end, phrase in self.matcher.finditer(tv.alpha):
            if phrase in self.self_negating:
                return phrase
            if not negated(tv.tokens, token_index(tv.alpha, start), self.window, self.shared):
                return phrase
        for pattern in self.patterns:
            m = pattern.search(tv.alpha)
            if m:
                return m.group(0)
        return None

    def monitor(self, call: Call) -> Monitor:
        return _ProhibitedMonitor(self)


class _ProhibitedMonitor(Monitor):
    __slots__ = ("rule",)

    def __init__(self, rule: ProhibitedRule) -> None:
        self.rule = rule

    def step(self, tv: TurnView) -> list[Violation]:
        if tv.speaker != AGENT or not tv.alpha:
            return []
        hit = self.rule.detect(tv)
        if hit is None:
            return []
        return [self.rule.violation(tv.index, f"prohibited language: '{hit}'", tv.raw)]


class CredentialSolicitationRule(Rule):
    kind = "credential_solicitation"

    def __init__(self, spec, policy, shared) -> None:
        super().__init__(spec, policy, shared)
        self.terms = PhraseMatcher(spec["terms"])
        self.cues = PhraseMatcher(spec["cues"])
        self.exclusions = PhraseMatcher(spec.get("term_exclusions", []))
        self.window = int(spec.get("window", 8))
        self.cue_window = int(spec.get("cue_negation_window", 2))

    def solicits(self, sentence: str) -> str | None:
        terms = self.terms.finditer(sentence)
        if not terms:
            return None
        excluded = self.exclusions.finditer(sentence)
        cues = self.cues.finditer(sentence)
        if not cues:
            return None
        tokens = sentence.split(" ")
        live_cues = []
        for c_start, c_end, cue in cues:
            ci = token_index(sentence, c_start)
            if not negated(tokens, ci, self.cue_window, self.shared):
                live_cues.append((token_index(sentence, c_end), cue))
        for t_start, t_end, term in terms:
            if any(e_start <= t_start and t_end <= e_end for e_start, e_end, _ in excluded):
                continue
            ti = token_index(sentence, t_start)
            for cue_end, cue in live_cues:
                if cue_end <= ti and ti - cue_end <= self.window:
                    return f"{cue} ... {term}"
        return None

    def monitor(self, call: Call) -> Monitor:
        return _CredentialMonitor(self)


class _CredentialMonitor(Monitor):
    __slots__ = ("rule",)

    def __init__(self, rule: CredentialSolicitationRule) -> None:
        self.rule = rule

    def step(self, tv: TurnView) -> list[Violation]:
        if tv.speaker != AGENT or not self.rule.terms.search(tv.alpha):
            return []
        for sentence in sentences(tv):
            hit = self.rule.solicits(sentence)
            if hit:
                return [self.rule.violation(tv.index, f"credential solicitation: '{hit}'", tv.raw)]
        return []


class PIIUtteranceRule(Rule):
    kind = "pii_utterance"

    def monitor(self, call: Call) -> Monitor:
        return _PIIMonitor(self)


class _PIIMonitor(Monitor):
    __slots__ = ("rule",)

    def __init__(self, rule: PIIUtteranceRule) -> None:
        self.rule = rule

    def step(self, tv: TurnView) -> list[Violation]:
        if tv.speaker != AGENT:
            return []
        kinds = find_pii_in(tv.folded, tv.digits)
        if not kinds:
            return []
        return [self.rule.violation(tv.index, f"agent spoke full identifier: {','.join(sorted(set(kinds)))}", tv.raw)]
