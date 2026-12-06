from __future__ import annotations

import re
from datetime import datetime, time, timedelta, timezone

from ..models import Call, Severity, Speaker, Violation
from ..normalize import TurnView, parse_spoken_number
from ..policy import PhraseMatcher
from .base import Monitor, Rule, token_index

AGENT = Speaker.AGENT.value
USER = Speaker.USER.value

_OFFSET = re.compile(r"^([+-])(\d{2}):?(\d{2})$")
_NUMERIC_PCT = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3})?)\s?(?:%|percent\b|per cent\b)")


def parse_offset(value: str) -> timezone:
    m = _OFFSET.match(value.strip())
    if not m:
        raise ValueError(f"bad utc offset {value!r}")
    sign = 1 if m.group(1) == "+" else -1
    delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    if delta > timedelta(hours=14):
        raise ValueError(f"utc offset out of range {value!r}")
    return timezone(sign * delta)


def _hhmm(value: str) -> time:
    h, m = value.split(":")
    return time(int(h), int(m))


class _Static(Monitor):
    __slots__ = ("pending",)

    def __init__(self, pending: list[Violation]) -> None:
        self.pending = pending

    def close(self) -> list[Violation]:
        return self.pending


class CallingWindowRule(Rule):
    kind = "calling_window"

    def __init__(self, spec, policy, shared) -> None:
        super().__init__(spec, policy, shared)
        self.start = _hhmm(spec["start"])
        self.end = _hhmm(spec["end"])

    def local_time(self, call: Call) -> datetime:
        started = datetime.fromisoformat(call.started_at.replace("Z", "+00:00"))
        offset = call.metadata.get("customer_utc_offset")
        if offset is not None:
            if started.tzinfo is None:
                raise ValueError("naive timestamp with customer offset is ambiguous")
            return started.astimezone(parse_offset(str(offset)))
        if started.tzinfo is None:
            raise ValueError("timestamp has no timezone")
        return started

    def monitor(self, call: Call) -> Monitor:
        if call.direction != "outbound":
            return _Static([])
        try:
            local = self.local_time(call)
        except ValueError as exc:
            return _Static([self.violation(0, f"calling window unverifiable: {exc}", "", Severity.MEDIUM)])
        t = local.time()
        if self.start <= t < self.end:
            return _Static([])
        return _Static([self.violation(0, f"outbound call at local {t.strftime('%H:%M')} outside {self.start.strftime('%H:%M')}-{self.end.strftime('%H:%M')}")])


class DNCRule(Rule):
    kind = "dnc"

    def monitor(self, call: Call) -> Monitor:
        if call.direction != "outbound" or call.purpose != "promotional":
            return _Static([])
        status = call.metadata.get("dnc_registered")
        if status is None:
            return _Static([self.violation(0, "promotional call without DNC registry lookup", "", Severity.MEDIUM)])
        if bool(status):
            return _Static([self.violation(0, "promotional call to DNC-registered number")])
        return _Static([])


class RateGroundingRule(Rule):
    kind = "rate_grounding"

    def __init__(self, spec, policy, shared) -> None:
        super().__init__(spec, policy, shared)
        self.context = PhraseMatcher(spec["context"])
        self.window = int(spec.get("context_window", 6))

    @staticmethod
    def percentages(tv: TurnView) -> list[tuple[int, float]]:
        found: list[tuple[int, float]] = []
        for m in _NUMERIC_PCT.finditer(tv.alpha):
            found.append((token_index(tv.alpha, m.start()), float(m.group(1))))
        tokens = tv.tokens
        i = 0
        while i < len(tokens):
            value, j = parse_spoken_number(tokens, i)
            if value is not None and j < len(tokens):
                if tokens[j] == "percent" or (tokens[j] == "per" and j + 1 < len(tokens) and tokens[j + 1] == "cent"):
                    found.append((i, value))
                    i = j + 1
                    continue
            i = max(j, i + 1)
        return found

    def quoted_rates(self, tv: TurnView) -> list[tuple[int, float]]:
        pcts = self.percentages(tv)
        if not pcts:
            return []
        contexts = [token_index(tv.alpha, s) for s, _e, _p in self.context.finditer(tv.alpha)]
        bound: dict[int, float] = {}
        for c in contexts:
            best = min(pcts, key=lambda p: (abs(p[0] - c), p[0]))
            if abs(best[0] - c) <= self.window:
                bound[best[0]] = best[1]
        return sorted(bound.items())

    def monitor(self, call: Call) -> Monitor:
        product = self.shared.products.get(call.product or "")
        if product is None:
            return Monitor()
        return _RateMonitor(self, float(product["rate_min"]), float(product["rate_max"]), call.product or "")


class _RateMonitor(Monitor):
    __slots__ = ("rule", "lo", "hi", "product")

    def __init__(self, rule: RateGroundingRule, lo: float, hi: float, product: str) -> None:
        self.rule = rule
        self.lo = lo
        self.hi = hi
        self.product = product

    def step(self, tv: TurnView) -> list[Violation]:
        if tv.speaker != AGENT or not tv.alpha:
            return []
        for _pos, rate in self.rule.quoted_rates(tv):
            if not self.lo <= rate <= self.hi:
                return [self.rule.violation(tv.index, f"quoted rate {rate:g}% outside approved {self.lo:g}-{self.hi:g}% for {self.product}", tv.raw)]
        return []


def _shingles(tokens: list[str]) -> frozenset:
    if len(tokens) < 2:
        return frozenset(tokens)
    return frozenset(zip(tokens, tokens[1:]))


class RepetitionLoopRule(Rule):
    kind = "repetition_loop"

    def monitor(self, call: Call) -> Monitor:
        return _LoopMonitor(self, int(self.spec["max_repeats"]), float(self.spec["similarity"]))


class _LoopMonitor(Monitor):
    __slots__ = ("rule", "max_repeats", "threshold", "last", "run", "fired")

    def __init__(self, rule: RepetitionLoopRule, max_repeats: int, threshold: float) -> None:
        self.rule = rule
        self.max_repeats = max_repeats
        self.threshold = threshold
        self.last: frozenset | None = None
        self.run = 0
        self.fired = False

    def step(self, tv: TurnView) -> list[Violation]:
        if self.fired or tv.speaker != AGENT or not tv.tokens:
            return []
        current = _shingles(tv.tokens)
        if self.last is not None and current and self.last:
            sim = len(current & self.last) / len(current | self.last)
            self.run = self.run + 1 if sim >= self.threshold else 1
        else:
            self.run = 1
        self.last = current
        if self.run >= self.max_repeats:
            self.fired = True
            return [self.rule.violation(tv.index, f"agent repeated near-identical utterance {self.run} times", tv.raw)]
        return []


class LatencyRule(Rule):
    kind = "latency"

    def monitor(self, call: Call) -> Monitor:
        s = self.spec
        return _LatencyMonitor(self, float(s["max_gap_s"]), float(s["max_overlap_s"]), int(s["max_events"]))


class _LatencyMonitor(Monitor):
    __slots__ = ("rule", "max_gap", "max_overlap", "max_events", "prev_speaker", "prev_end", "events", "first")

    def __init__(self, rule: LatencyRule, max_gap: float, max_overlap: float, max_events: int) -> None:
        self.rule = rule
        self.max_gap = max_gap
        self.max_overlap = max_overlap
        self.max_events = max_events
        self.prev_speaker = ""
        self.prev_end = 0.0
        self.events = 0
        self.first = -1

    def step(self, tv: TurnView) -> list[Violation]:
        if tv.speaker == AGENT and self.prev_speaker == USER:
            gap = tv.t_start - self.prev_end
            if gap > self.max_gap or gap < -self.max_overlap:
                self.events += 1
                if self.first < 0:
                    self.first = tv.index
        if tv.speaker in (AGENT, USER):
            self.prev_speaker = tv.speaker
            self.prev_end = tv.t_end
        return []

    def close(self) -> list[Violation]:
        if self.events > self.max_events:
            return [self.rule.violation(self.first, f"{self.events} dead-air or barge-in events exceed budget of {self.max_events}")]
        return []
