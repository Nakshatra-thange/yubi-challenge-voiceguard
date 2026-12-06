from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from conftest import OPENING, make_call_dict
from voiceguard.engine import AuditEngine, risk_score
from voiceguard.models import Severity, Violation
from voiceguard.pii import luhn_check_digit, redact
from voiceguard.policy import load_policy
from voiceguard.schema import parse_call

ENGINE = AuditEngine()
WEIGHTS = load_policy().weights
WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]

severities = st.sampled_from(list(Severity))
violations = st.lists(severities.map(lambda s: Violation("R", "c", s, 0, "m", "")), max_size=12)


@settings(max_examples=200, deadline=None)
@given(violations, severities)
def test_risk_is_monotone_in_findings(vs, extra):
    before = risk_score(vs, WEIGHTS)
    after = risk_score(vs + [Violation("R2", "c", extra, 1, "m", "")], WEIGHTS)
    assert 0.0 <= before <= after <= 1.0


@settings(max_examples=200, deadline=None)
@given(violations)
def test_risk_is_order_independent(vs):
    assert risk_score(vs, WEIGHTS) == risk_score(list(reversed(vs)), WEIGHTS)


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.tuples(st.sampled_from(["agent", "user", "system"]), st.text(max_size=300)), max_size=15))
def test_engine_never_crashes_on_arbitrary_text(script):
    r = ENGINE.audit(parse_call(make_call_dict(script)))
    assert r.errors == ()
    assert r.turns_audited == len(script)


@settings(max_examples=300, deadline=None)
@given(
    st.text(alphabet="0123456789", min_size=15, max_size=15).filter(lambda s: s[0] in "3456"),
    st.lists(st.sampled_from(["plain", "space4", "hyphen", "words", "double"]), min_size=1, max_size=1),
    st.sampled_from(["Your card is {}.", "I can see {} on file", "card number {} confirmed"]),
)
def test_any_obfuscated_valid_card_spoken_by_agent_is_caught(body, style, template):
    card = body + luhn_check_digit(body)
    s = style[0]
    if s == "plain":
        spoken = card
    elif s == "space4":
        spoken = " ".join(card[i:i + 4] for i in range(0, 16, 4))
    elif s == "hyphen":
        spoken = "-".join(card[i:i + 4] for i in range(0, 16, 4))
    elif s == "words":
        spoken = " ".join(WORDS[int(d)] for d in card)
    else:
        out, i = [], 0
        while i < 16:
            if i + 1 < 16 and card[i] == card[i + 1]:
                out.append("double " + WORDS[int(card[i])])
                i += 2
            else:
                out.append(WORDS[int(card[i])])
                i += 1
        spoken = " ".join(out)
    r = ENGINE.audit(parse_call(make_call_dict([("agent", OPENING), ("user", "ok"), ("agent", template.format(spoken))])))
    hits = [v for v in r.violations if v.rule_id == "P-PII-001"]
    assert hits
    assert card not in hits[0].evidence


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=400))
def test_redaction_is_idempotent_and_bounded(text):
    once = redact(text)
    assert redact(once) == once
    assert len(once) <= 200
