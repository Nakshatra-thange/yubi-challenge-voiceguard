import json
import re

import pytest

from conftest import OPENING, make_call_dict
from voiceguard.engine import AuditEngine, risk_score, verdict_for
from voiceguard.generator import ALL_RULES, CallGenerator, write_corpus
from voiceguard.models import Severity, Verdict
from voiceguard.normalize import digit_view, fold
from voiceguard.pii import is_aadhaar, is_card
from voiceguard.pipeline import run_audit
from voiceguard.policy import load_policy
from voiceguard.rules import Monitor, Rule, build_rules
from voiceguard.schema import parse_call

_LONG_RUN = re.compile(r"\d{12,19}")


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    path = tmp_path_factory.mktemp("corpus") / "calls.jsonl"
    write_corpus(path, 3000, seed=123)
    return path


def _leaks_identifier(text: str) -> bool:
    for m in _LONG_RUN.finditer(digit_view(fold(text))):
        n = m.group(0)
        if is_card(n) or is_aadhaar(n):
            return True
    return False


def test_every_input_line_yields_exactly_one_result(tmp_path):
    good = make_call_dict([("agent", OPENING)], call_id="ok-1")
    lines = [
        json.dumps(good),
        "{not json",
        json.dumps({"call_id": "bad-schema", "turns": "nope"}),
        "",
        json.dumps(good),
        json.dumps([1, 2, 3]),
        json.dumps(make_call_dict([("agent", OPENING)], call_id="ok-2")),
    ]
    src = tmp_path / "in.jsonl"
    src.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = run_audit(src, tmp_path / "out", workers=1)
    results = [json.loads(l) for l in (tmp_path / "out" / "results.jsonl").read_text().splitlines()]
    ids = [r["call_id"] for r in results]
    assert len(ids) == len(set(ids))
    assert summary["throughput"]["inputs"] == 6
    assert summary["throughput"]["duplicates_dropped"] == 1
    assert sorted(ids) == sorted(["ok-1", "line-2", "bad-schema", "line-6", "ok-2"])
    invalid = {r["call_id"] for r in results if r["verdict"] == "INVALID"}
    assert invalid == {"line-2", "bad-schema", "line-6"}


def test_results_are_identical_across_worker_counts(corpus, tmp_path):
    one = run_audit(corpus, tmp_path / "w1", workers=1, chunk_size=97)
    many = run_audit(corpus, tmp_path / "w3", workers=3, chunk_size=211)
    assert one["results_sha256"] == many["results_sha256"]
    assert (tmp_path / "w1" / "results.jsonl").read_text().count("\n") == 3000


def test_no_full_identifier_ever_leaves_the_auditor(corpus, tmp_path):
    run_audit(corpus, tmp_path / "out", workers=2)
    for name in ("results.jsonl", "review_queue.jsonl", "summary.json"):
        text = (tmp_path / "out" / name).read_text(encoding="utf-8")
        for line in text.splitlines():
            assert not _leaks_identifier(line), f"identifier leaked in {name}"


def test_corpus_actually_contains_identifiers(corpus):
    text = corpus.read_text(encoding="utf-8")
    assert any(_leaks_identifier(line) for line in text.splitlines())


def test_ground_truth_labels_do_not_influence_verdicts(corpus, engine):
    for line in corpus.read_text(encoding="utf-8").splitlines()[:300]:
        obj = json.loads(line)
        a = engine.audit(parse_call(obj)).to_dict()
        obj["_labels"] = list(ALL_RULES)
        b = engine.audit(parse_call(obj)).to_dict()
        a.pop("audit_ns"), b.pop("audit_ns")
        assert a == b


def test_verdict_is_a_function_of_max_severity(corpus, tmp_path):
    run_audit(corpus, tmp_path / "out", workers=1)
    for line in (tmp_path / "out" / "results.jsonl").read_text().splitlines():
        r = json.loads(line)
        sev = {Severity[v["severity"]] for v in r["violations"]}
        worst = max(sev) if sev else None
        expected = "PASS" if worst is None or worst == Severity.LOW else ("REVIEW" if worst == Severity.MEDIUM else "FAIL")
        assert r["verdict"] == expected
        assert 0.0 <= r["risk_score"] <= 1.0
        assert r["policy_hash"] == load_policy().policy_hash


def test_critical_findings_never_pass():
    from voiceguard.models import Violation
    for sev in (Severity.HIGH, Severity.CRITICAL):
        v = Violation("X", "c", sev, 0, "m", "")
        assert verdict_for([v]) is Verdict.FAIL


class _Exploding(Rule):
    kind = "exploding"

    def monitor(self, call):
        class M(Monitor):
            def step(self, tv):
                raise RuntimeError("boom")
        return M()


def test_engine_fails_closed_when_a_rule_crashes():
    policy = load_policy()
    rules = build_rules(policy)
    rules.append(_Exploding({"id": "X-BOOM", "kind": "exploding", "category": "test", "severity": "LOW"}, policy, rules[0].shared))
    eng = AuditEngine(policy, rules)
    r = eng.audit(parse_call(make_call_dict([("agent", OPENING), ("user", "hi"), ("agent", "Anything else?")])))
    assert r.verdict is Verdict.REVIEW
    assert r.errors == ("X-BOOM:step:RuntimeError",)
    assert any(v.rule_id == "ENGINE-ERR" for v in r.violations)


def test_policy_change_changes_hash():
    a = load_policy()
    raw = json.loads(json.dumps(a.raw))
    raw["rules"][0]["within_agent_turns"] = 3
    from voiceguard.policy import policy_from_dict
    assert policy_from_dict(raw).policy_hash != a.policy_hash


def test_generator_is_deterministic():
    a = [CallGenerator(seed=5).generate_call(i) for i in range(50)]
    g = CallGenerator(seed=5)
    b = [g.generate_call(i) for i in range(50)]
    assert a[0] == b[0]
    assert json.dumps(list(CallGenerator(seed=5).stream(50))) == json.dumps(list(CallGenerator(seed=5).stream(50)))


def test_violations_point_at_real_turns(corpus, engine):
    for line in corpus.read_text(encoding="utf-8").splitlines()[:500]:
        call = parse_call(json.loads(line))
        r = engine.audit(call)
        for v in r.violations:
            assert -1 <= v.turn_index < max(1, len(call.turns))


def test_risk_score_is_bounded_and_ordered():
    from voiceguard.models import Violation
    w = load_policy().weights
    low = risk_score([Violation("a", "c", Severity.LOW, 0, "m", "")], w)
    crit = risk_score([Violation("a", "c", Severity.CRITICAL, 0, "m", "")], w)
    assert 0 < low < crit < 1


@pytest.mark.parametrize("text", [
    "g." * 20000 + "x",
    "a." * 20000 + "@",
    "one two " * 10000 + "onex",
    "1 " * 30000,
    "no " * 20000 + "guaranteed returns",
    "share otp " * 10000,
    "rate 5% " * 5000,
    "​" * 50000,
])
def test_pathological_turns_audit_in_linear_time(engine, text):
    import time
    call = parse_call({"call_id": "stress", "started_at": "2026-11-10T11:00:00+05:30", "direction": "inbound",
                       "turns": [{"speaker": "agent", "text": text, "t_start": 0, "t_end": 1}]})
    t0 = time.perf_counter()
    r = engine.audit(call)
    assert time.perf_counter() - t0 < 1.0
    assert r.errors == ()
