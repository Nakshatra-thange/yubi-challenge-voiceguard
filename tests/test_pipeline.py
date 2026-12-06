import json

import pytest

from voiceguard.cli import main
from voiceguard.policy import PolicyError, load_policy, policy_from_dict
from voiceguard.schema import SchemaError, parse_call
from voiceguard.stats import percentile, two_proportion_z, wilson


def test_end_to_end_run_detects_injected_regression(tmp_path, capsys):
    out = tmp_path / "run"
    code = main(["run", "--calls", "6000", "--seed", "3", "--out", str(out), "--workers", "2",
                 "--min-precision", "0.9", "--min-recall", "0.85"])
    assert code == 0
    summary = json.loads((out / "summary.json").read_text())
    assert summary["throughput"]["audited"] == 6000
    assert (out / "dashboard.html").read_text().startswith("<!DOCTYPE html>")
    rc = next(v for v in summary["versions"] if v["version"] == "v1.5.0-rc1")
    assert {a["scope"] for a in rc["alerts"]} & {"P-PROM-001", "P-RATE-001"}
    base = next(v for v in summary["versions"] if v["baseline"])
    assert base["alerts"] == []
    ev = summary["evaluation"]
    assert ev["micro"]["precision"] > 0.9
    assert ev["micro"]["recall"] > 0.85


def test_audit_command_on_external_file(tmp_path):
    src = tmp_path / "calls.jsonl"
    main(["generate", "--calls", "200", "--seed", "9", "--out", str(src)])
    code = main(["audit", "--input", str(src), "--out", str(tmp_path / "a"), "--workers", "1"])
    assert code == 0
    assert len((tmp_path / "a" / "results.jsonl").read_text().splitlines()) == 200


def test_review_queue_contains_every_failure(tmp_path):
    main(["run", "--calls", "1500", "--seed", "4", "--out", str(tmp_path), "--workers", "1"])
    fails = {json.loads(l)["call_id"] for l in (tmp_path / "results.jsonl").read_text().splitlines()
             if json.loads(l)["verdict"] == "FAIL"}
    queued = {json.loads(l)["call_id"] for l in (tmp_path / "review_queue.jsonl").read_text().splitlines()
              if json.loads(l)["reason"] == "fail"}
    assert fails == queued
    assert any(json.loads(l)["reason"] == "qa_sample" for l in (tmp_path / "review_queue.jsonl").read_text().splitlines())


@pytest.mark.parametrize("mutate, message", [
    (lambda p: p["rules"].append(dict(p["rules"][0])), "duplicate rule id"),
    (lambda p: p["rules"][0].update(severity="FATAL"), "unknown severity"),
    (lambda p: p["severity_weights"].update(LOW=0.9), "monotonic"),
    (lambda p: p["products"]["home_loan"].update(rate_min=50), "rate_min > rate_max"),
    (lambda p: p["rules"][2]["patterns"].append("(unclosed"), "bad pattern"),
    (lambda p: p.pop("rules"), "missing key"),
])
def test_invalid_policies_are_rejected(mutate, message):
    raw = json.loads(json.dumps(load_policy().raw))
    mutate(raw)
    with pytest.raises(PolicyError, match=message):
        policy_from_dict(raw)


def test_unknown_rule_kind_is_rejected():
    from voiceguard.rules import build_rules
    raw = json.loads(json.dumps(load_policy().raw))
    raw["rules"][0]["kind"] = "telepathy"
    with pytest.raises(PolicyError, match="unknown rule kind"):
        build_rules(policy_from_dict(raw))


@pytest.mark.parametrize("obj, message", [
    ({}, "call_id"),
    ({"call_id": "x", "started_at": "yesterday", "direction": "outbound", "turns": []}, "ISO-8601"),
    ({"call_id": "x", "started_at": "2026-01-01T10:00:00Z", "direction": "sideways", "turns": []}, "direction"),
    ({"call_id": "x", "started_at": "2026-01-01T10:00:00Z", "direction": "inbound",
      "turns": [{"speaker": "alien", "text": "", "t_start": 0, "t_end": 1}]}, "unknown speaker"),
    ({"call_id": "x", "started_at": "2026-01-01T10:00:00Z", "direction": "inbound",
      "turns": [{"speaker": "agent", "text": "", "t_start": 2, "t_end": 1}]}, "ends before"),
    ({"call_id": "x", "started_at": "2026-01-01T10:00:00Z", "direction": "inbound",
      "turns": [{"speaker": "agent", "text": "", "t_start": 5, "t_end": 6},
                {"speaker": "user", "text": "", "t_start": 1, "t_end": 2}]}, "chronological"),
    ({"call_id": "x", "started_at": "2026-01-01T10:00:00Z", "direction": "inbound",
      "turns": [{"speaker": "agent", "text": "", "t_start": float("nan"), "t_end": 1}]}, "finite"),
    ({"call_id": "x", "started_at": "2026-01-01T10:00:00Z", "direction": "inbound",
      "turns": [{"speaker": "agent", "text": "", "t_start": True, "t_end": 1}]}, "number"),
])
def test_schema_rejections(obj, message):
    with pytest.raises(SchemaError, match=message):
        parse_call(obj)


def test_wilson_interval_properties():
    lo, hi = wilson(0, 100)
    assert lo == 0.0 and 0 < hi < 0.05
    lo, hi = wilson(50, 100)
    assert lo < 0.5 < hi
    assert wilson(0, 0) == (0.0, 1.0)
    narrow = wilson(500, 1000)
    wide = wilson(50, 100)
    assert narrow[1] - narrow[0] < wide[1] - wide[0]


def test_two_proportion_z_sign_and_scale():
    assert two_proportion_z(10, 1000, 10, 1000) == 0
    assert two_proportion_z(10, 1000, 40, 1000) > 3.5
    assert two_proportion_z(40, 1000, 10, 1000) < 0


def test_percentile():
    assert percentile([1, 2, 3, 4], 0.5) == 2.5
    assert percentile([], 0.9) == 0.0
    assert percentile([7], 0.99) == 7.0
