from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any


def wilson(successes: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n <= 0:
        return 0.0, 1.0
    p = successes / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def two_proportion_z(x1: int, n1: int, x2: int, n2: int) -> float:
    if n1 == 0 or n2 == 0:
        return 0.0
    p = (x1 + x2) / (n1 + n2)
    se = math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2))
    if se == 0:
        return 0.0
    return (x2 / n2 - x1 / n1) / se


def percentile(sorted_values: list[float], q: float) -> float:
    if not sorted_values:
        return 0.0
    k = (len(sorted_values) - 1) * q
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return float(sorted_values[int(k)])
    return float(sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo))


@dataclass
class VersionStats:
    calls: int = 0
    fails: int = 0
    reviews: int = 0
    rule_calls: dict[str, int] = field(default_factory=lambda: defaultdict(int))


class Aggregator:
    def __init__(self, alert_z: float = 3.5) -> None:
        self.alert_z = alert_z
        self.verdicts: dict[str, int] = defaultdict(int)
        self.rule_calls: dict[str, int] = defaultdict(int)
        self.rule_severity: dict[str, str] = {}
        self.versions: dict[str, VersionStats] = defaultdict(VersionStats)
        self.agents: dict[str, VersionStats] = defaultdict(VersionStats)
        self.user_pii_calls = 0
        self.turns = 0
        self.engine_errors = 0

    def add(self, result: dict[str, Any]) -> None:
        verdict = result["verdict"]
        self.verdicts[verdict] += 1
        if verdict == "INVALID":
            return
        self.turns += result["turns_audited"]
        if result["user_pii_disclosures"]:
            self.user_pii_calls += 1
        if result["errors"]:
            self.engine_errors += 1
        rules = {v["rule_id"] for v in result["violations"]}
        for v in result["violations"]:
            self.rule_severity.setdefault(v["rule_id"], v["severity"])
        for bucket in (self.versions[result["agent_version"]], self.agents[result["agent_id"]]):
            bucket.calls += 1
            bucket.fails += verdict == "FAIL"
            bucket.reviews += verdict == "REVIEW"
            for r in rules:
                bucket.rule_calls[r] += 1
        for r in rules:
            self.rule_calls[r] += 1

    @property
    def audited(self) -> int:
        return sum(n for v, n in self.verdicts.items() if v != "INVALID")

    def baseline_version(self) -> str | None:
        if not self.versions:
            return None
        return max(self.versions.items(), key=lambda kv: (kv[1].calls, kv[0]))[0]

    def version_report(self) -> list[dict[str, Any]]:
        base = self.baseline_version()
        out = []
        for name in sorted(self.versions):
            s = self.versions[name]
            lo, hi = wilson(s.fails, s.calls)
            row: dict[str, Any] = {
                "version": name,
                "calls": s.calls,
                "fail_rate": s.fails / s.calls if s.calls else 0.0,
                "fail_ci95": [lo, hi],
                "baseline": name == base,
                "alerts": [],
            }
            if base and name != base:
                b = self.versions[base]
                z = two_proportion_z(b.fails, b.calls, s.fails, s.calls)
                row["fail_rate_z_vs_baseline"] = z
                if z > self.alert_z:
                    row["alerts"].append({"scope": "fail_rate", "z": round(z, 2)})
                for rule in sorted(set(b.rule_calls) | set(s.rule_calls)):
                    zr = two_proportion_z(b.rule_calls.get(rule, 0), b.calls, s.rule_calls.get(rule, 0), s.calls)
                    if zr > self.alert_z:
                        row["alerts"].append({
                            "scope": rule,
                            "z": round(zr, 2),
                            "baseline_rate": b.rule_calls.get(rule, 0) / b.calls,
                            "candidate_rate": s.rule_calls.get(rule, 0) / s.calls,
                        })
            out.append(row)
        return out

    def rule_report(self) -> list[dict[str, Any]]:
        n = self.audited
        rows = []
        for rule in sorted(self.rule_calls, key=lambda r: (-self.rule_calls[r], r)):
            k = self.rule_calls[rule]
            lo, hi = wilson(k, n)
            rows.append({"rule_id": rule, "severity": self.rule_severity.get(rule, ""), "calls": k,
                         "rate": k / n if n else 0.0, "ci95": [lo, hi]})
        return rows

    def agent_report(self, top: int = 10) -> list[dict[str, Any]]:
        rows = []
        for name, s in self.agents.items():
            lo, hi = wilson(s.fails, s.calls)
            rows.append({"agent_id": name, "calls": s.calls, "fail_rate": s.fails / s.calls if s.calls else 0.0,
                         "fail_ci95": [lo, hi]})
        rows.sort(key=lambda r: (-r["fail_ci95"][0], r["agent_id"]))
        return rows[:top]
