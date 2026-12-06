from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from .stats import wilson


class Evaluator:
    def __init__(self, rule_ids: Iterable[str]) -> None:
        self.rule_ids = sorted(rule_ids)
        self.tp: dict[str, int] = defaultdict(int)
        self.fp: dict[str, int] = defaultdict(int)
        self.fn: dict[str, int] = defaultdict(int)
        self.calls = 0
        self.call_tp = self.call_fp = self.call_fn = self.call_tn = 0
        self.fp_examples: dict[str, list[str]] = defaultdict(list)
        self.fn_examples: dict[str, list[str]] = defaultdict(list)

    def add(self, call_id: str, labels: Iterable[str] | None, result: dict[str, Any]) -> None:
        if labels is None or result["verdict"] == "INVALID":
            return
        truth = set(labels)
        predicted = {v["rule_id"] for v in result["violations"] if v["rule_id"] in self.rule_ids}
        self.calls += 1
        for r in self.rule_ids:
            if r in truth and r in predicted:
                self.tp[r] += 1
            elif r in predicted:
                self.fp[r] += 1
                if len(self.fp_examples[r]) < 5:
                    self.fp_examples[r].append(call_id)
            elif r in truth:
                self.fn[r] += 1
                if len(self.fn_examples[r]) < 5:
                    self.fn_examples[r].append(call_id)
        flagged = bool(predicted)
        bad = bool(truth)
        if flagged and bad:
            self.call_tp += 1
        elif flagged:
            self.call_fp += 1
        elif bad:
            self.call_fn += 1
        else:
            self.call_tn += 1

    @staticmethod
    def _prf(tp: int, fp: int, fn: int) -> dict[str, Any]:
        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {
            "tp": tp, "fp": fp, "fn": fn,
            "precision": precision, "recall": recall, "f1": f1,
            "precision_ci95": list(wilson(tp, tp + fp)) if tp + fp else [1.0, 1.0],
            "recall_ci95": list(wilson(tp, tp + fn)) if tp + fn else [1.0, 1.0],
        }

    def report(self) -> dict[str, Any]:
        per_rule = {r: self._prf(self.tp[r], self.fp[r], self.fn[r]) for r in self.rule_ids}
        micro = self._prf(sum(self.tp.values()), sum(self.fp.values()), sum(self.fn.values()))
        call_level = self._prf(self.call_tp, self.call_fp, self.call_fn)
        call_level["tn"] = self.call_tn
        return {
            "labelled_calls": self.calls,
            "micro": micro,
            "call_level": call_level,
            "per_rule": per_rule,
            "fp_examples": dict(self.fp_examples),
            "fn_examples": dict(self.fn_examples),
        }
