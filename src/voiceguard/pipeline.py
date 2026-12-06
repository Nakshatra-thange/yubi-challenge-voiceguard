from __future__ import annotations

import hashlib
import json
import os
import time
import zlib
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

from .engine import AuditEngine
from .evaluate import Evaluator
from .policy import Policy, load_policy, policy_from_dict
from .schema import SchemaError, parse_call
from .stats import Aggregator, percentile

QA_SAMPLE_PER_10K = 100

_ENGINE: AuditEngine | None = None


def _init_worker(policy_raw: dict[str, Any]) -> None:
    global _ENGINE
    _ENGINE = AuditEngine(policy_from_dict(policy_raw))


def invalid_result(call_id: str, reason: str, policy_hash: str) -> dict[str, Any]:
    return {
        "call_id": call_id,
        "agent_id": "unknown",
        "agent_version": "unknown",
        "verdict": "INVALID",
        "risk_score": 1.0,
        "violations": [],
        "turns_audited": 0,
        "user_pii_disclosures": 0,
        "policy_hash": policy_hash,
        "audit_ns": 0,
        "errors": [reason[:300]],
    }


def audit_line(engine: AuditEngine, lineno: int, line: str) -> tuple[dict[str, Any], list[str] | None]:
    call_id = f"line-{lineno}"
    labels = None
    try:
        obj = json.loads(line)
        if isinstance(obj, dict):
            if isinstance(obj.get("call_id"), str) and obj["call_id"].strip():
                call_id = obj["call_id"]
            raw_labels = obj.get("_labels")
            if isinstance(raw_labels, list):
                labels = [str(x) for x in raw_labels]
        call = parse_call(obj)
    except (json.JSONDecodeError, SchemaError, ValueError, TypeError) as exc:
        return invalid_result(call_id, f"{type(exc).__name__}: {exc}", engine.policy.policy_hash), labels
    return engine.audit(call).to_dict(), labels


def _audit_chunk(chunk: list[tuple[int, str]]) -> list[tuple[int, dict[str, Any], list[str] | None]]:
    assert _ENGINE is not None
    out = []
    for lineno, line in chunk:
        result, labels = audit_line(_ENGINE, lineno, line)
        out.append((lineno, result, labels))
    return out


def _chunks(lines: Iterable[str], size: int) -> Iterator[list[tuple[int, str]]]:
    chunk: list[tuple[int, str]] = []
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        chunk.append((lineno, line))
        if len(chunk) >= size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk


def _bounded_map(pool: ProcessPoolExecutor, chunks: Iterator[list[tuple[int, str]]], window: int):
    pending: deque = deque()
    for chunk in chunks:
        pending.append(pool.submit(_audit_chunk, chunk))
        if len(pending) >= window:
            yield pending.popleft().result()
    while pending:
        yield pending.popleft().result()


def _round_floats(obj: Any) -> Any:
    if isinstance(obj, float):
        return round(obj, 6)
    if isinstance(obj, dict):
        return {k: _round_floats(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_round_floats(v) for v in obj]
    return obj


def canonical(result: dict[str, Any]) -> str:
    stripped = {k: v for k, v in result.items() if k != "audit_ns"}
    return json.dumps(stripped, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def qa_sampled(call_id: str) -> bool:
    return zlib.crc32(call_id.encode("utf-8")) % 10_000 < QA_SAMPLE_PER_10K


@dataclass
class RunStats:
    inputs: int = 0
    duplicates: int = 0
    blank_lines: int = 0
    wall_s: float = 0.0
    audit_us: list[float] = field(default_factory=list)
    digest: str = ""


def run_audit(
    input_path: str | Path,
    out_dir: str | Path,
    policy: Policy | None = None,
    workers: int | None = None,
    chunk_size: int = 500,
    rule_ids: Iterable[str] | None = None,
) -> dict[str, Any]:
    policy = policy or load_policy()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    workers = max(1, workers or os.cpu_count() or 1)
    agg = Aggregator()
    evaluator = Evaluator(rule_ids or [r["id"] for r in policy.rules])
    stats = RunStats()
    seen: set[str] = set()
    hasher = hashlib.sha256()
    review_rows: list[dict[str, Any]] = []
    t0 = time.perf_counter()

    def consume(batch: list[tuple[int, dict[str, Any], list[str] | None]], results_fh, review_fh) -> None:
        for lineno, result, labels in batch:
            stats.inputs += 1
            cid = result["call_id"]
            if cid in seen:
                stats.duplicates += 1
                continue
            seen.add(cid)
            line = canonical(result)
            hasher.update(line.encode("utf-8"))
            hasher.update(b"\n")
            results_fh.write(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
            results_fh.write("\n")
            agg.add(result)
            evaluator.add(cid, labels, result)
            if result["verdict"] != "INVALID":
                stats.audit_us.append(result["audit_ns"] / 1000.0)
            reason = None
            if result["verdict"] in ("FAIL", "REVIEW", "INVALID"):
                reason = result["verdict"].lower()
            elif qa_sampled(cid):
                reason = "qa_sample"
            if reason:
                row = {
                    "call_id": cid,
                    "reason": reason,
                    "risk_score": result["risk_score"],
                    "agent_version": result["agent_version"],
                    "rules": sorted({v["rule_id"] for v in result["violations"]}),
                }
                review_fh.write(json.dumps(row, separators=(",", ":")))
                review_fh.write("\n")
                if reason in ("fail", "review"):
                    review_rows.append({**row, "violations": result["violations"][:4]})

    with open(input_path, "r", encoding="utf-8") as src, \
            open(out / "results.jsonl", "w", encoding="utf-8") as results_fh, \
            open(out / "review_queue.jsonl", "w", encoding="utf-8") as review_fh:
        if workers == 1:
            _init_worker(policy.raw)
            for chunk in _chunks(src, chunk_size):
                consume(_audit_chunk(chunk), results_fh, review_fh)
        else:
            with ProcessPoolExecutor(max_workers=workers, initializer=_init_worker, initargs=(policy.raw,)) as pool:
                for batch in _bounded_map(pool, _chunks(src, chunk_size), workers * 4):
                    consume(batch, results_fh, review_fh)

    stats.wall_s = time.perf_counter() - t0
    stats.digest = hasher.hexdigest()
    lat = sorted(stats.audit_us)
    review_rows.sort(key=lambda r: (-r["risk_score"], r["call_id"]))
    summary = {
        "policy": {"id": policy.policy_id, "version": policy.version, "hash": policy.policy_hash},
        "throughput": {
            "inputs": stats.inputs,
            "unique_calls": len(seen),
            "duplicates_dropped": stats.duplicates,
            "audited": agg.audited,
            "turns": agg.turns,
            "workers": workers,
            "wall_seconds": round(stats.wall_s, 3),
            "calls_per_second": round(stats.inputs / stats.wall_s, 1) if stats.wall_s else 0.0,
            "daily_capacity_calls": int(stats.inputs / stats.wall_s * 86400) if stats.wall_s else 0,
            "per_call_audit_us": {
                "p50": round(percentile(lat, 0.50), 1),
                "p95": round(percentile(lat, 0.95), 1),
                "p99": round(percentile(lat, 0.99), 1),
                "max": round(lat[-1], 1) if lat else 0.0,
            },
        },
        "verdicts": dict(sorted(agg.verdicts.items())),
        "user_pii_calls": agg.user_pii_calls,
        "engine_error_calls": agg.engine_errors,
        "rules": agg.rule_report(),
        "versions": agg.version_report(),
        "riskiest_agents": agg.agent_report(),
        "evaluation": evaluator.report() if evaluator.calls else None,
        "results_sha256": stats.digest,
        "top_review": review_rows[:25],
    }
    summary = _round_floats(summary)
    (out / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary
