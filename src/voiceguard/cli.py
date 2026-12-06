from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from .generator import write_corpus
from .pipeline import run_audit
from .policy import load_policy
from .report import write_dashboard


def _print_summary(summary: dict[str, Any], out: Path) -> None:
    tp = summary["throughput"]
    v = summary["verdicts"]
    print(f"policy        {summary['policy']['id']} v{summary['policy']['version']} ({summary['policy']['hash']})")
    print(f"audited       {tp['audited']:,} calls / {tp['turns']:,} turns in {tp['wall_seconds']} s on {tp['workers']} workers")
    print(f"throughput    {tp['calls_per_second']:,.0f} calls/s  (~{tp['daily_capacity_calls']:,} calls/day)")
    lat = tp["per_call_audit_us"]
    print(f"latency       p50 {lat['p50']:.0f} us  p95 {lat['p95']:.0f} us  p99 {lat['p99']:.0f} us")
    print("verdicts      " + "  ".join(f"{k}={n:,}" for k, n in v.items()))
    ev = summary.get("evaluation")
    if ev:
        m = ev["micro"]
        c = ev["call_level"]
        print(f"detection     micro P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1']:.4f} | call-level P={c['precision']:.4f} R={c['recall']:.4f}")
    for ver in summary["versions"]:
        tag = "baseline" if ver["baseline"] else ("ALERT " + ", ".join(a["scope"] for a in ver["alerts"]) if ver["alerts"] else "ok")
        print(f"version       {ver['version']:<12} fail {ver['fail_rate'] * 100:5.2f}%  [{tag}]")
    print(f"digest        {summary['results_sha256']}")
    print(f"outputs       {out}/results.jsonl, summary.json, review_queue.jsonl, dashboard.html")


def cmd_generate(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    write_corpus(args.out, args.calls, args.seed)
    print(f"generated {args.calls:,} calls -> {args.out} in {time.perf_counter() - t0:.1f}s")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    out = Path(args.out)
    policy = load_policy(args.policy)
    summary = run_audit(args.input, out, policy=policy, workers=args.workers)
    write_dashboard(summary, out / "dashboard.html")
    _print_summary(summary, out)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    corpus = out / "calls.jsonl"
    t0 = time.perf_counter()
    write_corpus(corpus, args.calls, args.seed)
    print(f"generated     {args.calls:,} synthetic calls (seed {args.seed}) in {time.perf_counter() - t0:.1f}s")
    policy = load_policy(args.policy)
    summary = run_audit(corpus, out, policy=policy, workers=args.workers)
    write_dashboard(summary, out / "dashboard.html")
    _print_summary(summary, out)
    if args.min_recall is not None:
        recall = summary["evaluation"]["micro"]["recall"]
        precision = summary["evaluation"]["micro"]["precision"]
        if recall < args.min_recall or precision < args.min_precision:
            print(f"quality gate FAILED: precision {precision:.4f} recall {recall:.4f}", file=sys.stderr)
            return 2
        print(f"quality gate  passed (precision >= {args.min_precision}, recall >= {args.min_recall})")
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    corpus = out / "bench_calls.jsonl"
    write_corpus(corpus, args.calls, args.seed)
    policy = load_policy(args.policy)
    rows = []
    digests = set()
    counts = sorted({1, *(int(w) for w in args.workers_list.split(","))})
    for w in counts:
        s = run_audit(corpus, out / f"bench_w{w}", policy=policy, workers=w)
        digests.add(s["results_sha256"])
        rows.append({"workers": w, "wall_s": s["throughput"]["wall_seconds"], "calls_per_s": s["throughput"]["calls_per_second"],
                     "p50_us": s["throughput"]["per_call_audit_us"]["p50"], "p99_us": s["throughput"]["per_call_audit_us"]["p99"]})
    base = rows[0]["wall_s"]
    for r in rows:
        r["speedup"] = round(base / r["wall_s"], 2) if r["wall_s"] else 0.0
        print(f"workers={r['workers']:<3} wall={r['wall_s']:>7.2f}s  {r['calls_per_s']:>9,.0f} calls/s  speedup x{r['speedup']}  p50={r['p50_us']:.0f}us p99={r['p99_us']:.0f}us")
    deterministic = len(digests) == 1
    print(f"deterministic across worker counts: {deterministic}")
    (out / "bench.json").write_text(json.dumps({"calls": args.calls, "cpu_count": os.cpu_count(), "runs": rows,
                                                 "deterministic": deterministic}, indent=2), encoding="utf-8")
    return 0 if deterministic else 3


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="voiceguard", description="Safety and invariant auditor for autonomous voice agents")
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="write a labelled synthetic call corpus")
    g.add_argument("--calls", type=int, default=10_000)
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--out", default="out/calls.jsonl")
    g.set_defaults(func=cmd_generate)

    a = sub.add_parser("audit", help="audit a JSONL file of call transcripts")
    a.add_argument("--input", required=True)
    a.add_argument("--out", default="out/audit")
    a.add_argument("--workers", type=int, default=None)
    a.add_argument("--policy", default=None)
    a.set_defaults(func=cmd_audit)

    r = sub.add_parser("run", help="generate, audit, evaluate and render the dashboard end to end")
    r.add_argument("--calls", type=int, default=100_000)
    r.add_argument("--seed", type=int, default=7)
    r.add_argument("--out", default="out")
    r.add_argument("--workers", type=int, default=None)
    r.add_argument("--policy", default=None)
    r.add_argument("--min-precision", type=float, default=0.97)
    r.add_argument("--min-recall", type=float, default=None)
    r.set_defaults(func=cmd_run)

    b = sub.add_parser("bench", help="measure throughput and determinism across worker counts")
    b.add_argument("--calls", type=int, default=20_000)
    b.add_argument("--seed", type=int, default=11)
    b.add_argument("--out", default="out/bench")
    b.add_argument("--workers-list", default="2,4")
    b.add_argument("--policy", default=None)
    b.set_defaults(func=cmd_bench)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
