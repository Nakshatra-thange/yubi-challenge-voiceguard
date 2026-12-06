from __future__ import annotations

import html
from pathlib import Path
from typing import Any

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2433;--muted:#667085;--line:#e4e7ec;--crit:#b42318;--high:#d9480f;--med:#b98900;--low:#3b6fd6;--ok:#12805c}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--ink)}
header{background:#101828;color:#fff;padding:20px 32px}header h1{margin:0;font-size:20px}header p{margin:4px 0 0;color:#98a2b3}
main{max-width:1200px;margin:0 auto;padding:24px 32px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:20px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.kpi .v{font-size:24px;font-weight:650}.kpi .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px;margin-bottom:20px}
section h2{margin:0 0 12px;font-size:16px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
td.num{text-align:right;font-variant-numeric:tabular-nums}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:650;color:#fff}
.CRITICAL{background:var(--crit)}.HIGH{background:var(--high)}.MEDIUM{background:var(--med)}.LOW{background:var(--low)}
.bar{height:10px;background:#d0d5dd;border-radius:5px;overflow:hidden;min-width:120px}.bar span{display:block;height:100%;background:var(--high)}
.alert{color:var(--crit);font-weight:600}.ok{color:var(--ok);font-weight:600}
code{font:12px ui-monospace,Menlo,Consolas,monospace;background:#f2f4f7;padding:1px 4px;border-radius:4px}
.ev{color:var(--muted);font-size:12px}
"""


def _e(x: Any) -> str:
    return html.escape(str(x))


def _pct(x: float, digits: int = 2) -> str:
    return f"{x * 100:.{digits}f}%"


def _ci(ci: list[float]) -> str:
    return f"{ci[0] * 100:.2f}–{ci[1] * 100:.2f}%"


def render_dashboard(summary: dict[str, Any]) -> str:
    tp = summary["throughput"]
    verdicts = summary["verdicts"]
    audited = max(1, tp["audited"])
    kpis = [
        ("Calls audited", f"{tp['audited']:,}"),
        ("FAIL", f"{verdicts.get('FAIL', 0):,} ({_pct(verdicts.get('FAIL', 0) / audited, 1)})"),
        ("REVIEW", f"{verdicts.get('REVIEW', 0):,}"),
        ("PASS", f"{verdicts.get('PASS', 0):,}"),
        ("INVALID inputs", f"{verdicts.get('INVALID', 0):,}"),
        ("Throughput", f"{tp['calls_per_second']:,.0f} calls/s"),
        ("Daily capacity", f"{tp['daily_capacity_calls'] / 1e6:.1f}M calls"),
        ("p99 audit latency", f"{tp['per_call_audit_us']['p99'] / 1000:.2f} ms"),
    ]
    kpi_html = "".join(f'<div class="kpi"><div class="l">{_e(l)}</div><div class="v">{_e(v)}</div></div>' for l, v in kpis)

    max_rate = max((r["rate"] for r in summary["rules"]), default=0.0) or 1.0
    rule_rows = "".join(
        f"<tr><td><code>{_e(r['rule_id'])}</code></td><td><span class='sev {_e(r['severity'])}'>{_e(r['severity'])}</span></td>"
        f"<td class='num'>{r['calls']:,}</td><td class='num'>{_pct(r['rate'])}</td><td>{_ci(r['ci95'])}</td>"
        f"<td><div class='bar'><span style='width:{r['rate'] / max_rate * 100:.1f}%'></span></div></td></tr>"
        for r in summary["rules"]
    )

    version_rows = []
    for v in summary["versions"]:
        if v["baseline"]:
            status = "<span class='ok'>baseline</span>"
        elif v["alerts"]:
            items = ", ".join(f"{_e(a['scope'])} (z={a['z']})" for a in v["alerts"])
            status = f"<span class='alert'>REGRESSION: {items}</span>"
        else:
            status = "<span class='ok'>no significant change</span>"
        version_rows.append(
            f"<tr><td><code>{_e(v['version'])}</code></td><td class='num'>{v['calls']:,}</td>"
            f"<td class='num'>{_pct(v['fail_rate'])}</td><td>{_ci(v['fail_ci95'])}</td><td>{status}</td></tr>"
        )

    eval_html = ""
    ev = summary.get("evaluation")
    if ev:
        rows = "".join(
            f"<tr><td><code>{_e(rule)}</code></td><td class='num'>{m['tp']}</td><td class='num'>{m['fp']}</td><td class='num'>{m['fn']}</td>"
            f"<td class='num'>{m['precision']:.3f}</td><td class='num'>{m['recall']:.3f}</td><td class='num'>{m['f1']:.3f}</td></tr>"
            for rule, m in ev["per_rule"].items()
        )
        mi = ev["micro"]
        cl = ev["call_level"]
        eval_html = (
            "<section><h2>Detection quality against ground-truth labels</h2>"
            f"<p>Micro precision <b>{mi['precision']:.4f}</b> ({_ci(mi['precision_ci95'])}), micro recall <b>{mi['recall']:.4f}</b> "
            f"({_ci(mi['recall_ci95'])}). Call-level: precision {cl['precision']:.4f}, recall {cl['recall']:.4f} on "
            f"{ev['labelled_calls']:,} labelled calls.</p>"
            "<table><tr><th>Rule</th><th>TP</th><th>FP</th><th>FN</th><th>Precision</th><th>Recall</th><th>F1</th></tr>"
            f"{rows}</table></section>"
        )

    review_rows = []
    for r in summary.get("top_review", []):
        ev_lines = "".join(
            f"<div><span class='sev {_e(v['severity'])}'>{_e(v['severity'])}</span> <code>{_e(v['rule_id'])}</code> "
            f"turn {v['turn_index']}: {_e(v['message'])}<div class='ev'>{_e(v['evidence'])}</div></div>"
            for v in r["violations"]
        )
        review_rows.append(
            f"<tr><td><code>{_e(r['call_id'])}</code><div class='ev'>{_e(r['agent_version'])}</div></td>"
            f"<td class='num'>{r['risk_score']:.3f}</td><td>{ev_lines}</td></tr>"
        )

    pol = summary["policy"]
    lat = tp["per_call_audit_us"]
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VoiceGuard audit dashboard</title><style>{_CSS}</style></head>
<body><header><h1>VoiceGuard — Voice Agent Safety Audit</h1>
<p>Policy <code>{_e(pol['id'])}</code> v{_e(pol['version'])} · hash <code>{_e(pol['hash'])}</code> · results sha256 <code>{_e(summary['results_sha256'][:16])}</code></p></header>
<main>
<div class="kpis">{kpi_html}</div>
<section><h2>Release gate: agent versions vs baseline</h2>
<table><tr><th>Version</th><th>Calls</th><th>Fail rate</th><th>95% Wilson CI</th><th>Status</th></tr>{''.join(version_rows)}</table></section>
<section><h2>Policy violations by rule</h2>
<table><tr><th>Rule</th><th>Severity</th><th>Calls</th><th>Rate</th><th>95% CI</th><th></th></tr>{rule_rows}</table></section>
{eval_html}
<section><h2>Highest-risk calls for human review</h2>
<p class="ev">All evidence is redacted before it leaves the auditor. Full queue: <code>review_queue.jsonl</code>.</p>
<table><tr><th>Call</th><th>Risk</th><th>Findings</th></tr>{''.join(review_rows)}</table></section>
<section><h2>Run parameters</h2>
<p>{tp['inputs']:,} input lines · {tp['duplicates_dropped']:,} duplicates dropped · {tp['turns']:,} turns · {tp['workers']} workers ·
{tp['wall_seconds']} s wall · per-call audit p50 {lat['p50']:.0f} µs / p95 {lat['p95']:.0f} µs / p99 {lat['p99']:.0f} µs / max {lat['max']:.0f} µs</p></section>
</main></body></html>
"""


def write_dashboard(summary: dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.write_text(render_dashboard(summary), encoding="utf-8")
    return path
