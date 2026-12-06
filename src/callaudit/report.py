from collections import Counter
import html
import json
import os
from pathlib import Path
import platform

from callaudit.config import POLICY_VERSION, SEVERITY_RANK
from callaudit.pipeline import PipelineSummary


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return round(sorted_vals[idx], 4)


def build_report_data(
    summary: PipelineSummary,
    seed: int | None = None,
    eval_metrics: dict | None = None,
) -> dict:
    sev_counts: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    all_violations = []

    for res in summary.results:
        for v in res.violations:
            sev_counts[v.severity] += 1
            rule_counts[v.rule_id] += 1
            all_violations.append(
                {
                    "call_id": v.call_id,
                    "rule_id": v.rule_id,
                    "severity": v.severity,
                    "turn_index": v.turn_index,
                    "evidence_redacted": v.evidence_redacted,
                    "message": v.message,
                }
            )

    all_violations.sort(key=lambda x: (-SEVERITY_RANK.get(x["severity"], 0), x["call_id"], x["rule_id"]))
    lats = sorted(summary.per_call_latencies_ms)
    throughput = round(summary.valid_calls / summary.elapsed_seconds, 2) if summary.elapsed_seconds > 0 else 0.0

    return {
        "policy_version": POLICY_VERSION,
        "seed": seed,
        "environment": {
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "platform": platform.platform(),
        },
        "totals": {
            "total_lines": summary.total_lines,
            "valid_calls": summary.valid_calls,
            "malformed_calls": len(summary.malformed_calls),
            "total_violations": len(all_violations),
            "conflicts": summary.conflicts,
            "duplicates": summary.duplicates,
        },
        "severity_counts": {
            "critical": sev_counts.get("critical", 0),
            "high": sev_counts.get("high", 0),
            "medium": sev_counts.get("medium", 0),
            "low": sev_counts.get("low", 0),
        },
        "rule_counts": dict(sorted(rule_counts.items(), key=lambda kv: int(kv[0][1:]))),
        "performance": {
            "elapsed_seconds": round(summary.elapsed_seconds, 4),
            "throughput_calls_per_sec": throughput,
            "p50_ms": _percentile(lats, 50),
            "p95_ms": _percentile(lats, 95),
            "p99_ms": _percentile(lats, 99),
        },
        "output_hash": summary.output_hash,
        "top_violations": all_violations[:20],
        "evaluation": eval_metrics,
    }


def write_reports(report_data: dict, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report_data, indent=2), encoding="utf-8")

    totals = report_data["totals"]
    sev = report_data["severity_counts"]
    perf = report_data["performance"]
    env = report_data["environment"]

    rule_rows = "".join(
        f"<tr><td>{html.escape(k)}</td><td>{v}</td></tr>"
        for k, v in report_data["rule_counts"].items()
    )
    top_rows = "".join(
        "<tr>"
        f"<td>{html.escape(v['severity'])}</td>"
        f"<td>{html.escape(v['rule_id'])}</td>"
        f"<td>{html.escape(v['call_id'])}</td>"
        f"<td>{html.escape(str(v['turn_index']))}</td>"
        f"<td><code>{html.escape(v['evidence_redacted'])}</code></td>"
        f"<td>{html.escape(v['message'])}</td>"
        "</tr>"
        for v in report_data["top_violations"]
    )

    eval_html = ""
    if report_data.get("evaluation"):
        ev = report_data["evaluation"]
        ev_rows = "".join(
            "<tr>"
            f"<td>{html.escape(rid)}</td>"
            f"<td>{m['tp']}</td><td>{m['fp']}</td><td>{m['fn']}</td><td>{m['tn']}</td>"
            f"<td>{m['precision']}</td><td>{m['recall']}</td><td>{m['f1']}</td>"
            "</tr>"
            for rid, m in ev["per_rule"].items()
        )
        eval_html = (
            "<h2>Holdout Evaluation</h2>"
            f"<p>Evaluated: {ev['total_evaluated']} | Micro P/R/F1: "
            f"{ev['micro_precision']} / {ev['micro_recall']} / {ev['micro_f1']}</p>"
            "<table><tr><th>Rule</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th>"
            "<th>Precision</th><th>Recall</th><th>F1</th></tr>"
            f"{ev_rows}</table>"
        )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>callaudit report</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 24px; color: #111; line-height: 1.4; }}
table {{ border-collapse: collapse; width: 100%; margin: 12px 0 24px; }}
th, td {{ border: 1px solid #ccc; padding: 6px 10px; text-align: left; font-size: 14px; }}
th {{ background: #f4f4f4; }}
code {{ background: #f4f4f4; padding: 2px 4px; }}
.grid {{ display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 16px; }}
.card {{ border: 1px solid #ccc; padding: 10px 14px; min-width: 160px; }}
</style>
</head>
<body>
<h1>callaudit Report</h1>
<p>Policy: {html.escape(str(report_data['policy_version']))} | Seed: {html.escape(str(report_data['seed']))} | Python: {html.escape(str(env['python']))} | CPUs: {html.escape(str(env['cpu_count']))} | Hash: <code>{html.escape(report_data['output_hash'][:16])}</code></p>
<div class="grid">
  <div class="card"><strong>Valid Calls</strong><br>{totals['valid_calls']}</div>
  <div class="card"><strong>Malformed</strong><br>{totals['malformed_calls']}</div>
  <div class="card"><strong>Violations</strong><br>{totals['total_violations']}</div>
  <div class="card"><strong>Critical / High / Med</strong><br>{sev['critical']} / {sev['high']} / {sev['medium']}</div>
  <div class="card"><strong>Throughput</strong><br>{perf['throughput_calls_per_sec']} calls/s</div>
  <div class="card"><strong>Latency p50/p95/p99</strong><br>{perf['p50_ms']} / {perf['p95_ms']} / {perf['p99_ms']} ms</div>
</div>
<h2>Violations by Rule</h2>
<table><tr><th>Rule</th><th>Count</th></tr>{rule_rows}</table>
{eval_html}
<h2>Top 20 Violations (by Severity)</h2>
<table><tr><th>Severity</th><th>Rule</th><th>Call ID</th><th>Turn</th><th>Evidence (Redacted)</th><th>Message</th></tr>{top_rows}</table>
</body>
</html>
"""
    (out_dir / "report.html").write_text(doc, encoding="utf-8")
