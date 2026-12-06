import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path

from callaudit.audit_log import verify_chain
from callaudit.evaluate import evaluate_predictions
from callaudit.generator import generate_dataset
from callaudit.pipeline import run_pipeline
from callaudit.report import build_report_data, write_reports


def cmd_generate(args: argparse.Namespace) -> int:
    out_dir = Path(args.out)
    calls_path = out_dir / "calls.jsonl"
    labels_path = out_dir / "labels.jsonl"
    generate_dataset(calls_path, labels_path, count=args.count, seed=args.seed, pool=args.pool)
    print(f"generated {args.count} calls -> {calls_path} (labels -> {labels_path})")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    in_path = Path(args.input)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = Path(args.db) if args.db else (out_dir / "audit.db")

    summary = run_pipeline(in_path, db_path=db_path, workers=args.workers)
    report_data = build_report_data(summary)
    write_reports(report_data, out_dir)

    results_out = [
        {
            "call_id": r.call_id,
            "customer_id": r.customer_id,
            "start_ts_utc": r.start_ts_utc,
            "conflict": r.conflict,
            "violations": [asdict(v) for v in r.violations],
        }
        for r in summary.results
    ]
    (out_dir / "results.json").write_text(json.dumps(results_out, indent=2), encoding="utf-8")
    if args.print_violations:
        for r in summary.results:
            if not r.violations:
                print(f"{r.call_id}: CLEAN")
                continue
            for v in r.violations:
                turn_str = str(v.turn_index) if v.turn_index is not None else "-"
                print(f"{r.call_id} | {v.rule_id} | turn={turn_str} | evidence={v.evidence_redacted}")
    print(
        f"audited={summary.valid_calls} malformed={len(summary.malformed_calls)} "
        f"violations={report_data['totals']['total_violations']} "
        f"elapsed={report_data['performance']['elapsed_seconds']}s "
        f"hash={summary.output_hash[:12]}"
    )
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    calls_path = out_dir / "holdout_calls.jsonl"
    labels_path = out_dir / "holdout_labels.jsonl"
    db_path = out_dir / "holdout_audit.db"
    if db_path.exists():
        db_path.unlink()

    generate_dataset(calls_path, labels_path, count=args.count, seed=args.seed, pool="holdout")
    summary = run_pipeline(calls_path, db_path=db_path, workers=args.workers)
    metrics = evaluate_predictions(summary, labels_path)
    report_data = build_report_data(summary, seed=args.seed, eval_metrics=metrics)
    write_reports(report_data, out_dir)
    (out_dir / "eval.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    print(
        f"holdout={metrics['total_evaluated']} "
        f"micro_p={metrics['micro_precision']} micro_r={metrics['micro_recall']} micro_f1={metrics['micro_f1']}"
    )
    for rid, m in metrics["per_rule"].items():
        print(f"  {rid}: P={m['precision']} R={m['recall']} F1={m['f1']} (tp={m['tp']} fp={m['fp']} fn={m['fn']})")
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    calls_path = out_dir / "bench_calls.jsonl"
    labels_path = out_dir / "bench_labels.jsonl"
    db_path = out_dir / "bench_audit.db"
    if db_path.exists():
        db_path.unlink()

    generate_dataset(calls_path, labels_path, count=args.count, seed=args.seed, pool="design")
    workers = args.workers or min(4, os.cpu_count() or 1)
    summary = run_pipeline(calls_path, db_path=db_path, workers=workers)
    report_data = build_report_data(summary, seed=args.seed)
    report_data["workers"] = workers
    write_reports(report_data, out_dir)

    perf = report_data["performance"]
    print(
        f"bench count={summary.valid_calls} workers={workers} "
        f"elapsed={perf['elapsed_seconds']}s throughput={perf['throughput_calls_per_sec']} calls/s "
        f"p50={perf['p50_ms']}ms p95={perf['p95_ms']}ms p99={perf['p99_ms']}ms"
    )
    return 0


def cmd_verify_chain(args: argparse.Namespace) -> int:
    ok, bad_seq, msg = verify_chain(Path(args.db))
    print(msg)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="callaudit")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate")
    p_gen.add_argument("--out", required=True)
    p_gen.add_argument("--count", type=int, default=200)
    p_gen.add_argument("--seed", type=int, default=42)
    p_gen.add_argument("--pool", choices=["design", "holdout"], default="design")
    p_gen.set_defaults(func=cmd_generate)

    p_aud = sub.add_parser("audit")
    p_aud.add_argument("--input", required=True)
    p_aud.add_argument("--out", required=True)
    p_aud.add_argument("--db", default=None)
    p_aud.add_argument("--workers", type=int, default=1)
    p_aud.add_argument("--print-violations", action="store_true")
    p_aud.set_defaults(func=cmd_audit)

    p_eval = sub.add_parser("evaluate")
    p_eval.add_argument("--out", required=True)
    p_eval.add_argument("--count", type=int, default=2000)
    p_eval.add_argument("--seed", type=int, default=1337)
    p_eval.add_argument("--workers", type=int, default=2)
    p_eval.set_defaults(func=cmd_evaluate)

    p_bench = sub.add_parser("bench")
    p_bench.add_argument("--out", required=True)
    p_bench.add_argument("--count", type=int, default=100000)
    p_bench.add_argument("--seed", type=int, default=777)
    p_bench.add_argument("--workers", type=int, default=0)
    p_bench.set_defaults(func=cmd_bench)

    p_ver = sub.add_parser("verify-chain")
    p_ver.add_argument("--db", required=True)
    p_ver.set_defaults(func=cmd_verify_chain)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
