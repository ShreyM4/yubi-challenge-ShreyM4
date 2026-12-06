import argparse
from dataclasses import asdict
import json
from pathlib import Path

from callaudit.audit_log import verify_chain
from callaudit.generator import generate_dataset
from callaudit.pipeline import run_pipeline


def cmd_generate(args: argparse.Namespace) -> int:
    out_dir = Path(args.out)
    calls_path = out_dir / "calls.jsonl"
    truth_path = out_dir / "truth.jsonl"
    generate_dataset(calls_path, truth_path, count=args.count, seed=args.seed, pool=args.pool)
    print(f"generated {args.count} calls -> {calls_path}")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    in_path = Path(args.input)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = Path(args.db) if args.db else (out_dir / "audit.db")

    summary = run_pipeline(in_path, db_path=db_path, workers=args.workers)
    violation_count = sum(len(r.violations) for r in summary.results)

    summary_obj = {
        "total_lines": summary.total_lines,
        "valid_calls": summary.valid_calls,
        "malformed_calls": len(summary.malformed_calls),
        "total_violations": violation_count,
        "conflicts": summary.conflicts,
        "duplicates": summary.duplicates,
        "elapsed_seconds": round(summary.elapsed_seconds, 4),
        "output_hash": summary.output_hash,
    }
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
    (out_dir / "summary.json").write_text(json.dumps(summary_obj, indent=2), encoding="utf-8")
    (out_dir / "results.json").write_text(json.dumps(results_out, indent=2), encoding="utf-8")
    print(
        f"audited={summary.valid_calls} malformed={len(summary.malformed_calls)} "
        f"violations={violation_count} hash={summary.output_hash[:12]}"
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
    p_aud.set_defaults(func=cmd_audit)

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
