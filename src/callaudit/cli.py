import argparse
import json
from pathlib import Path

from callaudit.engine import audit_call_stage_a
from callaudit.generator import generate_dataset
from callaudit.schema import MalformedCall, parse_call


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

    total = 0
    malformed = 0
    violation_count = 0
    results_out = []

    with in_path.open("r", encoding="utf-8") as f:
        for line in f:
            raw = line.strip()
            if not raw:
                continue
            total += 1
            parsed = parse_call(raw)
            if isinstance(parsed, MalformedCall):
                malformed += 1
                continue
            res, _ = audit_call_stage_a(parsed)
            violation_count += len(res.violations)
            results_out.append(
                {
                    "call_id": res.call_id,
                    "violations": [
                        {
                            "rule_id": v.rule_id,
                            "severity": v.severity,
                            "turn_index": v.turn_index,
                            "evidence_redacted": v.evidence_redacted,
                            "message": v.message,
                        }
                        for v in res.violations
                    ],
                }
            )

    summary = {
        "total_calls": total,
        "malformed_calls": malformed,
        "total_violations": violation_count,
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out_dir / "results.json").write_text(json.dumps(results_out, indent=2), encoding="utf-8")
    print(f"audited={total} malformed={malformed} violations={violation_count}")
    return 0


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
    p_aud.set_defaults(func=cmd_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
