# callaudit

Deterministic offline audit engine for loan-servicing voice agents (English, Hindi, Hinglish).
Checks 11 policy invariants across call transcripts and tool events, writes a hash-chained audit log, and outputs JSON and HTML reports.

## Quick Start

```bash
make run
```

If Docker or `make` is unavailable locally:

```bash
make run-local
# or directly in a Python 3.12 venv:
PYTHONPATH=src python -m callaudit.cli audit --input data/sample_calls.jsonl --out results/sample
PYTHONPATH=src python -m callaudit.cli verify-chain --db results/sample/audit.db
```

Run tests and live demo:

```bash
pytest -q
make demo
# or without make:
PYTHONPATH=src python -m callaudit.cli audit --input tests/live_demo/calls.jsonl --out results/demo --print-violations
```

Run holdout evaluation and 100k-call benchmark:

```bash
make evaluate
make bench
```

## Layout

- `src/callaudit/` - Core engine, normalizer, rules R1-R11, SQLite state, hash-chained audit log, generator, evaluator, CLI
- `tests/` - Invariant tests (I1-I7), independent hand-written cases, live demo set, and adversarial cases
- `data/` - Committed sample dataset for `make run`
- `docs/` - Design plan and AI audit notes
