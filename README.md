# callaudit

Deterministic offline audit engine for loan-servicing voice agents (English, Hindi, Hinglish).
Checks 11 policy invariants across call transcripts and tool events, writes a hash-chained audit log, and outputs JSON and HTML reports.

## Quick Start

```bash
make run
```

If Docker is unavailable locally:

```bash
make run-local
```

Run tests:

```bash
make test
```

## Layout

- `src/callaudit/` - Core engine, normalizer, rules R1-R11, SQLite state, hash-chained audit log, generator, evaluator, CLI
- `tests/` - Invariant tests (I1-I7), rule tests, and hand-written adversarial cases
- `data/` - Committed sample dataset for `make run`
- `docs/` - Design plan and AI audit notes
