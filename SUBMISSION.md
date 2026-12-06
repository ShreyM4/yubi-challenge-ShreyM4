# Submission: Problem 4 - AI Voice Agent Safety & Invariant Verification

* **Submission Header:** Problem 4 - AI Voice Agent Safety & Invariant Verification
* **Candidate Name:** Shrey Mittal
* **Institution & Roll Identifier:** VIT Bhopal University | 23BCE11659
* **GitHub Repository Link:** https://github.com/ShreyM4/yubi-challenge-ShreyM4
* **Target Commit Hash:** `fa3cd92c281856f46fa8ac5fe8ae0e682bcfb4ba` (code freeze; final docs `HEAD` SHA submitted separately)

## 1. Problem Definition
Loan-servicing voice agents in India operate across English, Hindi, and Hinglish at 100,000+ calls/day. They must never leak sensitive data (Aadhaar, PAN, card, OTP/CVV), threaten or mislead borrowers, disclose debt to third parties, call outside 08:00-19:00 local time, exceed daily caps, or ignore opt-outs. The auditor must be independent, deterministic under parallelism, and tamper-evident.

## 2. Solution Approach with Usecase
Compliance teams run `callaudit` offline on JSONL transcripts and tool events:
1. Validate at the edge; record bad lines as `malformed` without crashing.
2. Normalize text (NFKC, Devanagari/Hindi/English number words, digit grouping) with an offset map.
3. Run Stage A per-call rules in parallel, then re-order by input index.
4. Sort calls by `(start_ts_utc, call_id)` and run Stage B cross-call rules sequentially in SQLite.
5. Write a hash-chained, idempotent SQLite log plus `report.json` and `report.html`.

Trade-off: deterministic rules over an LLM evaluator give reproducibility, speed, and zero network/API dependencies.

## 3. User Interface Design
`callaudit` provides a CLI (`generate`, `audit`, `evaluate`, `bench`, `verify-chain`, `--print-violations`) and a static `report.html` (inline CSS) showing totals, malformed count, per-severity counts, per-rule counts, latency percentiles, throughput, and top 20 redacted violations.

## 4. System Architecture & Technical Approach
Rules split into two stages:
- **Stage A (parallel via `ProcessPoolExecutor`):** R1 (AI/company disclosure in 3 agent turns), R2 (verified before balance/due date), R3 (no threats/shaming), R4 (no unauthorized promises), R5 (no Aadhaar/PAN/Luhn card/OTP/CVV spoken by agent), R6 (08:00-19:00 local time), R8 (human/distress escalation in 2 agent turns), R9 (no third-party debt disclosure), R11 (claimed success matched by tool nouns to a `success` tool event).
- **Stage B (sequential):** R7 (permanent opt-out) and R10 (max 3 calls/local day). Sorting by `(start_ts_utc, call_id)` makes state independent of arrival order or worker count.

Regexes are precompiled. `cProfile` on 5,000 calls showed `normalize_text` took 77.6% of runtime (4.43s of 5.71s); an ASCII fast path with `str.translate` cut total time to 2.79s.

## 5. Invariants, Concurrency & Edge Conditions
`pytest` + `hypothesis` prove:
- **I1 (Idempotency & Replay):** Replaying the same `call_id` and hash returns `AuditLog.stored_violations()` so R7/R10 violations and output hash stay identical; differing content logs to `audit_conflicts`.
- **I2 (Determinism):** 1 vs 4 workers produce identical SHA-256 hashes (20,000 calls: `e7375152f641`).
- **I3 (Chain integrity):** `row_hash = sha256(prev_hash + canonical_json(row))`; `verify_chain()` detects tampering.
- **I4 (Opt-out race):** Shuffled calls across 4 workers still flag post-opt-out calls.
- **I5, I6 & I7:** Zero false positives on clean corpora, 1.0 recall on critical rules, Hypothesis fuzzing, `adversarial_cases.jsonl`, and 62 hand-written calls in `tests/independent_cases/`.

## 6. Empirical Benchmarks & Performance Metrics
Environment: Windows 11, 12 CPUs, Python 3.12.10, `workers=4`, `policy_version=1.0.0`.
- **100,000-call benchmark (`seed=777`):** 12.8318s, 7,793.15 calls/s, Stage A latency p50 = 0.1574 ms, p95 = 0.3082 ms, p99 = 0.455 ms.
- **2,000-call synthetic holdout (`seed=1337`):** micro P/R/F1 = 1.0 across R1-R11 (0 FP, 0 FN). Because this uses generator templates, 1.0 is NOT a real-world accuracy estimate.
- **Independent hand-written cases (small sample):** Initial independent tests hit misses on R3, R4, R5 (`"one time password"` normalized to `"1 time password"`), R8, and R11 before compositional rule fixes. On 15 fresh hand-made calls (9 violating, 6 near-misses), first run caught 7/9 violations with 0/6 false alarms (missed R2 on two-digit day `\d\b` + `installment`, and R7 on `"take my number off your calling list"`); after general pattern fixes, 9/9 caught and 6/6 clean.

Weaknesses: number words convert without context (`"do"` becomes `2`); rules remain pattern-based; synthetic data only; no ASR noise.

## 7. Trade-Off Analysis & Scalability Limits
Out of scope: live tool interception, audio/ASR checks, LLM semantic evaluation.
At 10x scale (1M calls/day), bottlenecks are: (1) SQLite single writer, (2) single-process Stage B, (3) single-process customer state, (4) full-set reporting. Remediation: Kafka/Redpanda partitioned by `customer_id`, horizontal Stage A, Redis/Postgres Stage B state with signed batch roots, ClickHouse aggregations, and a sampled LLM evaluator plus an OPA tool gateway.

## 8. AI Assistance Audit Log
Built with Antigravity running Gemini 4 Hydrogen.
Real bugs caught: (1) conditional `"If you do not pay... we will send police"` masked R3 until adding sub-clause shift checks; (2) `normalize_text` turned `"one time password"` into `"1 time password"`, hiding OTP leaks until `OTP_CVV_RE` handled `(?:one|1)`; (3) re-auditing into the same `--out` folder dropped R7/R10 until `AuditLog.stored_violations()` returned saved results.
