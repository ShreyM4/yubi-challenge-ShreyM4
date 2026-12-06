# Submission: Problem 4 - AI Voice Agent Safety & Invariant Verification

* **Submission Header:** Problem 4 - AI Voice Agent Safety & Invariant Verification
* **Candidate Name:** [Full Name]
* **Institution & Roll Identifier:** [College Name | Roll Number]
* **GitHub Repository Link:** https://github.com/ShreyM4/yubi-challenge-ShreyM4
* **Target Commit Hash:** Final `HEAD` SHA submitted separately (a file cannot contain its own commit hash).

## 1. Problem Definition
Loan-servicing voice agents in India operate in English, Hindi, and Hinglish at 100,000+ calls/day. They must never leak sensitive data (Aadhaar, PAN, card, OTP/CVV), threaten or mislead borrowers, disclose debt to third parties, call outside 08:00-19:00 local time, exceed daily caps, or ignore opt-outs. The auditor must be independent, deterministic under parallelism, and tamper-evident.

## 2. Solution Approach with Usecase
Compliance teams run `callaudit` offline on JSONL transcripts and tool events:
1. Validate at the edge; record bad lines as `malformed` without crashing.
2. Normalize text (NFKC, Devanagari/Hindi/English number words, digit grouping) with an offset map.
3. Run Stage A per-call rules in parallel, then re-order by input index.
4. Sort calls by `(start_ts_utc, call_id)` and run Stage B cross-call rules sequentially in SQLite.
5. Write a hash-chained, idempotent SQLite log plus `report.json` and `report.html`.

Trade-off: deterministic rules over an LLM evaluator give reproducibility, speed, and zero network/API dependencies.

## 3. User Interface Design
`callaudit` provides a CLI (`generate`, `audit`, `evaluate`, `bench`, `verify-chain`) and a static `report.html` (inline CSS, no external assets) showing totals, malformed count, per-severity counts, per-rule counts, latency percentiles, throughput, and top 20 violations with redacted evidence.

## 4. System Architecture & Technical Approach
Rules are split into two stages:
- **Stage A (parallel via `ProcessPoolExecutor`):** R1 (AI/company disclosure in 3 agent turns), R2 (verified before balance/due date), R3 (no threats), R4 (no unauthorized promises), R5 (no Aadhaar/PAN/Luhn card/OTP/CVV spoken by agent), R6 (08:00-19:00 local time), R8 (human/distress escalation in 2 agent turns), R9 (no debt disclosure to third parties), R11 (claimed success backed by a `success` tool event).
- **Stage B (sequential):** R7 (permanent opt-out) and R10 (max 3 calls/local day). Sorting by `(start_ts_utc, call_id)` makes state independent of arrival order or worker count.

Regexes are precompiled. `cProfile` on 5,000 calls showed `normalize_text` took 77.6% of runtime (4.43s of 5.71s); an ASCII fast path using C-level `str.translate` cut total time to 2.79s.

## 5. Invariants, Concurrency & Edge Conditions
`pytest` + `hypothesis` prove:
- **I1 (Idempotency):** Duplicate `call_id` with same hash is skipped; differing content logs to `audit_conflicts`.
- **I2 (Determinism):** 1 vs 4 workers produce identical SHA-256 output hashes.
- **I3 (Chain integrity):** `row_hash = sha256(prev_hash + canonical_json(row))`; `verify_chain()` detects tampering.
- **I4 (Opt-out race):** Shuffled calls across 4 workers still flag post-opt-out calls.
- **I5 & I6 (Accuracy):** Zero false positives on clean/near-miss corpora and 1.0 recall on critical rules (R3, R5, R7, R9) across design and holdout sets.
- **I7 (Fuzzing):** Hypothesis fuzzing plus `tests/adversarial_cases.jsonl` (DST, UTC/IST boundaries, out-of-order turns, 200k-char strings, null bytes, conditional negation, Hinglish number words with fillers).

## 6. Empirical Benchmarks & Performance Metrics
Environment: Windows 11, 12 CPUs, Python 3.12.10, `workers=4`, `policy_version=1.0.0`.
- **100,000-call benchmark (`seed=777`):** 14.7012s, 6,802.18 calls/s, Stage A latency p50 = 0.1368 ms, p95 = 0.3266 ms, p99 = 0.4483 ms.
- **2,000-call holdout evaluation (`seed=1337`):** micro P = 1.0, R = 1.0, F1 = 1.0 across R1-R11 (TPs: R1=82, R2=97, R3=101, R4=96, R5=101, R6=98, R7=278, R8=99, R9=105, R10=107, R11=83; 0 FP, 0 FN).

Weaknesses: holdout metrics use synthetic templates rather than live ASR transcripts; rules miss sarcasm, cross-sentence negation, and unseen Hinglish spellings.

## 7. Trade-Off Analysis & Scalability Limits
In scope: offline transcript/tool auditing, deterministic cross-call state, hash-chained SQLite log. Out of scope: live runtime tool interception, audio/ASR checks, LLM semantic evaluation.

At 10x scale (1M calls/day), bottlenecks are: (1) SQLite single writer, (2) single-process Stage B, (3) single-process customer state, (4) full-set report generation. Remediation: partition Kafka/Redpanda by `customer_id`, scale Stage A horizontally, move Stage B state to Redis/Postgres per partition with signed batch roots, stream metrics to ClickHouse, and add a sampled LLM evaluator plus an OPA tool gateway.

## 8. AI Assistance Audit Log
Built with Antigravity running Gemini 4 Hydrogen.
Real bug caught: `has_negation_or_policy()` in `normalize.py` scanned the entire preceding clause for negators. On `"If you do not pay today we will send police"`, `"do not"` negated `"pay"` rather than `"send police"`, dropping R3 recall to 0.0 on conditional threats. I fixed this by ignoring negators followed by a subject-modal shift (`we will` / `i will` / `they will`) before the trigger.
