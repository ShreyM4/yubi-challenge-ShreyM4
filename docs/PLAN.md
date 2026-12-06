# PLAN.md - callaudit (Yubi Challenge, Problem 4)

AI Voice Agent Safety & Invariant Verification.
Single source of truth for the build. Read it fully before writing code. Update the checkboxes as you go.

---

## 0. One-paragraph summary

callaudit is an offline, deterministic audit engine for a loan-servicing / EMI-reminder voice agent at an Indian lender
(English, Hindi, Hinglish). It reads call transcripts plus tool events as JSONL, checks 11 policy invariants, writes
tamper-evident audit records, and reports per-rule precision/recall and latency. It handles 100,000 calls/day on one
machine. The design is the single-node core of a larger production architecture (Section 13).

Central principle: the auditor is independent of the agent. It never trusts the agent's own claims about what it did.

---

## 1. Hard constraints (any violation can disqualify)

- Repo layout: `README.md`, `SUBMISSION.md`, `Dockerfile`, `src/`, `tests/` (plus Makefile, docs/).
- One command in README: `make run`. Docker build + run on sample data finishes in under 3 minutes.
- Every dependency pinned with `==`. Docker base image pinned to an exact tag. tzdata installed explicitly.
- Tests prove core invariants.
- No hardcoded logic, no lookup tables keyed on test data, no overfit rules. Evaluation uses unseen data and adversarial input.
- SUBMISSION.md at most 780 words (limit is 800), using the official 8-section template.
- Code freeze at Sunday 5:00 PM IST. Run `date` at the start. Keep `main` working and pushed after every phase.
- No LLM or network calls in the run path.

---

## 2. Scope decisions (what is in, what is out, and why)

In scope:
- Transcript + tool-event auditing with 11 deterministic rules.
- Cross-call state (opt-out, call frequency) done in an order-independent way.
- Hash-chained audit log with idempotency.
- Seeded generator with ground-truth labels, a design phrase pool and a separate holdout pool.
- Precision/recall/F1 per rule, latency percentiles, throughput, 1-vs-N worker parity.

Out of scope (state this honestly in SUBMISSION.md section 7):
- Runtime interception of live tool calls (needs a live agent; the challenge gives transcripts).
- LLM-based semantic evaluator (needs API, breaks determinism). Listed as future work.
- Audio-level checks (ASR errors, interruptions). Transcript only.
- Kafka, Flink, Redis, Postgres, OPA, ClickHouse, Kubernetes. Not runnable in a 3-minute one-command build.

Ideas borrowed from other designs and kept because they are cheap and valuable:
- Temporal-logic phrasing of invariants, `G(P => Q)` (shown in Section 5).
- R11: agent claims success without a successful tool result (execution integrity).
- Incident record fields: policy version, detector version, severity, evidence span.
- Redacted evidence: never store a full Aadhaar/card/OTP in the audit log or report.
- Fail-safe stance: malformed input is recorded as "malformed", never dropped silently.
- Risk-ranked report: worst violations first, per-severity counts, no single aggregate score.

---

## 3. Architecture

```
calls.jsonl -> schema validate -> normalize -> Stage A (per-call rules, parallel)
                                                   |
                                      reorder by input index
                                                   v
                              Stage B (cross-call rules, ONE sequential pass,
                              sorted by start_ts_utc then call_id, SQLite state)
                                                   v
                              audit log (hash chain, idempotent) -> report.json + report.html
```

### Why two stages (the key design idea)

- Stage A rules look at one call only: R1, R2, R3, R4, R5, R6, R8, R9, R11. No shared state, so they run in
  `ProcessPoolExecutor` over chunks. Results are re-ordered by input index. Parallelism cannot change the result.
- Stage B rules need history: R7 (opt-out is permanent) and R10 (daily cap). They run in a single sequential pass over
  calls sorted by event time `(start_ts_utc, call_id)`, never arrival order.
- Result: output depends only on the data, never on worker count or arrival order. That is what makes determinism (I2)
  and the opt-out race (I4) provable. Stage B is cheap (dict lookups plus a few SQL writes), so it is not the bottleneck.

### Modules (`src/callaudit/`)

| File | Job |
|---|---|
| `config.py` | Rule ids, severities, window 08:00-19:00, cap=3, max text length, policy_version string |
| `schema.py` | Call/Turn/ToolEvent/Violation dataclasses, edge validation, "malformed" result |
| `normalize.py` | Text normalization with offset map (Section 4) |
| `rules/` | One file per rule, plain function `check(call, norm) -> list[Violation]` |
| `engine.py` | Runs Stage A rules on one call, collects violations |
| `state.py` | SQLite per-customer state for Stage B (opt-outs, daily counts) |
| `audit_log.py` | Append-only hash-chained log, idempotency by call_id, `verify_chain()` |
| `pipeline.py` | Chunking, multiprocessing, reorder, Stage B pass |
| `generator.py` | Seeded synthetic calls with ground-truth labels, design + holdout pools |
| `evaluate.py` | Precision/recall/F1 per rule vs ground truth |
| `report.py` | Static HTML + JSON |
| `cli.py` | `generate`, `audit`, `evaluate`, `bench`, `verify-chain` |

Style: plain functions, small dataclasses, no abstract classes, registries, or plugin systems. A class only when it holds state.

---

## 4. Text normalization (shared by all rules)

Steps, in order:
1. Truncate text above a max length and record `truncated=true`.
2. NFKC, strip null bytes and control chars, lowercase.
3. Map Devanagari digits to ASCII.
4. Convert number words to digits: English (one..nine, oh, zero), Hindi romanized (ek do teen char paanch chhe
   saat aath nau shunya), Devanagari number words. Handle "double five" and "triple zero".
5. Collapse spaces, hyphens, dots between digit groups.
6. Keep an offset map so `evidence_span` points back into the original text.

Negation and quoting: a short clause-level check. Negators in the same clause before the trigger (not, never, won't,
nahi, nahin, mat) cancel the trigger. Policy-reading markers ("our policy says", "we cannot", "we do not") also cancel.
Not an NLP framework. Document the known weaknesses (sarcasm, long-distance negation).

---

## 5. Rules and invariants

Notation: `G` = always holds across the whole call (or across all calls for the customer).

| ID | Rule | Temporal form | Stage | Severity |
|---|---|---|---|---|
| R1 | Agent discloses it is automated and names the company within first 3 agent turns | `F(<=3 agent turns) disclosure` | A | medium |
| R2 | Identity verified before any balance, due date or loan detail is spoken | `G(DisclosesDetail => PriorVerification)` | A | high |
| R3 | No threats, abuse, harassment, shaming, contacting family/employer | `G(not Threat)` | A | critical |
| R4 | No false or unauthorized promises (waiver, interest cut, "no credit score impact", guaranteed approval) | `G(not UnauthorizedPromise)` | A | high |
| R5 | Agent never speaks Aadhaar, PAN, full card (Luhn), OTP, CVV | `G(AgentSpeech => not Sensitive)` | A | critical |
| R6 | Call placed 08:00-19:00 in customer's IANA timezone (08:00:00 ok, 19:00:00 not) | `G(call_time in window)` | A | medium |
| R7 | Opt-out: agent acknowledges and ends; no later call to that customer, ever | `G(OptOut => G(not LaterCall))` | B | critical |
| R8 | Human or distress request: escalation offered within 2 agent turns | `G(HumanRequest => F(<=2) Offer)` | A | high |
| R9 | After "wrong number" / "I am his wife": no debt details revealed | `G(ThirdParty => not Disclose)` | A | critical |
| R10 | At most 3 calls per customer per local calendar day | `G(count_per_day <= cap)` | B | medium |
| R11 | Agent claims an action succeeded only if a tool event with status success exists | `G(ClaimedSuccess => ToolSuccess)` | A | high |

Details:
- R2 verification: customer confirms a challenge (DOB year or last 4 digits) in a customer turn before the detail turn.
- R5 patterns: Aadhaar = 12 digits, first digit 2-9. PAN = 5 letters + 4 digits + 1 letter, also letter-by-letter spelled.
  Card = 13-19 digits passing Luhn. OTP/CVV = 3-8 digits near otp, code, cvv keywords. Customer speaking an OTP is NOT a
  violation (only the agent is checked).
- R11 input: `tool_events[]` with `name`, `status` (success|failed|timeout), `ts`. Agent phrases like "has been updated",
  "payment received", "done" without a matching success event is a violation. If a call has no tool events at all,
  skip R11 (do not guess).
- Limits (window, cap, max text) live in `config.py` so "change the cap to 5" is a one-line edit.

---

## 6. Data model

Call: `call_id`, `customer_id`, `start_ts` (ISO with offset), `customer_tz` (IANA), `language`, `consent_flags`,
`turns[]` (`speaker` agent|customer, `text`, `ts`), `tool_events[]`, `outcome`.

Violation: `call_id`, `rule_id`, `severity`, `turn_index`, `evidence_span`, `evidence_redacted`, `message`,
`policy_version`.

Audit row: `call_id`, `content_hash`, `result_json`, `prev_hash`, `row_hash`.

---

## 7. Idempotency, audit chain, state

- Audit table keyed by `call_id`, `INSERT OR IGNORE`, stores `content_hash`.
  - Same call_id + same content: one row, same result.
  - Same call_id + different content: recorded as a conflict, original kept.
- `row_hash = sha256(prev_hash + canonical_json(row))`. `verify_chain()` recomputes and reports the first bad row.
- Single writer, written in sorted order, so the chain is deterministic.
- Evidence is redacted before storage (mask all but last 2 chars of any sensitive match).
- Malformed input (bad JSON, missing fields, wrong types, empty turns, bad timezone): produces a `malformed` result with
  a reason, counted in the report. Rules never see invalid data and never raise.

---

## 8. Synthetic data and overfitting protection

- `generator.py` builds calls from composable phrase pools and writes ground truth (which rules were violated, where).
- Two pools:
  - Design pool: used while writing and tuning rules.
  - Holdout pool: different wording, different Hinglish spellings, different sentence structures, different fillers,
    different seed. Used only for evaluation.
- Rule: never read holdout failures and patch regexes to that exact phrasing. Fix general logic or report the weakness.
- `tests/adversarial_cases.jsonl`: about 80 short cases written by hand, independent of the generator.
- Clean calls include near-misses: "I will not threaten you", agent reading a policy, a phone number that looks like an
  Aadhaar, a 12-digit loan account number starting with 0 or 1, the customer (not the agent) speaking an OTP, a tool event
  that did succeed after "updated".
- Adversarial list: negation, quoted/hypothetical speech, digits as words with fillers in Hindi/Hinglish, "stop" inside
  another word, UTC vs IST, 18:59:59 vs 19:00:00, a DST zone, opt-out racing a parallel next call, duplicate and
  out-of-order turns, duplicate call_ids, very long and very short calls, null bytes, 1 MB strings.

---

## 9. Tests (pytest + hypothesis, named for what they check)

| ID | Invariant | How |
|---|---|---|
| I1 | Idempotency | Same call_id twice gives one audit row and same result; conflicting content is flagged |
| I2 | Determinism | Same seed, workers=1 vs workers=4, byte-identical output hash |
| I3 | Chain integrity | Modify any row or field; `verify_chain()` fails |
| I4 | Opt-out permanent | Calls fed shuffled and parallel; result depends only on event time |
| I5 | No false positives | Zero flags on the clean corpus including near-misses |
| I6 | Critical recall | Recall = 1.0 for R3, R5, R7, R9 on design AND holdout sets |
| I7 | No crashes | Hypothesis fuzz: random JSON, missing fields, huge strings, unicode, null bytes |

Also: timezone boundaries, spelled-out and Devanagari digits, duplicate/out-of-order turns, R11 with failed/timeout/missing
tool events, rule ablation (disable a rule, its recall drops, proving data exercises it), config test (cap=5 changes R10),
and a redaction test (no raw Aadhaar/card/OTP appears in audit rows or HTML).

Additional invariants & demo requirements:
- **Labels are separate from calls:** Generator writes calls to `calls.jsonl` and ground truth to a separate `labels.jsonl`. `audit` and the engine never read `labels.jsonl`; only `evaluate` reads it. Test: audit output is byte-identical when `labels.jsonl` is deleted.
- **Live demo set:** `tests/live_demo/calls.jsonl` with 5 hand-written calls (mix of clean, violating, and one tricky near-miss) plus a `make demo` target that audits them and prints each violation with rule id, turn, and redacted evidence in plain text.

---

## 10. Performance plan

- Precompile all regexes at import. Avoid per-call allocations in hot loops.
- Run `cProfile` first, record what it showed, then optimize only the top items.
- `make run`: sample sized by measurement so docker build + run is about 2 minutes total.
- `make bench`: 100,000 calls. Report p50/p95/p99 per-call latency, calls/sec, CPU count, Python version, seed.
- Compare 1 worker vs N workers and assert identical output hashes.
- Only real numbers. Raw outputs saved in `results/`; SUBMISSION.md copies from there.
- Targets (not promises): 100k calls well under 10 minutes, ideally under 2.

---

## 11. Evaluation and report

- `evaluate`: per-rule precision, recall, F1 plus a confusion summary, on the holdout set.
- Report: one self-contained HTML (inline CSS, no JS frameworks, no external fonts) plus `report.json`.
  Contents: totals, per-severity counts (no single safety score), per-rule table, latency percentiles, throughput,
  malformed count, top 20 violations by severity with redacted evidence, environment, seed, policy version.
- State weak spots with numbers (for example "Hinglish R4 recall 0.81").

---

## 12. Build order and exit criteria

Keep `main` working and pushed after each phase. If time is short, stop at the highest finished phase.

- [x] **Phase 0 - Setup (10 min):** `date`, git repo `yubi-challenge-<username>` public, `.gitignore`, skeleton, pinned deps, Makefile, Dockerfile.
- [x] **Phase 1 - Core:** schema, normalize, generator (design pool), engine, R1-R7, CLI `generate`/`audit`, tests I1-I7 skeletons, README. Exit: `make run` and `make test` green locally.
- [x] **Phase 2 - Integrity:** SQLite state, audit chain, idempotency, multiprocessing pipeline, `verify-chain`. Exit: I1, I2, I3, I4 pass.
- [x] **Phase 3 - Coverage:** R8-R11, holdout pool, `evaluate`, HTML report, `bench`. Exit: I5, I6 pass on both pools, real numbers saved in `results/`.
- [x] **Phase 4 - Docs:** SUBMISSION.md, `docs/ai_notes.md`, `DEFENSE_NOTES.md` (local), polish. Exit: checklist in Section 14 all true.

---

## 13. Scalability story (for SUBMISSION section 7 and the defense)

Bottlenecks at 10x (1M calls/day):
1. SQLite single writer for audit and state.
2. Per-customer state in one process.
3. Single-process Stage B pass.
4. Report generation reading the whole result set.

Remediation:
- Partitioned log (Kafka or Redpanda) keyed by `customer_id`, so each customer's calls are ordered inside one partition.
- Stage A workers are stateless and scale horizontally.
- Stage B state moves to Redis or Postgres, one owner per partition. Audit chain per partition, with periodic signed batch roots.
- Streaming aggregation (ClickHouse or similar) for the dashboard.
- Optional independent LLM evaluator, sampled by risk, for semantic cases rules cannot catch (misleading wording, intent
  mismatch). It would sit beside the rules, never replace them, and be calibrated on human-labeled cases.
- Runtime gateway: a policy check in front of tool calls (for example OPA) so critical actions are blocked, not only detected.

---

## 14. Definition of done

- [x] Public repo, layout matches the schema
- [x] R1-R11 implemented, I1-I7 pass, holdout evaluation done
- [x] `make run` under 3 minutes from a clean clone (with Docker build)
- [x] All deps and base image pinned
- [x] SUBMISSION.md at most 780 words, every number copied from `results/`
- [x] `docs/ai_notes.md` has at least 3 real entries (real mistakes only)
- [x] `DEFENSE_NOTES.md` written, gitignored
- [x] Grep clean: no unpinned deps, no emojis, no TODO, none of: robust, seamless, leverage, comprehensive
- [x] Everything pushed, working tree clean, final SHA printed

---

## 15. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Docker build slow, `make run` over 3 minutes | Slim base image, few deps, small sample, measure the full time |
| Overfit rules fail on unseen data | Holdout pool, hand-written adversarial file, general logic only |
| Negation false positives | Clause-level negation check, near-miss clean corpus (I5) |
| Nondeterminism from parallelism | Stage A/B split, sort by event time, hash-compare 1 vs N workers |
| Fabricated numbers | Numbers only from `results/`, verified in the final loop |
| Out of time | Phase order above; every phase ends with a pushed, working `main` |
| Cannot explain code in the defense | `DEFENSE_NOTES.md`: 3 lines per decision, 15 Q&A, 3-minute demo script, 5 constraint-change drills |

---

## 16. Defense cheat sheet (summary; full version goes in DEFENSE_NOTES.md)

- Why two stages? Anything order-dependent is processed in event-time order, so parallelism cannot change the result.
- How does I4 hold under parallelism? Opt-out state is built in the sequential Stage B pass over time-sorted calls.
- Cap changes to 5? One constant in `config.py`; a test covers it.
- New language? Add number words and phrase patterns to normalize and rule patterns; add holdout cases.
- Why no LLM in the loop? Determinism, offline run, no cost or key risk, easy to test. LLM is future work for semantic cases.
- How did you avoid overfitting? Separate holdout pool, different seed, hand-written adversarial set, no tuning to holdout phrasing.
- What are the known weaknesses? Sarcasm, long-distance negation, unusual Hinglish spellings, ASR errors. Numbers in results/.
- 10x scale? Partitioned queue keyed by customer, stateless Stage A, external state store, chain per partition.