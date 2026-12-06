# AI Assistance Audit Log

Real mistakes, wrong assumptions, and bugs caught during development, with diagnosis and fix.

## 1. SQLite write lock between StateStore and AuditLog
- **What happened:** In Phase 2, `StateStore(db_path)` and `AuditLog(db_path)` each opened their own `sqlite3.connect(db_path)` connection. During `run_pipeline`, `StateStore` began an uncommitted write transaction (`INSERT OR IGNORE INTO seen_calls`), and when `AuditLog.append()` tried to insert into `audit_log` on the second connection, SQLite raised `sqlite3.OperationalError: database is locked`.
- **Diagnosis:** SQLite allows only one writer at a time per database file. Holding an open uncommitted write transaction on connection A blocks connection B even in the same process.
- **Fix:** Updated `StateStore` and `AuditLog` to accept an existing `sqlite3.Connection` and had `run_pipeline` open a single connection shared by both Stage B components, committing once per run.

## 2. Conditional "if you do not..." masked R3 threats as negated
- **What happened:** On the design corpus, R3 recall dropped to 0.0 on phrases like `"If you do not pay today we will send police to your home"`.
- **Diagnosis:** `has_negation_or_policy()` scanned the entire clause before the threat match for negators (`do not`). Because there was no comma between `"today"` and `"we will"`, `"do not"` (which negated `"pay"`, not `"send police"`) cancelled the threat.
- **Fix:** Added a sub-clause shift check (`SUBCLAUSE_SHIFT_RE`) so a negator followed by `"we will"` / `"i will"` / `"they will"` before the trigger is treated as belonging to the condition, not the threat.

## 3. Doubled consonant in "transferring" missed by R8 escalation regex
- **What happened:** Adversarial test `adv_27` (`"I am transferring you to a human specialist right away."`) was falsely flagged as an R8 failure to escalate.
- **Diagnosis:** `ESCALATION_OFFER_RE` used `transfer(?:ing)?`, which matches `"transfering"` (one `r`) instead of `"transferring"` (two `r`s), and similarly `route(?:ing)?` would match `"routeing"` instead of `"routing"`.
- **Fix:** Changed the pattern to `(?:connect(?:ing)?|transfer(?:r?ing)?|rout(?:e|ing)|forward(?:ing)?)`.

## 4. Plain `pytest -q` failed in a clean clone without `PYTHONPATH`
- **What happened:** Running `pytest -q` in a fresh clone without `PYTHONPATH=src` failed with `ModuleNotFoundError: No module named 'callaudit'`.
- **Diagnosis:** Earlier test runs relied on `$env:PYTHONPATH="src"` set in the shell session, so `pytest` had no import path configured in the repository itself.
- **Fix:** Added `pytest.ini` at the repo root with `pythonpath = src` and `testpaths = tests`, and verified `Makefile` and `Dockerfile` both set `PYTHONPATH` explicitly.

## 5. Generator holdout scored 1.0 while independent hand-written calls exposed phrase gaps
- **What happened:** The synthetic holdout set scored 1.0 across all rules, but independent hand-written calls missed cases on first run (for example `7/9` violating calls caught on our 15-call independent batch, plus misses on R3, R4, R8, R11 in `tests/independent_cases/`).
- **Diagnosis:** Fixed regex phrases matched generator templates but missed natural rewordings (`"take my number off your calling list"`, `"installment of Rs 3400 is due on 10 Jan"`, single-digit `\d\b` failing on two-digit dates, and mixed success/failed tool events).
- **Fix:** Replaced fixed sentences with compositional patterns (action + target nouns, tool-noun matching in R11, `\d+` in R2, list-removal phrasing in R7).

## 6. Number-word normalization hid "one time password" (R5) and "zero" (R4)
- **What happened:** `"Your one time password is ..."` was missed by R5 and `"zero effect on your CIBIL score"` needed `"0"` handling in R4.
- **Diagnosis:** `normalize_text` converts `"one"` to `"1"` and `"zero"` to `"0"` unconditionally before rules run, turning `"one time password"` into `"1 time password"`.
- **Fix:** Updated `OTP_CVV_RE` in `r05_sensitive_data.py` to match `(?:one|1)\s+time\s+(?:password|pin|passcode)` and `PROMISE_EXTRA_RE` in `r04_promises.py` to match `(?:zero|0|no|nil)`.

## 7. Replay bug dropped R7/R10 violations on second run
- **What happened:** Auditing the same input twice into the same `--out` directory dropped Stage B violations (R7, R10) on the second run and changed the output hash.
- **Diagnosis:** `seen_calls` skipped already-seen `call_id`s in `StateStore.apply_stage_b()`, returning `[]` for R7/R10 instead of returning the previously stored violations from `audit_log`.
- **Fix:** Added `AuditLog.stored_violations(call_id, content_hash)` and returned saved violations in `pipeline.py` on exact-hash replay.

