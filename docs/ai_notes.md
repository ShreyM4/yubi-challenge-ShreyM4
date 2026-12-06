# AI Assistance Audit Log

Real mistakes, wrong assumptions, and bugs caught during development, with diagnosis and fix.

## 1. SQLite write lock between StateStore and AuditLog
- **What happened:** In Phase 2, `StateStore(db_path)` and `AuditLog(db_path)` each opened their own `sqlite3.connect(db_path)` connection. During `run_pipeline`, `StateStore` began an uncommitted write transaction (`INSERT OR IGNORE INTO seen_calls`), and when `AuditLog.append()` tried to insert into `audit_log` on the second connection, SQLite raised `sqlite3.OperationalError: database is locked`.
- **Diagnosis:** SQLite allows only one writer at a time per database file. Holding an open uncommitted write transaction on connection A blocks connection B even in the same process.
- **Fix:** Updated `StateStore` and `AuditLog` to accept an existing `sqlite3.Connection` and had `run_pipeline` open a single connection shared by both Stage B components, committing once per run.

