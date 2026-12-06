from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3

from callaudit.schema import CallAuditResult, Violation, canonical_json

GENESIS_HASH = "GENESIS"


def compute_row_hash(prev_hash: str, call_id: str, content_hash: str, result_json: str) -> str:
    payload = canonical_json(
        {
            "call_id": call_id,
            "content_hash": content_hash,
            "result_json": result_json,
        }
    )
    return hashlib.sha256((prev_hash + payload).encode("utf-8")).hexdigest()


def serialize_result(result: CallAuditResult) -> str:
    return canonical_json(
        {
            "call_id": result.call_id,
            "customer_id": result.customer_id,
            "start_ts_utc": result.start_ts_utc,
            "customer_tz": result.customer_tz,
            "truncated": result.truncated,
            "violations": [asdict(v) for v in result.violations],
        }
    )


class AuditLog:
    """Append-only, hash-chained SQLite audit log with idempotency by call_id."""

    def __init__(self, db_or_conn: Path | str | sqlite3.Connection = ":memory:") -> None:
        if isinstance(db_or_conn, sqlite3.Connection):
            self.conn = db_or_conn
            self._owns_conn = False
        else:
            self.conn = sqlite3.connect(str(db_or_conn))
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self._owns_conn = True
        self._init_tables()
        self._last_hash = self._fetch_last_hash()

    def _init_tables(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                call_id TEXT UNIQUE NOT NULL,
                content_hash TEXT NOT NULL,
                result_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                row_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_conflicts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                call_id TEXT NOT NULL,
                existing_hash TEXT NOT NULL,
                new_hash TEXT NOT NULL,
                detected_at TEXT NOT NULL
            );
            """
        )

    def _fetch_last_hash(self) -> str:
        row = self.conn.execute(
            "SELECT row_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else GENESIS_HASH

    def stored_violations(self, call_id: str, content_hash: str) -> list[Violation] | None:
        """Violations saved for this exact call content, or None if it was never audited."""
        row = self.conn.execute(
            "SELECT result_json FROM audit_log WHERE call_id = ? AND content_hash = ?",
            (call_id, content_hash),
        ).fetchone()
        if row is None:
            return None
        out = []
        for v in json.loads(row[0])["violations"]:
            span = v.get("evidence_span")
            v["evidence_span"] = tuple(span) if span is not None else None
            out.append(Violation(**v))
        return out

    def append(self, result: CallAuditResult) -> str:
        """Append result if new. Returns 'inserted', 'duplicate', or 'conflict'."""
        existing = self.conn.execute(
            "SELECT content_hash FROM audit_log WHERE call_id = ?",
            (result.call_id,),
        ).fetchone()

        if existing is not None:
            if existing[0] == result.content_hash:
                return "duplicate"
            self.conn.execute(
                """
                INSERT INTO audit_conflicts (call_id, existing_hash, new_hash, detected_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    result.call_id,
                    existing[0],
                    result.content_hash,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            result.conflict = True
            return "conflict"

        result_json = serialize_result(result)
        prev_hash = self._last_hash
        row_hash = compute_row_hash(prev_hash, result.call_id, result.content_hash, result_json)
        self.conn.execute(
            """
            INSERT INTO audit_log (call_id, content_hash, result_json, prev_hash, row_hash)
            VALUES (?, ?, ?, ?, ?)
            """,
            (result.call_id, result.content_hash, result_json, prev_hash, row_hash),
        )
        self._last_hash = row_hash
        return "inserted"

    def commit(self) -> None:
        self.conn.commit()

    def close(self) -> None:
        if self._owns_conn:
            self.conn.commit()
            self.conn.close()


def verify_chain(db_path: Path | str) -> tuple[bool, int | None, str]:
    """Recompute every row_hash in audit_log and report the first bad row if any."""
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT seq, call_id, content_hash, result_json, prev_hash, row_hash "
            "FROM audit_log ORDER BY seq ASC"
        ).fetchall()
    finally:
        conn.close()

    expected_prev = GENESIS_HASH
    for seq, call_id, content_hash, result_json, prev_hash, row_hash in rows:
        if prev_hash != expected_prev:
            return (False, seq, f"prev_hash mismatch at seq={seq}")
        expected_hash = compute_row_hash(prev_hash, call_id, content_hash, result_json)
        if row_hash != expected_hash:
            return (False, seq, f"row_hash mismatch at seq={seq} (call_id={call_id})")
        expected_prev = row_hash

    return (True, None, f"verified {len(rows)} rows")


def read_audit_rows(db_path: Path | str) -> list[dict]:
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT seq, call_id, content_hash, result_json, prev_hash, row_hash "
            "FROM audit_log ORDER BY seq ASC"
        ).fetchall()
    finally:
        conn.close()
    return [
        {
            "seq": seq,
            "call_id": call_id,
            "content_hash": content_hash,
            "result": json.loads(result_json),
            "prev_hash": prev_hash,
            "row_hash": row_hash,
        }
        for seq, call_id, content_hash, result_json, prev_hash, row_hash in rows
    ]
