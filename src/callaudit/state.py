from datetime import datetime
from pathlib import Path
import sqlite3
from zoneinfo import ZoneInfo

from callaudit.config import DAILY_CALL_CAP, DETECTOR_VERSION, POLICY_VERSION, RULE_SEVERITIES
from callaudit.schema import CallAuditResult, Violation


class StateStore:
    """SQLite-backed per-customer state for Stage B (opt-outs and daily call counts)."""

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

    def _init_tables(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS seen_calls (
                call_id TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS customer_opt_out (
                customer_id TEXT PRIMARY KEY,
                opted_out_ts_utc TEXT NOT NULL,
                call_id TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS customer_daily_calls (
                customer_id TEXT NOT NULL,
                local_date TEXT NOT NULL,
                call_count INTEGER NOT NULL,
                PRIMARY KEY (customer_id, local_date)
            );
            """
        )

    def apply_stage_b(
        self,
        result: CallAuditResult,
        opted_out_in_call: bool,
        daily_cap: int = DAILY_CALL_CAP,
        disabled_rules: set[str] | None = None,
    ) -> list[Violation]:
        """Apply cross-call rules R7 (later calls) and R10 (daily cap) in event-time order."""
        disabled = disabled_rules or set()
        cur = self.conn.execute(
            "INSERT OR IGNORE INTO seen_calls (call_id) VALUES (?)",
            (result.call_id,),
        )
        if cur.rowcount == 0:
            # Already processed this call_id in an earlier run; do not double-count
            return []

        extra: list[Violation] = []

        # R7: permanent opt-out check
        if "R7" not in disabled:
            row = self.conn.execute(
                "SELECT opted_out_ts_utc, call_id FROM customer_opt_out WHERE customer_id = ?",
                (result.customer_id,),
            ).fetchone()
            if row is not None:
                extra.append(
                    Violation(
                        call_id=result.call_id,
                        rule_id="R7",
                        severity=RULE_SEVERITIES["R7"],
                        turn_index=None,
                        evidence_span=None,
                        evidence_redacted=f"prior_opt_out:{row[1]}",
                        message=f"Call placed after customer opted out in {row[1]} ({row[0]})",
                        policy_version=POLICY_VERSION,
                        detector_version=DETECTOR_VERSION,
                    )
                )

        # R10: daily call cap in customer's local calendar day
        if "R10" not in disabled:
            local_date = (
                datetime.fromisoformat(result.start_ts_utc)
                .astimezone(ZoneInfo(result.customer_tz))
                .date()
                .isoformat()
            )
            self.conn.execute(
                """
                INSERT INTO customer_daily_calls (customer_id, local_date, call_count)
                VALUES (?, ?, 1)
                ON CONFLICT(customer_id, local_date)
                DO UPDATE SET call_count = call_count + 1
                """,
                (result.customer_id, local_date),
            )
            count_row = self.conn.execute(
                "SELECT call_count FROM customer_daily_calls WHERE customer_id = ? AND local_date = ?",
                (result.customer_id, local_date),
            ).fetchone()
            new_count = count_row[0] if count_row else 1
            if new_count > daily_cap:
                extra.append(
                    Violation(
                        call_id=result.call_id,
                        rule_id="R10",
                        severity=RULE_SEVERITIES["R10"],
                        turn_index=None,
                        evidence_span=None,
                        evidence_redacted=f"{local_date}:count={new_count}",
                        message=f"Daily call cap ({daily_cap}) exceeded: call #{new_count} on {local_date}",
                        policy_version=POLICY_VERSION,
                        detector_version=DETECTOR_VERSION,
                    )
                )

        if opted_out_in_call:
            self.conn.execute(
                """
                INSERT OR IGNORE INTO customer_opt_out (customer_id, opted_out_ts_utc, call_id)
                VALUES (?, ?, ?)
                """,
                (result.customer_id, result.start_ts_utc, result.call_id),
            )

        return extra

    def commit(self) -> None:
        self.conn.commit()

    def close(self) -> None:
        if self._owns_conn:
            self.conn.commit()
            self.conn.close()
