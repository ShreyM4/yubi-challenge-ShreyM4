from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import sqlite3
import time

from callaudit.audit_log import AuditLog
from callaudit.config import DAILY_CALL_CAP
from callaudit.engine import audit_call_stage_a
from callaudit.schema import Call, CallAuditResult, MalformedCall, canonical_json, parse_call
from callaudit.state import StateStore


@dataclass(slots=True)
class PipelineSummary:
    total_lines: int
    valid_calls: int
    malformed_calls: list[MalformedCall] = field(default_factory=list)
    results: list[CallAuditResult] = field(default_factory=list)
    conflicts: int = 0
    duplicates: int = 0
    elapsed_seconds: float = 0.0
    per_call_latencies_ms: list[float] = field(default_factory=list)
    output_hash: str = ""


def _process_chunk(
    items: list[tuple[int, Call, set[str] | None]],
) -> list[tuple[int, CallAuditResult, bool, float]]:
    out: list[tuple[int, CallAuditResult, bool, float]] = []
    for idx, call, disabled in items:
        t0 = time.perf_counter()
        res, opted_out = audit_call_stage_a(call, disabled_rules=disabled)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        out.append((idx, res, opted_out, dt_ms))
    return out


def run_pipeline(
    calls_path: Path,
    db_path: Path | str = ":memory:",
    workers: int = 1,
    daily_cap: int = DAILY_CALL_CAP,
    disabled_rules: set[str] | None = None,
) -> PipelineSummary:
    t_start = time.perf_counter()
    malformed: list[MalformedCall] = []
    valid_calls: list[tuple[int, Call]] = []
    total_lines = 0

    with calls_path.open("r", encoding="utf-8") as f:
        for line in f:
            raw = line.strip()
            if not raw:
                continue
            total_lines += 1
            parsed = parse_call(raw)
            if isinstance(parsed, MalformedCall):
                malformed.append(parsed)
            else:
                valid_calls.append((total_lines - 1, parsed))

    # Stage A: parallel stateless per-call checks
    stage_a_outputs: list[tuple[int, CallAuditResult, bool, float]] = []
    if workers <= 1 or len(valid_calls) < 100:
        stage_a_outputs = _process_chunk(
            [(idx, c, disabled_rules) for idx, c in valid_calls]
        )
    else:
        chunk_size = max(1, (len(valid_calls) + workers - 1) // workers)
        chunks = [
            [(idx, c, disabled_rules) for idx, c in valid_calls[i : i + chunk_size]]
            for i in range(0, len(valid_calls), chunk_size)
        ]
        with ProcessPoolExecutor(max_workers=workers) as pool:
            for chunk_res in pool.map(_process_chunk, chunks):
                stage_a_outputs.extend(chunk_res)

    # Re-order by input index first, then sort by event time (start_ts_utc, call_id) for Stage B
    stage_a_outputs.sort(key=lambda item: item[0])
    latencies_ms = [item[3] for item in stage_a_outputs]
    stage_a_outputs.sort(key=lambda item: (item[1].start_ts_utc, item[1].call_id))

    # Stage B: single sequential pass in event-time order using one shared connection
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    state = StateStore(conn)
    audit_log = AuditLog(conn)
    final_results: list[CallAuditResult] = []
    conflicts = 0
    duplicates = 0

    try:
        for _, res, opted_out, _ in stage_a_outputs:
            stored = audit_log.stored_violations(res.call_id, res.content_hash)
            if stored is not None:
                # replay of an already audited call: reuse its saved result so the output is identical
                res.violations = stored
                duplicates += 1
                final_results.append(res)
                continue
            extra = state.apply_stage_b(
                res,
                opted_out_in_call=opted_out,
                daily_cap=daily_cap,
                disabled_rules=disabled_rules,
            )
            if extra:
                res.violations.extend(extra)
            status = audit_log.append(res)
            if status == "conflict":
                conflicts += 1
            elif status == "duplicate":
                duplicates += 1
            final_results.append(res)
        conn.commit()
    finally:
        state.close()
        audit_log.close()
        conn.close()

    # Deterministic hash over sorted results
    hasher = hashlib.sha256()
    for res in final_results:
        payload = canonical_json(
            {
                "call_id": res.call_id,
                "violations": [
                    {
                        "rule_id": v.rule_id,
                        "turn_index": v.turn_index,
                        "message": v.message,
                    }
                    for v in res.violations
                ],
            }
        )
        hasher.update(payload.encode("utf-8"))

    elapsed = time.perf_counter() - t_start
    return PipelineSummary(
        total_lines=total_lines,
        valid_calls=len(valid_calls),
        malformed_calls=malformed,
        results=final_results,
        conflicts=conflicts,
        duplicates=duplicates,
        elapsed_seconds=elapsed,
        per_call_latencies_ms=latencies_ms,
        output_hash=hasher.hexdigest(),
    )
