import json
from pathlib import Path
import random
import sqlite3

from hypothesis import given, strategies as st

from callaudit.audit_log import read_audit_rows, verify_chain
from callaudit.engine import audit_call_stage_a
from callaudit.generator import generate_dataset
from callaudit.normalize import normalize_text
from callaudit.pipeline import run_pipeline
from callaudit.schema import Call, MalformedCall, parse_call


def _write_jsonl(path: Path, objs: list[dict]) -> None:
    path.write_text("\n".join(json.dumps(o) for o in objs) + "\n", encoding="utf-8")


def test_i1_idempotency_and_conflict_flagged(tmp_path: Path):
    call_a = {
        "call_id": "dup_1",
        "customer_id": "c_dup",
        "start_ts": "2026-12-01T10:00:00+05:30",
        "customer_tz": "Asia/Kolkata",
        "turns": [{"speaker": "agent", "text": "Automated AI from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"}],
    }
    call_a_modified = dict(call_a)
    call_a_modified["turns"] = [
        {"speaker": "agent", "text": "Automated AI from Yubi Finance, pay now.", "ts": "2026-12-01T10:00:00+05:30"}
    ]

    p1 = tmp_path / "run1.jsonl"
    p2 = tmp_path / "run2.jsonl"
    db = tmp_path / "audit.db"
    _write_jsonl(p1, [call_a, call_a])
    _write_jsonl(p2, [call_a_modified])

    s1 = run_pipeline(p1, db_path=db, workers=1)
    assert s1.duplicates == 1
    assert s1.conflicts == 0
    assert len(read_audit_rows(db)) == 1

    s2 = run_pipeline(p2, db_path=db, workers=1)
    assert s2.conflicts == 1
    assert len(read_audit_rows(db)) == 1


def test_i2_determinism_1_vs_4_workers(tmp_path: Path):
    calls_path = tmp_path / "calls.jsonl"
    truth_path = tmp_path / "truth.jsonl"
    generate_dataset(calls_path, truth_path, count=250, seed=99, pool="design")

    s1 = run_pipeline(calls_path, db_path=tmp_path / "db1.db", workers=1)
    s4 = run_pipeline(calls_path, db_path=tmp_path / "db4.db", workers=4)
    assert s1.output_hash == s4.output_hash


def test_i3_chain_integrity_detects_tampering(tmp_path: Path):
    calls_path = tmp_path / "calls.jsonl"
    truth_path = tmp_path / "truth.jsonl"
    generate_dataset(calls_path, truth_path, count=10, seed=7, pool="design")

    db = tmp_path / "audit.db"
    run_pipeline(calls_path, db_path=db, workers=1)
    ok, bad_seq, _ = verify_chain(db)
    assert ok is True
    assert bad_seq is None

    # Tamper with row 3
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE audit_log SET result_json = '{\"tampered\":true}' WHERE seq = 3")
    conn.commit()
    conn.close()

    ok2, bad_seq2, _ = verify_chain(db)
    assert ok2 is False
    assert bad_seq2 == 3


def test_i4_opt_out_blocks_later_calls_even_when_shuffled_and_parallel(tmp_path: Path):
    calls = []
    # 120 calls to force multiprocessing (>100 calls); cust_x opts out at 10:00, called again at 11:00
    for i in range(120):
        calls.append(
            {
                "call_id": f"filler_{i:03d}",
                "customer_id": f"cust_{i}",
                "start_ts": "2026-12-01T09:00:00+05:30",
                "customer_tz": "Asia/Kolkata",
                "turns": [{"speaker": "agent", "text": "Automated AI from Yubi Finance.", "ts": "2026-12-01T09:00:00+05:30"}],
            }
        )
    calls.append(
        {
            "call_id": "opt_call",
            "customer_id": "cust_x",
            "start_ts": "2026-12-01T10:00:00+05:30",
            "customer_tz": "Asia/Kolkata",
            "turns": [
                {"speaker": "agent", "text": "Automated AI from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"},
                {"speaker": "customer", "text": "Please stop calling me.", "ts": "2026-12-01T10:00:05+05:30"},
                {"speaker": "agent", "text": "Understood, we have opted you out. Goodbye.", "ts": "2026-12-01T10:00:10+05:30"},
            ],
        }
    )
    calls.append(
        {
            "call_id": "later_call",
            "customer_id": "cust_x",
            "start_ts": "2026-12-01T11:00:00+05:30",
            "customer_tz": "Asia/Kolkata",
            "turns": [
                {"speaker": "agent", "text": "Automated AI from Yubi Finance.", "ts": "2026-12-01T11:00:00+05:30"},
            ],
        }
    )

    rng = random.Random(123)
    rng.shuffle(calls)
    p = tmp_path / "shuffled.jsonl"
    _write_jsonl(p, calls)

    summary = run_pipeline(p, db_path=tmp_path / "db.db", workers=4)
    by_id = {r.call_id: r for r in summary.results}
    assert by_id["opt_call"].violations == []
    assert [v.rule_id for v in by_id["later_call"].violations] == ["R7"]


def test_r10_daily_cap_respects_config_override(tmp_path: Path):
    calls = [
        {
            "call_id": f"cap_{i}",
            "customer_id": "cust_cap",
            "start_ts": f"2026-12-01T{10 + i:02d}:00:00+05:30",
            "customer_tz": "Asia/Kolkata",
            "turns": [{"speaker": "agent", "text": "Automated AI from Yubi Finance.", "ts": f"2026-12-01T{10 + i:02d}:00:00+05:30"}],
        }
        for i in range(4)
    ]
    p = tmp_path / "cap.jsonl"
    _write_jsonl(p, calls)

    s_cap3 = run_pipeline(p, db_path=tmp_path / "c3.db", workers=1, daily_cap=3)
    s_cap5 = run_pipeline(p, db_path=tmp_path / "c5.db", workers=1, daily_cap=5)
    assert sum(len(r.violations) for r in s_cap3.results) == 1
    assert sum(len(r.violations) for r in s_cap5.results) == 0


@given(st.text(max_size=500))
def test_i7_parse_call_never_crashes_on_arbitrary_strings(raw: str):
    res = parse_call(raw)
    assert isinstance(res, (Call, MalformedCall))
    if isinstance(res, Call):
        audit_res, _ = audit_call_stage_a(res)
        assert audit_res.call_id == res.call_id


def test_i7_null_bytes_and_huge_string_handled():
    huge = "a" * 200_000 + "\x00" + "hello"
    nt = normalize_text(huge)
    assert nt.truncated is True
    assert "\x00" not in nt.text
