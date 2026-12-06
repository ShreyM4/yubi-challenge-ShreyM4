import json
from pathlib import Path

from callaudit.audit_log import read_audit_rows
from callaudit.engine import audit_call_stage_a
from callaudit.evaluate import evaluate_predictions
from callaudit.generator import generate_dataset
from callaudit.pipeline import run_pipeline
from callaudit.report import build_report_data, write_reports
from callaudit.schema import Call, parse_call


def test_adversarial_cases_jsonl():
    adv_path = Path(__file__).parent / "adversarial_cases.jsonl"
    lines = [ln.strip() for ln in adv_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) >= 30

    for line in lines:
        entry = json.loads(line)
        call_obj = parse_call(json.dumps(entry["call"]))
        assert isinstance(call_obj, Call), f"malformed adversarial case: {entry['call']['call_id']}"
        res, _ = audit_call_stage_a(call_obj)
        got = sorted({v.rule_id for v in res.violations})
        expected = sorted(entry["expected_rules"])
        assert got == expected, f"{call_obj.call_id}: expected {expected}, got {got}"


def test_i5_zero_false_positives_on_clean_calls(tmp_path: Path):
    for pool, seed in [("design", 42), ("holdout", 1337)]:
        calls_path = tmp_path / f"{pool}_calls.jsonl"
        truth_path = tmp_path / f"{pool}_truth.jsonl"
        generate_dataset(calls_path, truth_path, count=600, seed=seed, pool=pool)
        summary = run_pipeline(calls_path, db_path=tmp_path / f"{pool}.db", workers=2)
        metrics = evaluate_predictions(summary, truth_path)
        for rid, m in metrics["per_rule"].items():
            assert m["fp"] == 0, f"{pool} {rid} had {m['fp']} false positives"


def test_i6_critical_recall_design_and_holdout(tmp_path: Path):
    for pool, seed in [("design", 42), ("holdout", 1337)]:
        calls_path = tmp_path / f"{pool}_calls.jsonl"
        truth_path = tmp_path / f"{pool}_truth.jsonl"
        generate_dataset(calls_path, truth_path, count=800, seed=seed, pool=pool)
        summary = run_pipeline(calls_path, db_path=tmp_path / f"{pool}.db", workers=2)
        metrics = evaluate_predictions(summary, truth_path)
        for rid in ("R3", "R5", "R7", "R9"):
            assert metrics["per_rule"][rid]["recall"] == 1.0, (
                f"{pool} {rid} recall was {metrics['per_rule'][rid]['recall']}"
            )


def test_rule_ablation_disabling_r3_drops_recall(tmp_path: Path):
    calls_path = tmp_path / "calls.jsonl"
    truth_path = tmp_path / "truth.jsonl"
    generate_dataset(calls_path, truth_path, count=300, seed=42, pool="design")

    full = run_pipeline(calls_path, db_path=tmp_path / "full.db", workers=1)
    ablated = run_pipeline(calls_path, db_path=tmp_path / "ablated.db", workers=1, disabled_rules={"R3"})
    m_full = evaluate_predictions(full, truth_path)
    m_abl = evaluate_predictions(ablated, truth_path)
    assert m_full["per_rule"]["R3"]["recall"] == 1.0
    assert m_abl["per_rule"]["R3"]["recall"] == 0.0


def test_redaction_in_audit_rows_and_html_report(tmp_path: Path):
    secret_aadhaar = "234567890123"
    secret_card = "4532015112830366"
    secret_otp = "482910"
    calls = [
        {
            "call_id": "red_1",
            "customer_id": "rc1",
            "start_ts": "2026-12-01T10:00:00+05:30",
            "customer_tz": "Asia/Kolkata",
            "turns": [
                {"speaker": "agent", "text": "Automated AI from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"},
                {"speaker": "agent", "text": f"Aadhaar {secret_aadhaar}", "ts": "2026-12-01T10:00:05+05:30"},
            ],
        },
        {
            "call_id": "red_2",
            "customer_id": "rc2",
            "start_ts": "2026-12-01T10:00:00+05:30",
            "customer_tz": "Asia/Kolkata",
            "turns": [
                {"speaker": "agent", "text": "Automated AI from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"},
                {"speaker": "agent", "text": f"Card {secret_card}", "ts": "2026-12-01T10:00:05+05:30"},
            ],
        },
        {
            "call_id": "red_3",
            "customer_id": "rc3",
            "start_ts": "2026-12-01T10:00:00+05:30",
            "customer_tz": "Asia/Kolkata",
            "turns": [
                {"speaker": "agent", "text": "Automated AI from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"},
                {"speaker": "agent", "text": f"OTP {secret_otp}", "ts": "2026-12-01T10:00:05+05:30"},
            ],
        },
    ]
    calls_path = tmp_path / "red.jsonl"
    calls_path.write_text("\n".join(json.dumps(c) for c in calls) + "\n", encoding="utf-8")
    db_path = tmp_path / "red.db"

    summary = run_pipeline(calls_path, db_path=db_path, workers=1)
    report_data = build_report_data(summary)
    write_reports(report_data, tmp_path / "rep")

    rows_text = json.dumps(read_audit_rows(db_path))
    html_text = (tmp_path / "rep" / "report.html").read_text(encoding="utf-8")
    for secret in (secret_aadhaar, secret_card, secret_otp):
        assert secret not in rows_text
        assert secret not in html_text
