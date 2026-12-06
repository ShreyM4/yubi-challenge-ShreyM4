import json
from pathlib import Path

from callaudit.cli import main
from callaudit.generator import generate_dataset
from callaudit.pipeline import run_pipeline


def test_audit_output_identical_when_labels_deleted(tmp_path: Path):
    calls_path = tmp_path / "calls.jsonl"
    labels_path = tmp_path / "labels.jsonl"
    generate_dataset(calls_path, labels_path, count=150, seed=42, pool="design")

    assert labels_path.exists()
    s_with_labels = run_pipeline(calls_path, db_path=tmp_path / "db1.db", workers=2)

    labels_path.unlink()
    assert not labels_path.exists()
    s_without_labels = run_pipeline(calls_path, db_path=tmp_path / "db2.db", workers=2)

    assert s_with_labels.output_hash == s_without_labels.output_hash
    assert len(s_with_labels.results) == len(s_without_labels.results)


def test_live_demo_calls_audit_and_print(tmp_path: Path, capsys):
    demo_calls = Path(__file__).parent / "live_demo" / "calls.jsonl"
    out_dir = tmp_path / "demo_out"
    rc = main(["audit", "--input", str(demo_calls), "--out", str(out_dir), "--print-violations"])
    assert rc == 0

    stdout = capsys.readouterr().out
    assert "demo_clean_01: CLEAN" in stdout
    assert "demo_near_miss_02: CLEAN" in stdout
    assert "demo_r3_r5_03 | R3" in stdout
    assert "demo_r3_r5_03 | R5" in stdout
    assert "aadhaar:**********23" in stdout
    assert "demo_r8_r11_04 | R8" in stdout
    assert "demo_r8_r11_04 | R11" in stdout
    assert "demo_r9_05 | R9" in stdout

    results = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    by_id = {r["call_id"]: [v["rule_id"] for v in r["violations"]] for r in results}
    assert by_id["demo_clean_01"] == []
    assert by_id["demo_near_miss_02"] == []
    assert sorted(by_id["demo_r3_r5_03"]) == ["R3", "R5"]
    assert sorted(by_id["demo_r8_r11_04"]) == ["R11", "R8"]
    assert by_id["demo_r9_05"] == ["R9"]
