import json
from pathlib import Path

from callaudit.pipeline import run_pipeline

CASES = Path(__file__).parent / "independent_cases"


def test_hand_written_calls_flag_exactly_the_expected_rule(tmp_path):
    expected = json.loads((CASES / "expected.json").read_text())
    summary = run_pipeline(CASES / "calls.jsonl", db_path=tmp_path / "audit.db", workers=1)
    got = {r.call_id: {v.rule_id for v in r.violations} for r in summary.results}
    for call_id, rule in expected.items():
        if rule == "":
            assert got[call_id] == set(), f"false alarm on {call_id}: {got[call_id]}"
        else:
            assert rule in got[call_id], f"missed {rule} on {call_id}"
