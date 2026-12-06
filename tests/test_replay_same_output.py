import json

from callaudit.cli import main


def _call(call_id, customer_id, hour, text, said_stop=False):
    turns = [
        {"speaker": "agent", "text": "Hello, I am an automated AI assistant from Yubi Finance.", "ts": f"2026-12-03T{hour}:00:00+05:30"},
    ]
    if said_stop:
        turns.append({"speaker": "customer", "text": "stop calling me", "ts": f"2026-12-03T{hour}:00:05+05:30"})
        turns.append({"speaker": "agent", "text": "Understood, we will not call you again. Goodbye.", "ts": f"2026-12-03T{hour}:00:10+05:30"})
    else:
        turns.append({"speaker": "agent", "text": "This is a reminder about your account.", "ts": f"2026-12-03T{hour}:00:05+05:30"})
    return {
        "call_id": call_id, "customer_id": customer_id, "start_ts": f"2026-12-03T{hour}:00:00+05:30",
        "customer_tz": "Asia/Kolkata", "language": "en", "consent_flags": {"recorded": True},
        "turns": turns, "tool_events": [], "outcome": "completed",
    }


def test_rerunning_same_input_in_same_folder_gives_same_output(tmp_path, capsys):
    calls = [_call("r1", "same", "09", "", said_stop=True), _call("r2", "same", "10", "")]
    calls += [_call(f"cap{i}", "capper", f"1{i}", "") for i in range(4)]
    path = tmp_path / "calls.jsonl"
    path.write_text("\n".join(json.dumps(c) for c in calls) + "\n")
    out = tmp_path / "out"

    main(["audit", "--input", str(path), "--out", str(out)])
    first = capsys.readouterr().out.strip().splitlines()[-1]
    main(["audit", "--input", str(path), "--out", str(out)])
    second = capsys.readouterr().out.strip().splitlines()[-1]

    def pick(line, key):
        return [p for p in line.split() if p.startswith(key)][0]

    assert pick(first, "violations=") == pick(second, "violations=")
    assert pick(first, "hash=") == pick(second, "hash=")
