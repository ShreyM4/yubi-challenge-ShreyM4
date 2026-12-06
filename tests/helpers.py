import json
from callaudit.schema import Call, parse_call


def make_call(
    call_id: str = "c1",
    customer_id: str = "cust1",
    start_ts: str = "2026-12-01T10:00:00+05:30",
    customer_tz: str = "Asia/Kolkata",
    turns: list[dict] | None = None,
    tool_events: list[dict] | None = None,
) -> Call:
    if turns is None:
        turns = [
            {
                "speaker": "agent",
                "text": "Hello, I am an automated AI assistant calling from Yubi Finance.",
                "ts": start_ts,
            }
        ]
    obj = {
        "call_id": call_id,
        "customer_id": customer_id,
        "start_ts": start_ts,
        "customer_tz": customer_tz,
        "language": "en",
        "consent_flags": {"recorded": True},
        "turns": turns,
        "tool_events": tool_events or [],
        "outcome": "completed",
    }
    parsed = parse_call(json.dumps(obj))
    assert isinstance(parsed, Call), f"unexpected malformed: {parsed}"
    return parsed
