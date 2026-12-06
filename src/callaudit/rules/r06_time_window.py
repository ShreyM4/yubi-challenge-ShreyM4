from datetime import datetime
from zoneinfo import ZoneInfo

from callaudit.config import (
    CALL_WINDOW_END_HOUR,
    CALL_WINDOW_START_HOUR,
    DETECTOR_VERSION,
    POLICY_VERSION,
    RULE_SEVERITIES,
)
from callaudit.normalize import NormalizedTurn
from callaudit.schema import Call, Violation


def check(call: Call, norm_turns: list[NormalizedTurn]) -> list[Violation]:
    dt = datetime.fromisoformat(call.start_ts)
    local_dt = dt.astimezone(ZoneInfo(call.customer_tz))
    if CALL_WINDOW_START_HOUR <= local_dt.hour < CALL_WINDOW_END_HOUR:
        return []
    return [
        Violation(
            call_id=call.call_id,
            rule_id="R6",
            severity=RULE_SEVERITIES["R6"],
            turn_index=None,
            evidence_span=None,
            evidence_redacted=local_dt.isoformat(),
            message=(
                f"Call placed outside {CALL_WINDOW_START_HOUR:02d}:00-"
                f"{CALL_WINDOW_END_HOUR:02d}:00 local time ({local_dt.strftime('%H:%M:%S')} {call.customer_tz})"
            ),
            policy_version=POLICY_VERSION,
            detector_version=DETECTOR_VERSION,
        )
    ]
