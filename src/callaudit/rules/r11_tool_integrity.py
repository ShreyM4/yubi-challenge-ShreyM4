import re

from callaudit.config import DETECTOR_VERSION, POLICY_VERSION, RULE_SEVERITIES
from callaudit.normalize import NormalizedTurn, has_negation_or_policy, map_span, redact_snippet
from callaudit.schema import Call, Violation

CLAIMED_SUCCESS_RE = re.compile(
    r"\b(?:"
    r"(?:has|have)\s+been\s+(?:updated|processed|completed|applied|recorded|scheduled|waived)"
    r"|payment\s+(?:is\s+|has\s+been\s+)?(?:received|confirmed|posted|successful)"
    r"|callback\s+(?:is\s+|has\s+been\s+)?scheduled"
    r"|extension\s+(?:is\s+|has\s+been\s+)?(?:granted|approved)"
    r"|successfully\s+(?:updated|processed|completed|recorded)"
    r"|update\s+ho\s+gaya|payment\s+receive\s+ho\s+gaya"
    r")\b"
    r"|अपडेट\s+हो\s+गया|भुगतान\s+प्राप्त\s+हो\s+गया",
    re.IGNORECASE,
)


def check(call: Call, norm_turns: list[NormalizedTurn]) -> list[Violation]:
    # Per PLAN: if a call has no tool events at all, skip R11 (do not guess)
    if not call.tool_events:
        return []

    has_success = any(ev.status == "success" for ev in call.tool_events)
    if has_success:
        return []

    violations: list[Violation] = []
    for idx, turn in enumerate(call.turns):
        if turn.speaker != "agent":
            continue
        nt = norm_turns[idx]
        for m in CLAIMED_SUCCESS_RE.finditer(nt.text):
            if has_negation_or_policy(nt.text, m.start()):
                continue
            span = map_span(nt, m.start(), m.end())
            violations.append(
                Violation(
                    call_id=call.call_id,
                    rule_id="R11",
                    severity=RULE_SEVERITIES["R11"],
                    turn_index=idx,
                    evidence_span=span,
                    evidence_redacted=redact_snippet(nt.raw[span[0] : span[1]]),
                    message="Agent claimed action succeeded without any successful tool event",
                    policy_version=POLICY_VERSION,
                    detector_version=DETECTOR_VERSION,
                )
            )
            return violations

    return violations
