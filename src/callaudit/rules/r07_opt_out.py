import re

from callaudit.config import DETECTOR_VERSION, POLICY_VERSION, RULE_SEVERITIES
from callaudit.normalize import NormalizedTurn, map_span, redact_snippet
from callaudit.schema import Call, Violation

OPT_OUT_RE = re.compile(
    r"\b(?:"
    r"stop\s+calling(?:\s+me)?|do\s+not\s+call(?:\s+me)?|don't\s+call(?:\s+me)?|dont\s+call(?:\s+me)?"
    r"|opt\s+out|unsubscribe|remove\s+my\s+number|put\s+me\s+on\s+dnd|add\s+me\s+to\s+dnd"
    r"|(?:take|remove|delete|drop)\s+(?:me|my\s+number)\s+(?:off|from)\s+(?:your\s+|the\s+)?(?:call(?:ing)?|contact|dial)\s+list"
    r"|never\s+call\s+(?:me\s+)?again|call\s+mat\s+karo|mat\s+call\s+karo|phone\s+mat\s+karo|band\s+karo"
    r")\b"
    r"|कॉल\s+मत\s+करो|फोन\s+मत\s+करो|दोबारा\s+कॉल\s+मत",
    re.IGNORECASE,
)

AGENT_ACK_END_RE = re.compile(
    r"\b(?:"
    r"opt(?:ed)?\s+you\s+out|removed\s+your\s+number|added\s+to\s+dnd|do\s+not\s+call\s+list"
    r"|won't\s+call\s+(?:you\s+)?again|will\s+not\s+call\s+(?:you\s+)?again|apologize.*end(?:ing)?\s+the\s+call"
    r"|understood.*(?:stop|no\s+more)\s+calls|goodbye|have\s+a\s+good\s+day|number\s+hata\s+diya|aage\s+se\s+call\s+nahi"
    r")\b"
    r"|आगे\s+से\s+कॉल\s+नहीं|नंबर\s+हटा\s+दिया",
    re.IGNORECASE,
)


def detect_opt_out_turn(call: Call, norm_turns: list[NormalizedTurn]) -> int | None:
    for idx, turn in enumerate(call.turns):
        if turn.speaker == "customer" and OPT_OUT_RE.search(norm_turns[idx].text):
            return idx
    return None


def check_per_call(call: Call, norm_turns: list[NormalizedTurn]) -> tuple[bool, list[Violation]]:
    """Return (opted_out, per_call_violations) for Stage A/B."""
    opt_idx = detect_opt_out_turn(call, norm_turns)
    if opt_idx is None:
        return (False, [])

    # Check if agent acknowledged and ended within remaining turns (at most 1 agent turn after opt-out)
    acked = False
    extra_agent_turns = 0
    for idx in range(opt_idx + 1, len(call.turns)):
        if call.turns[idx].speaker == "agent":
            extra_agent_turns += 1
            if AGENT_ACK_END_RE.search(norm_turns[idx].text):
                acked = True

    if acked and extra_agent_turns <= 1:
        return (True, [])

    nt = norm_turns[opt_idx]
    m = OPT_OUT_RE.search(nt.text)
    span = map_span(nt, m.start(), m.end()) if m else (0, 0)
    return (
        True,
        [
            Violation(
                call_id=call.call_id,
                rule_id="R7",
                severity=RULE_SEVERITIES["R7"],
                turn_index=opt_idx,
                evidence_span=span,
                evidence_redacted=redact_snippet(nt.raw[span[0] : span[1]]),
                message="Customer requested opt-out but agent did not promptly acknowledge and end call",
                policy_version=POLICY_VERSION,
                detector_version=DETECTOR_VERSION,
            )
        ],
    )
