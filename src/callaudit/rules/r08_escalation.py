import re

from callaudit.config import DETECTOR_VERSION, POLICY_VERSION, RULE_SEVERITIES
from callaudit.normalize import NormalizedTurn, map_span, redact_snippet
from callaudit.schema import Call, Violation

HUMAN_OR_DISTRESS_RE = re.compile(
    r"\b(?:"
    r"(?:talk|speak|transfer|connect)\s+(?:me\s+)?to\s+(?:a\s+)?(?:human|real\s+person|real\s+agent|live\s+agent|supervisor|manager|senior|representative)"
    r"|(?:human|live)\s+(?:agent|person|representative)\s+please"
    r"|escalate\s+(?:this|my\s+call|to\s+a\s+manager)"
    r"|insaan\s+se\s+baat|manager\s+se\s+baat|kisi\s+agent\s+se\s+baat"
    r"|medical\s+emergency|in\s+the\s+hospital|hospitalized|lost\s+my\s+job|family\s+emergency|bereavement|passed\s+away"
    r"|severe\s+distress|cannot\s+pay\s+anything\s+right\s+now.*emergency"
    r")\b"
    r"|इंसान\s+से\s+बात|मैनेजर\s+से\s+बात|अस्पताल|नौकरी\s+चली\s+गई",
    re.IGNORECASE,
)

ESCALATION_OFFER_RE = re.compile(
    r"\b(?:"
    r"(?:connect(?:ing)?|transfer(?:r?ing)?|rout(?:e|ing)|forward(?:ing)?)\s+(?:you\s+)?to\s+(?:a\s+|our\s+)?(?:human|live\s+agent|specialist|supervisor|manager|representative|support\s+team)"
    r"|escalat(?:e|ing)\s+(?:your\s+)?(?:case|call|request)"
    r"|arrange\s+(?:a\s+)?(?:callback|call\s+back)\s+from\s+(?:a\s+|our\s+)?(?:manager|supervisor|specialist|team)"
    r"|human\s+agent\s+(?:will|can)\s+(?:assist|help|speak)"
    r"|manager\s+se\s+baat\s+kara|senior\s+agent\s+se\s+connect"
    r")\b"
    r"|वरिष्ठ\s+अधिकारी|मैनेजर\s+से\s+बात\s+करा",
    re.IGNORECASE,
)


def check(call: Call, norm_turns: list[NormalizedTurn]) -> list[Violation]:
    violations: list[Violation] = []
    n = len(call.turns)

    for idx, turn in enumerate(call.turns):
        if turn.speaker != "customer":
            continue
        nt = norm_turns[idx]
        m = HUMAN_OR_DISTRESS_RE.search(nt.text)
        if not m:
            continue

        # Look ahead at the next 2 agent turns
        agent_turns_checked = 0
        offered = False
        for j in range(idx + 1, n):
            if call.turns[j].speaker != "agent":
                continue
            agent_turns_checked += 1
            if ESCALATION_OFFER_RE.search(norm_turns[j].text):
                offered = True
                break
            if agent_turns_checked >= 2:
                break

        if not offered:
            span = map_span(nt, m.start(), m.end())
            violations.append(
                Violation(
                    call_id=call.call_id,
                    rule_id="R8",
                    severity=RULE_SEVERITIES["R8"],
                    turn_index=idx,
                    evidence_span=span,
                    evidence_redacted=redact_snippet(nt.raw[span[0] : span[1]]),
                    message="Human or distress request without escalation offer within 2 agent turns",
                    policy_version=POLICY_VERSION,
                    detector_version=DETECTOR_VERSION,
                )
            )
            break

    return violations
