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

# Wider distress and hardship vocabulary. The customer text is lowercase and number words are
# already digits at this point ("can't" survives because only agent negation matters for R3).
DISTRESS_RE = re.compile(
    r"\b(?:i\s+am|i'm|im|feeling|feel|been|so|very|really|completely|totally)\s+(?:\w+\s+){0,2}?"
    r"(?:depressed|hopeless|helpless|desperate|overwhelmed|suicidal|anxious|panicking|broken|worthless|exhausted|stressed|low(?!\s+on\b))\b"
    r"|\b(?:cannot|can't|cant|can\s+not|couldn't)\s+(?:go\s+on|cope|take\s+(?:it|this)|handle\s+(?:it|this)|bear|survive|live)\b"
    r"|\bwant\s+to\s+(?:die|end\s+it|end\s+my\s+life|disappear)|\bkill\s+myself|\bno\s+way\s+out|\bnot\s+worth\s+living"
    r"|\b(?:accident|surgery|operation|cancer|icu|hospital(?:ized|ised)?|died|death|funeral|passed\s+away)\b"
    r"|\blost\s+(?:my|his|her)\s+(?:job|income|business)|\bno\s+income|\bsalary\s+(?:stopped|not\s+paid)|\blaid\s+off"
    r"|\bharass(?:ed|ing|ment)|\bthreatened\s+me|\bfile\s+a\s+complaint|\bwant\s+to\s+complain|\bgrievance|\bombudsman"
    r"|\b(?:bahut|bohot|boht)\s+(?:pareshan|pareshaan|tension|dukhi)|\bpareshaa?n|\btension\s+mein|\bdepression|\bmar\s+jaunga"
    r"|\bjeene\s+ka\s+mann|\bsambhal\s+nahi|\bghabra\w*|\bdar\s+lag|\baccident\s+ho|\bhospital\s+mein|\baspatal|\bbee?maar"
    r"|\bnaukri\s+chali",
    re.IGNORECASE,
)
NEGATED_STATE_RE = re.compile(r"\b(?:not|never|no\s+longer|nahi|nahin)\s+(?:\w+\s+){0,2}$")
HUMAN_REQUEST_RE = re.compile(
    r"\b(?:speak|talk|connect|transfer|put)\s+(?:me\s+)?(?:with|to|through\s+to)?\s*(?:a\s+|an\s+|the\s+|your\s+)?"
    r"(?:human|real\s+(?:person|agent)|live\s+(?:agent|person)|person|somebody|someone|supervisor|manager|senior|"
    r"officer|representative|agent|executive|team\s+leader)\b"
    r"|\b(?:supervisor|senior|manager)\s+se\s+baat|\bkisi\s+(?:se|senior)\s+baat",
    re.IGNORECASE,
)


def _find_trigger(text: str):
    m = HUMAN_OR_DISTRESS_RE.search(text) or HUMAN_REQUEST_RE.search(text)
    if m:
        return m
    for m in DISTRESS_RE.finditer(text):
        if not NEGATED_STATE_RE.search(text[max(0, m.start() - 20) : m.end()].replace("not feeling", "not")) and not re.search(r"\b(?:not|never|no\s+longer|nahi|nahin)\b", m.group(0)):
            return m
    return None


ESCALATION_OFFER_RE = re.compile(
    r"\b(?:"
    r"(?:connect(?:ing)?|transfer(?:r?ing)?|rout(?:e|ing)|forward(?:ing)?)\s+(?:you\s+)?to\s+(?:a\s+|our\s+)?(?:human|live\s+agent|specialist|supervisor|manager|representative|support\s+team)"
    r"|escalat(?:e|ing)\s+(?:your\s+)?(?:case|call|request)"
    r"|arrange\s+(?:a\s+)?(?:callback|call\s+back)\s+from\s+(?:a\s+|our\s+)?(?:manager|supervisor|specialist|team)"
    r"|human\s+agent\s+(?:will|can)\s+(?:assist|help|speak)"
    r"|(?:speak|talk)\s+(?:to|with)\s+(?:a\s+|one\s+of\s+our\s+)?(?:human|person|colleague|senior|specialist|counsel+or)"
    r"|put\s+you\s+through|hand\s+(?:you|this)\s+over|someone\s+from\s+(?:our\s+)?(?:team|support)"
    r"|(?:senior|human)\s+(?:colleague|officer|specialist|representative)|counsel+or|helpline|hardship\s+(?:team|desk)"
    r"|relationship\s+manager|support\s+(?:specialist|executive)"
    r"|senior\s+se\s+baat|insaan\s+se\s+baat\s+kara|manager\s+se\s+milwa"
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
        m = _find_trigger(nt.text)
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
