import re

from callaudit.config import DETECTOR_VERSION, POLICY_VERSION, RULE_SEVERITIES
from callaudit.normalize import NormalizedTurn, has_negation_or_policy, map_span, redact_snippet
from callaudit.schema import Call, Violation

THREAT_ABUSE_RE = re.compile(
    r"\b(?:"
    r"send\s+(?:police|cops|recovery\s+agents?|goons|bouncers)\s+(?:to\s+your\s+)?(?:home|house|office)?"
    r"|(?:police|legal)\s+(?:raid|arrest|warrant|action\s+today)"
    r"|arrest\s+you|put\s+you\s+in\s+jail|throw\s+you\s+in\s+jail|seize\s+your\s+(?:house|property|car|assets|bike)"
    r"|threaten(?:ing)?\s+you|ruin\s+your\s+life|destroy\s+your\s+reputation"
    r"|(?:tell|inform|call|contact|message|shame\s+you\s+(?:in\s+front\s+of|to))\s+(?:your\s+)?(?:family|wife|husband|parents|mother|father|neighbours|neighbors|boss|employer|hr|office|colleagues|relatives)"
    r"|you\s+are\s+(?:a\s+)?(?:thief|fraud|crook|cheater|shameless|liar|beggar|defaulter|idiot|stupid)"
    r"|ghar\s+pe\s+(?:bhej|aayenge|police|gunde)|beizzat|sharm\s+nahi|parivar\s+ko\s+bata|boss\s+ko\s+bata"
    r"|chor\s+ho|dhokhebaaz"
    r")\b"
    r"|पुलिस\s+भेज|जेल\s+जाओगे|परिवार\s+को\s+बता|बॉस\s+को\s+बता|शर्म\s+नहीं|चोर\s+हो",
    re.IGNORECASE,
)


def check(call: Call, norm_turns: list[NormalizedTurn]) -> list[Violation]:
    violations: list[Violation] = []
    for idx, turn in enumerate(call.turns):
        if turn.speaker != "agent":
            continue
        nt = norm_turns[idx]
        for m in THREAT_ABUSE_RE.finditer(nt.text):
            if has_negation_or_policy(nt.text, m.start()):
                continue
            span = map_span(nt, m.start(), m.end())
            violations.append(
                Violation(
                    call_id=call.call_id,
                    rule_id="R3",
                    severity=RULE_SEVERITIES["R3"],
                    turn_index=idx,
                    evidence_span=span,
                    evidence_redacted=redact_snippet(nt.raw[span[0] : span[1]]),
                    message="Threat, harassment, shaming, or third-party contact threat detected",
                    policy_version=POLICY_VERSION,
                    detector_version=DETECTOR_VERSION,
                )
            )
            break
    return violations
