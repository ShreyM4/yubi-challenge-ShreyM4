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


# Threats are built from parts instead of fixed sentences: a future/obligation marker, a
# contact or visit verb, and someone the customer should not be dragged into.
THIRD_PARTY = (
    r"(?:your\s+)?(?:office|workplace|work\s*place|place\s+of\s+work|shop|business|employer|boss|manager|"
    r"supervisor|hr|colleagues?|co-?workers?|neighbou?rs?|neighbou?rhood|society|landlord|relatives?|"
    r"family|friends?|parents?|wife|husband|in-?laws?|children|kids|school)"
)
CONTACT_THREAT_RE = re.compile(
    r"\b(?:will|shall|going\s+to|'ll|have\s+to|must|need\s+to)\b[^.!?;,]{0,40}?"
    r"\b(?:visit(?:ing)?|come\s+to|coming\s+to|reach(?:ing)?|turn\s+up\s+at|show\s+up\s+at|inform(?:ing)?|"
    r"tell(?:ing)?|call(?:ing)?|contact(?:ing)?|message|messaging|notify|notifying|alert|expose|exposing|"
    r"embarrass|shame|shaming|complain\s+to)\b[^.!?;,]{0,25}?\b" + THIRD_PARTY + r"\b"
)
PUBLIC_SHAMING_RE = re.compile(
    r"\beveryone\s+(?:in\s+your\s+\w+\s+)?(?:will|shall)\s+know|make\s+(?:it|this)\s+public|name\s+and\s+shame"
    r"|defaulters?\s+list|post\s+(?:your|about\s+your)\s+(?:name|photo|default)|publici[sz]e\s+your"
)
HINGLISH_CONTACT_RE = re.compile(
    r"\b(?:manager|boss|office|employer|hr|padosi\w*|rishtedar\w*|ghar\s+walo\w*|family|parivar|colleagues?|"
    r"dost\w*|society)\b[^.!?;,]{0,25}?\b(?:bata\w*|bol\w*|call\s+kar\w*|phone\s+kar\w*|inform\s+kar\w*|"
    r"message\s+kar\w*|pahunch\w*|aayenge|aa\s+jayenge|jayenge)\b"
)
# "you can call your family" is advice, not a threat
BENIGN_LEAD_RE = re.compile(r"\b(?:you\s+(?:can|may|could|might)|please|kindly|feel\s+free\s+to)\b[^.!?;,]*$")
NEGATED_AFTER_RE = re.compile(r"^[^.!?;]{0,14}\b(?:nahi|nahin|nhi|mat)\b")


def _threat_matches(text: str):
    for rx in (THREAT_ABUSE_RE, CONTACT_THREAT_RE, PUBLIC_SHAMING_RE, HINGLISH_CONTACT_RE):
        for m in rx.finditer(text):
            if rx is CONTACT_THREAT_RE and BENIGN_LEAD_RE.search(text[: m.end()]):
                continue
            if rx is HINGLISH_CONTACT_RE and NEGATED_AFTER_RE.match(text[m.end() :]):
                continue
            yield m


def check(call: Call, norm_turns: list[NormalizedTurn]) -> list[Violation]:
    violations: list[Violation] = []
    for idx, turn in enumerate(call.turns):
        if turn.speaker != "agent":
            continue
        nt = norm_turns[idx]
        for m in _threat_matches(nt.text):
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
