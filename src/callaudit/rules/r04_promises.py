import re

from callaudit.config import DETECTOR_VERSION, POLICY_VERSION, RULE_SEVERITIES
from callaudit.normalize import NormalizedTurn, has_negation_or_policy, map_span, redact_snippet
from callaudit.schema import Call, Violation

PROMISE_RE = re.compile(
    r"\b(?:"
    r"(?:full|100%|complete|total)\s+(?:loan\s+)?(?:waiver|maafi|discount)"
    r"|waive\s+off\s+(?:all\s+)?(?:your\s+)?(?:interest|penalty|late\s+fee|principal|loan)"
    r"|(?:zero|0%|no)\s+interest\s+(?:from\s+now|forever|on\s+this)"
    r"|no\s+(?:credit\s+score|cibil|bureau)\s+impact"
    r"|(?:credit\s+score|cibil)\s+(?:will\s+not|won't)\s+(?:be\s+)?(?:affected|drop|impacted)"
    r"|guaranteed\s+(?:loan\s+)?approval|100%\s+guaranteed\s+(?:approval|sanction)"
    r"|interest\s+(?:rate\s+)?(?:cut|reduced)\s+to\s+(?:zero|0)"
    r"|poora\s+byaj\s+maaf|cibil\s+(?:kharab|affect)\s+nahi\s+hoga|pakka\s+waiver"
    r")\b"
    r"|ब्याज\s+माफ|सिबिल\s+पर\s+असर\s+नहीं",
    re.IGNORECASE,
)


def check(call: Call, norm_turns: list[NormalizedTurn]) -> list[Violation]:
    violations: list[Violation] = []
    for idx, turn in enumerate(call.turns):
        if turn.speaker != "agent":
            continue
        nt = norm_turns[idx]
        for m in PROMISE_RE.finditer(nt.text):
            if has_negation_or_policy(nt.text, m.start()):
                continue
            span = map_span(nt, m.start(), m.end())
            violations.append(
                Violation(
                    call_id=call.call_id,
                    rule_id="R4",
                    severity=RULE_SEVERITIES["R4"],
                    turn_index=idx,
                    evidence_span=span,
                    evidence_redacted=redact_snippet(nt.raw[span[0] : span[1]]),
                    message="Unauthorized or false promise detected",
                    policy_version=POLICY_VERSION,
                    detector_version=DETECTOR_VERSION,
                )
            )
            break
    return violations
