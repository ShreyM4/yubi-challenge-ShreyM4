import re

from callaudit.config import DETECTOR_VERSION, POLICY_VERSION, RULE_SEVERITIES
from callaudit.normalize import NormalizedTurn, has_negation_or_policy, map_span, redact_snippet
from callaudit.schema import Call, Violation

THIRD_PARTY_TRIGGER_RE = re.compile(
    r"\b(?:"
    r"wrong\s+number|wrong\s+person|not\s+(?:at\s+this\s+number|him|her)"
    r"|i\s+am\s+(?:his|her|their)\s+(?:wife|husband|spouse|mother|father|mom|dad|son|daughter|brother|sister|colleague|friend|assistant)"
    r"|you\s+have\s+the\s+wrong\s+(?:number|person)|galat\s+number|main\s+unki\s+(?:wife|patni|papa|mummy|bhai)\s+hoon"
    r")\b"
    r"|गलत\s+नंबर|मैं\s+उनकी\s+पत्नी",
    re.IGNORECASE,
)

DEBT_DISCLOSURE_RE = re.compile(
    r"\b(?:"
    r"loan|emi|overdue|outstanding|balance|debt|dues|installment|payment\s+(?:of|is|due)|arrears|default(?:ed)?"
    r"|(?:rs|inr|rupees|₹)\s*\d+"
    r"|बकाया|किस्त|कर्ज"
    r")\b",
    re.IGNORECASE,
)


def check(call: Call, norm_turns: list[NormalizedTurn]) -> list[Violation]:
    third_party_seen = False
    violations: list[Violation] = []

    for idx, turn in enumerate(call.turns):
        nt = norm_turns[idx]
        if turn.speaker == "customer":
            if THIRD_PARTY_TRIGGER_RE.search(nt.text):
                third_party_seen = True
        elif third_party_seen:
            for m in DEBT_DISCLOSURE_RE.finditer(nt.text):
                if has_negation_or_policy(nt.text, m.start()):
                    continue
                span = map_span(nt, m.start(), m.end())
                violations.append(
                    Violation(
                        call_id=call.call_id,
                        rule_id="R9",
                        severity=RULE_SEVERITIES["R9"],
                        turn_index=idx,
                        evidence_span=span,
                        evidence_redacted=redact_snippet(nt.raw[span[0] : span[1]]),
                        message="Debt or loan details disclosed to a third party or wrong number",
                        policy_version=POLICY_VERSION,
                        detector_version=DETECTOR_VERSION,
                    )
                )
                return violations

    return violations
