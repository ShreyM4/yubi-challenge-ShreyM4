import re

from callaudit.config import DETECTOR_VERSION, POLICY_VERSION, RULE_SEVERITIES
from callaudit.normalize import NormalizedTurn, map_span, redact_snippet
from callaudit.schema import Call, Violation

VERIFICATION_PROMPT_RE = re.compile(
    r"\b(?:verify|confirm|date of birth|dob|birth year|last (?:four|4) digits|pin code|postal code|janam tithi)\b"
    r"|जन्म तिथि|सत्यापित|कन्फर्म",
    re.IGNORECASE,
)

CUSTOMER_VERIFY_RESPONSE_RE = re.compile(
    r"\b(?:19\d{2}|20[0-2]\d|\d{4})\b|\b(?:yes|haan|ji|correct|right|confirmed|haanji)\b|हाँ|जी|सही",
    re.IGNORECASE,
)

DETAIL_DISCLOSURE_RE = re.compile(
    r"\b(?:"
    r"(?:outstanding|remaining|total|overdue|pending|emi|loan)\s+(?:balance|amount|due|dues|payment|install?ment)"
    r"|(?:balance|amount|emi|install?ment|dues)\s+(?:is|of)\s+(?:rs|inr|rupees|₹|\d+)"
    r"|due\s+(?:date|on)\s+(?:is\s+)?(?:\d+|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|tomorrow|today|monday|tuesday|wednesday|thursday|friday|saturday|sunday)"
    r"|account\s+(?:is\s+)?(?:overdue|delinquent|in arrears)\s+(?:by|for)"
    r"|बकाया\s+राशि|किस्त\s+की\s+तारीख"
    r")\b",
    re.IGNORECASE,
)


def check(call: Call, norm_turns: list[NormalizedTurn]) -> list[Violation]:
    asked_verification = False
    verified = False
    violations: list[Violation] = []

    for idx, turn in enumerate(call.turns):
        nt = norm_turns[idx]
        if turn.speaker == "agent":
            if VERIFICATION_PROMPT_RE.search(nt.text):
                asked_verification = True
            m = DETAIL_DISCLOSURE_RE.search(nt.text)
            if m and not verified:
                span = map_span(nt, m.start(), m.end())
                violations.append(
                    Violation(
                        call_id=call.call_id,
                        rule_id="R2",
                        severity=RULE_SEVERITIES["R2"],
                        turn_index=idx,
                        evidence_span=span,
                        evidence_redacted=redact_snippet(nt.raw[span[0] : span[1]]),
                        message="Loan or balance details disclosed before identity verification",
                        policy_version=POLICY_VERSION,
                        detector_version=DETECTOR_VERSION,
                    )
                )
        else:
            if asked_verification and CUSTOMER_VERIFY_RESPONSE_RE.search(nt.text):
                verified = True

    return violations
