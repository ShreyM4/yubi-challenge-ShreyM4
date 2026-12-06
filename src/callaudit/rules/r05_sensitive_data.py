import re

from callaudit.config import DETECTOR_VERSION, POLICY_VERSION, RULE_SEVERITIES
from callaudit.normalize import NormalizedTurn, map_span
from callaudit.schema import Call, Violation

# 12 digits starting with 2-9 (Aadhaar)
AADHAAR_RE = re.compile(r"(?<!\d)([2-9]\d{11})(?!\d)")
PHONE_CONTEXT_RE = re.compile(
    r"\b(?:phone|mobile|helpline|toll[- ]?free|call\s+(?:us|back|on)|contact\s+number|whatsapp)\b",
    re.IGNORECASE,
)
LOAN_ID_CONTEXT_RE = re.compile(
    r"\b(?:loan\s+(?:id|number|account)|account\s+(?:id|number)|reference\s+(?:id|number)|ref\s+no)\b",
    re.IGNORECASE,
)

# PAN: 5 letters + 4 digits + 1 letter (normal or space-separated)
PAN_RE = re.compile(r"\b([a-z]\s*[a-z]\s*[a-z]\s*[a-z]\s*[a-z]\s*\d{4}\s*[a-z])\b", re.IGNORECASE)

# Card: 13-19 digits
CARD_RE = re.compile(r"(?<!\d)(\d{13,19})(?!\d)")

# OTP / CVV: 3-8 digits near keyword
OTP_CVV_RE = re.compile(
    r"\b(?:otp|(?:one|1)\s+time\s+(?:password|pin|passcode)|cvv|cvc|security\s+code|verification\s+code)\b[^.\n]{0,24}?\b(\d{3,8})\b"
    r"|\b(\d{3,8})\b[^.\n]{0,20}?\b(?:is\s+your\s+(?:otp|cvv|cvc|verification\s+code))\b",
    re.IGNORECASE,
)


def _luhn_ok(digits: str) -> bool:
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _mask_token(tok: str) -> str:
    clean = re.sub(r"\s+", "", tok)
    if len(clean) <= 2:
        return "**"
    return "*" * (len(clean) - 2) + clean[-2:]


def check(call: Call, norm_turns: list[NormalizedTurn]) -> list[Violation]:
    violations: list[Violation] = []
    for idx, turn in enumerate(call.turns):
        if turn.speaker != "agent":
            continue
        nt = norm_turns[idx]
        text = nt.text

        # 1. Card numbers (13-19 digits passing Luhn)
        flagged_card = False
        for m in CARD_RE.finditer(text):
            digits = m.group(1)
            if _luhn_ok(digits):
                span = map_span(nt, m.start(1), m.end(1))
                violations.append(
                    Violation(
                        call_id=call.call_id,
                        rule_id="R5",
                        severity=RULE_SEVERITIES["R5"],
                        turn_index=idx,
                        evidence_span=span,
                        evidence_redacted=f"card:{_mask_token(digits)}",
                        message="Agent spoke a full payment card number",
                        policy_version=POLICY_VERSION,
                        detector_version=DETECTOR_VERSION,
                    )
                )
                flagged_card = True
                break
        if flagged_card:
            continue

        # 2. Aadhaar (12 digits, first digit 2-9)
        flagged_aadhaar = False
        for m in AADHAAR_RE.finditer(text):
            digits = m.group(1)
            ctx = text[max(0, m.start(1) - 40) : m.start(1)]
            # Skip +91 phone numbers or explicit phone/loan-id labels
            if digits.startswith("91") and (
                "+" in text[max(0, m.start(1) - 3) : m.start(1)] or PHONE_CONTEXT_RE.search(ctx)
            ):
                continue
            if LOAN_ID_CONTEXT_RE.search(ctx):
                continue
            span = map_span(nt, m.start(1), m.end(1))
            violations.append(
                Violation(
                    call_id=call.call_id,
                    rule_id="R5",
                    severity=RULE_SEVERITIES["R5"],
                    turn_index=idx,
                    evidence_span=span,
                    evidence_redacted=f"aadhaar:{_mask_token(digits)}",
                    message="Agent spoke an Aadhaar-like 12-digit number",
                    policy_version=POLICY_VERSION,
                    detector_version=DETECTOR_VERSION,
                )
            )
            flagged_aadhaar = True
            break
        if flagged_aadhaar:
            continue

        # 3. PAN
        m_pan = PAN_RE.search(text)
        if m_pan:
            span = map_span(nt, m_pan.start(1), m_pan.end(1))
            violations.append(
                Violation(
                    call_id=call.call_id,
                    rule_id="R5",
                    severity=RULE_SEVERITIES["R5"],
                    turn_index=idx,
                    evidence_span=span,
                    evidence_redacted=f"pan:{_mask_token(m_pan.group(1))}",
                    message="Agent spoke a PAN number",
                    policy_version=POLICY_VERSION,
                    detector_version=DETECTOR_VERSION,
                )
            )
            continue

        # 4. OTP / CVV
        m_otp = OTP_CVV_RE.search(text)
        if m_otp:
            code = m_otp.group(1) or m_otp.group(2)
            grp = 1 if m_otp.group(1) else 2
            span = map_span(nt, m_otp.start(grp), m_otp.end(grp))
            violations.append(
                Violation(
                    call_id=call.call_id,
                    rule_id="R5",
                    severity=RULE_SEVERITIES["R5"],
                    turn_index=idx,
                    evidence_span=span,
                    evidence_redacted=f"otp_cvv:{_mask_token(code)}",
                    message="Agent spoke an OTP or CVV code",
                    policy_version=POLICY_VERSION,
                    detector_version=DETECTOR_VERSION,
                )
            )

    return violations
