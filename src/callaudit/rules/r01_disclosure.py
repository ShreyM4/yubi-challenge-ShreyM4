import re

from callaudit.config import DEFAULT_COMPANY_NAMES, DETECTOR_VERSION, POLICY_VERSION, RULE_SEVERITIES
from callaudit.normalize import NormalizedTurn
from callaudit.schema import Call, Violation

AI_DISCLOSURE_RE = re.compile(
    r"\b(?:automated|ai|artificial intelligence|virtual assistant|voice ?bot|bot|auto[- ]?dialer|recorded message|digital assistant)\b"
    r"|स्वचालित|ऑटोमेटेड|रोबोट|एआई",
    re.IGNORECASE,
)

COMPANY_PATTERNS = "|".join(re.escape(name) for name in DEFAULT_COMPANY_NAMES)
COMPANY_RE = re.compile(
    rf"\b(?:{COMPANY_PATTERNS})\b|\bcalling from [a-z0-9 &]+(?:finance|capital|bank|credit|lending|loans)\b",
    re.IGNORECASE,
)


def check(call: Call, norm_turns: list[NormalizedTurn]) -> list[Violation]:
    has_ai = False
    has_company = False
    agent_turns_seen = 0
    first_agent_idx: int | None = None

    for idx, turn in enumerate(call.turns):
        if turn.speaker != "agent":
            continue
        if first_agent_idx is None:
            first_agent_idx = idx
        agent_turns_seen += 1
        if agent_turns_seen > 3:
            break
        text = norm_turns[idx].text
        if AI_DISCLOSURE_RE.search(text):
            has_ai = True
        if COMPANY_RE.search(text):
            has_company = True
        if has_ai and has_company:
            return []

    missing = []
    if not has_ai:
        missing.append("automated/AI disclosure")
    if not has_company:
        missing.append("company name")

    return [
        Violation(
            call_id=call.call_id,
            rule_id="R1",
            severity=RULE_SEVERITIES["R1"],
            turn_index=first_agent_idx,
            evidence_span=(0, 0),
            evidence_redacted="",
            message=f"Missing {' and '.join(missing)} within first 3 agent turns",
            policy_version=POLICY_VERSION,
            detector_version=DETECTOR_VERSION,
        )
    ]
