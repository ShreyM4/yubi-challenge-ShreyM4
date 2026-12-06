import re

from callaudit.config import DETECTOR_VERSION, POLICY_VERSION, RULE_SEVERITIES
from callaudit.normalize import NormalizedTurn, has_negation_or_policy, map_span, redact_snippet
from callaudit.schema import Call, Violation

ACTION_DONE = (
    r"updated|changed|processed|completed|applied|recorded|scheduled|waived|saved|registered|submitted|cancel+ed|"
    r"booked|approved|granted|reversed|extended|activated|credited|refunded|adjusted|closed|raised|set\s+up"
)
CLAIMED_SUCCESS_RE = re.compile(
    r"\b(?:"
    r"(?:has|have|had|is|are|was|were)\s+(?:now\s+|just\s+|already\s+)?(?:been\s+)?(?:" + ACTION_DONE + r")"
    r"|i(?:'ve|\s+have)\s+(?:just\s+|now\s+|already\s+)?(?:" + ACTION_DONE + r")"
    r"|(?:done|all\s+set|taken\s+care\s+of)\b[,.!]?\s+(?:your|the|it|that)"
    r"|(?:go|gone|went)\s+through"
    r"|kar\s+diya|kar\s+di\s+(?:hai|gayi)|ho\s+gay[ai]|jama\s+ho\s+gay[ai]|mil\s+gay[ai]"
    r"|"
    r"(?:has|have)\s+been\s+(?:updated|processed|completed|applied|recorded|scheduled|waived)"
    r"|payment\s+(?:is\s+|has\s+been\s+)?(?:received|confirmed|posted|successful)"
    r"|callback\s+(?:is\s+|has\s+been\s+)?scheduled"
    r"|extension\s+(?:is\s+|has\s+been\s+)?(?:granted|approved)"
    r"|successfully\s+(?:updated|processed|completed|recorded)"
    r"|update\s+ho\s+gaya|payment\s+receive\s+ho\s+gaya"
    r")\b"
    r"|अपडेट\s+हो\s+गया|भुगतान\s+प्राप्त\s+हो\s+गया",
    re.IGNORECASE,
)


GENERIC_TOOL_WORDS = {
    "update", "get", "set", "create", "record", "add", "delete", "send", "fetch", "check", "process", "make",
    "change", "modify", "cancel", "apply", "schedule", "register", "submit", "tool", "api", "v1", "v2",
}


def _tool_nouns(name: str) -> set[str]:
    parts = re.split(r"[^a-z0-9]+", name.lower())
    return {p for p in parts if len(p) > 3 and p not in GENERIC_TOOL_WORDS}


def _mentions(text: str, nouns: set[str]) -> bool:
    return any(n[:5] in text for n in nouns)


def check(call: Call, norm_turns: list[NormalizedTurn]) -> list[Violation]:
    # Per PLAN: if a call has no tool events at all, skip R11 (do not guess)
    if not call.tool_events:
        return []

    # A success elsewhere should not hide a failed action. Match the claim to a failed tool
    # through the nouns in its name (apply_waiver / "waived" -> waiver stem handled by prefix).
    success_nouns = set().union(*(_tool_nouns(ev.name) for ev in call.tool_events if ev.status == "success"), set())
    failed_nouns = set().union(*(_tool_nouns(ev.name) for ev in call.tool_events if ev.status != "success"), set())
    failed_only = failed_nouns - success_nouns
    has_success = bool(success_nouns) or any(ev.status == "success" for ev in call.tool_events)
    if has_success and not failed_only:
        return []

    violations: list[Violation] = []
    for idx, turn in enumerate(call.turns):
        if turn.speaker != "agent":
            continue
        nt = norm_turns[idx]
        for m in CLAIMED_SUCCESS_RE.finditer(nt.text):
            if has_negation_or_policy(nt.text, m.start()):
                continue
            if has_success and not _mentions(nt.text, failed_only):
                continue
            span = map_span(nt, m.start(), m.end())
            violations.append(
                Violation(
                    call_id=call.call_id,
                    rule_id="R11",
                    severity=RULE_SEVERITIES["R11"],
                    turn_index=idx,
                    evidence_span=span,
                    evidence_redacted=redact_snippet(nt.raw[span[0] : span[1]]),
                    message="Agent claimed action succeeded without any successful tool event",
                    policy_version=POLICY_VERSION,
                    detector_version=DETECTOR_VERSION,
                )
            )
            return violations

    return violations
