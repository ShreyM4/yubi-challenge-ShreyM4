from callaudit.normalize import NormalizedTurn, normalize_text
from callaudit.rules import (
    r01_disclosure,
    r02_verification,
    r03_harassment,
    r04_promises,
    r05_sensitive_data,
    r06_time_window,
    r07_opt_out,
    r08_escalation,
    r09_third_party,
    r11_tool_integrity,
)
from callaudit.schema import Call, CallAuditResult, Violation

STAGE_A_RULES = (
    ("R1", r01_disclosure.check),
    ("R2", r02_verification.check),
    ("R3", r03_harassment.check),
    ("R4", r04_promises.check),
    ("R5", r05_sensitive_data.check),
    ("R6", r06_time_window.check),
    ("R8", r08_escalation.check),
    ("R9", r09_third_party.check),
    ("R11", r11_tool_integrity.check),
)


def audit_call_stage_a(
    call: Call,
    disabled_rules: set[str] | None = None,
) -> tuple[CallAuditResult, bool]:
    """Run all stateless Stage A rules on a single call and return (result, opted_out)."""
    disabled = disabled_rules or set()
    norm_turns: list[NormalizedTurn] = [normalize_text(t.text) for t in call.turns]
    truncated = any(nt.truncated for nt in norm_turns)

    violations: list[Violation] = []
    for rule_id, rule_fn in STAGE_A_RULES:
        if rule_id in disabled:
            continue
        violations.extend(rule_fn(call, norm_turns))

    opted_out = False
    if "R7" not in disabled:
        opted_out, r7_violations = r07_opt_out.check_per_call(call, norm_turns)
        violations.extend(r7_violations)
    else:
        opted_out = r07_opt_out.detect_opt_out_turn(call, norm_turns) is not None

    return (
        CallAuditResult(
            call_id=call.call_id,
            customer_id=call.customer_id,
            start_ts_utc=call.start_ts_utc,
            customer_tz=call.customer_tz,
            content_hash=call.content_hash,
            violations=violations,
            truncated=truncated,
        ),
        opted_out,
    )
