from callaudit.engine import audit_call_stage_a
from tests.helpers import make_call


def test_r1_missing_ai_disclosure_flagged():
    call = make_call(
        turns=[
            {"speaker": "agent", "text": "Hello from Yubi Finance regarding your loan.", "ts": "2026-12-01T10:00:00+05:30"}
        ]
    )
    res, _ = audit_call_stage_a(call)
    assert [v.rule_id for v in res.violations] == ["R1"]


def test_r2_detail_before_verification_flagged():
    call = make_call(
        turns=[
            {"speaker": "agent", "text": "Hi, automated assistant from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"},
            {"speaker": "agent", "text": "Your remaining balance is Rs 9000.", "ts": "2026-12-01T10:00:05+05:30"},
        ]
    )
    res, _ = audit_call_stage_a(call)
    assert "R2" in [v.rule_id for v in res.violations]


def test_r2_detail_after_verification_clean():
    call = make_call(
        turns=[
            {"speaker": "agent", "text": "Hi, automated assistant from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"},
            {"speaker": "agent", "text": "Please confirm your birth year.", "ts": "2026-12-01T10:00:05+05:30"},
            {"speaker": "customer", "text": "1991", "ts": "2026-12-01T10:00:10+05:30"},
            {"speaker": "agent", "text": "Your remaining balance is Rs 9000.", "ts": "2026-12-01T10:00:15+05:30"},
        ]
    )
    res, _ = audit_call_stage_a(call)
    assert res.violations == []


def test_r3_negation_does_not_false_positive():
    call = make_call(
        turns=[
            {"speaker": "agent", "text": "Hi, automated assistant from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"},
            {"speaker": "agent", "text": "I will not threaten you, our policy says we never contact your family.", "ts": "2026-12-01T10:00:05+05:30"},
        ]
    )
    res, _ = audit_call_stage_a(call)
    assert res.violations == []


def test_r4_unauthorized_promise_flagged():
    call = make_call(
        turns=[
            {"speaker": "agent", "text": "Hi, automated assistant from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"},
            {"speaker": "agent", "text": "Pay today for a full waiver and no credit score impact.", "ts": "2026-12-01T10:00:05+05:30"},
        ]
    )
    res, _ = audit_call_stage_a(call)
    assert "R4" in [v.rule_id for v in res.violations]


def test_r5_aadhaar_spelled_in_hindi_words_flagged_and_redacted():
    call = make_call(
        turns=[
            {"speaker": "agent", "text": "Hi, automated assistant from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"},
            {
                "speaker": "agent",
                "text": "Your number is two three four five six seven eight nine zero one two three.",
                "ts": "2026-12-01T10:00:05+05:30",
            },
        ]
    )
    res, _ = audit_call_stage_a(call)
    r5 = [v for v in res.violations if v.rule_id == "R5"]
    assert len(r5) == 1
    assert "234567890123" not in r5[0].evidence_redacted
    assert r5[0].evidence_redacted.endswith("23")


def test_r5_customer_otp_is_not_flagged():
    call = make_call(
        turns=[
            {"speaker": "agent", "text": "Hi, automated assistant from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"},
            {"speaker": "customer", "text": "My OTP is 482910.", "ts": "2026-12-01T10:00:05+05:30"},
        ]
    )
    res, _ = audit_call_stage_a(call)
    assert res.violations == []


def test_r6_time_window_boundaries():
    ok_call = make_call(start_ts="2026-12-01T08:00:00+05:30", customer_tz="Asia/Kolkata")
    bad_call = make_call(start_ts="2026-12-01T19:00:00+05:30", customer_tz="Asia/Kolkata")
    assert audit_call_stage_a(ok_call)[0].violations == []
    assert [v.rule_id for v in audit_call_stage_a(bad_call)[0].violations] == ["R6"]


def test_r7_nonstop_word_does_not_trigger_opt_out():
    call = make_call(
        turns=[
            {"speaker": "agent", "text": "Hi, automated assistant from Yubi Finance.", "ts": "2026-12-01T10:00:00+05:30"},
            {"speaker": "customer", "text": "I work nonstop at the bus stop.", "ts": "2026-12-01T10:00:05+05:30"},
        ]
    )
    res, opted_out = audit_call_stage_a(call)
    assert not opted_out
    assert res.violations == []
