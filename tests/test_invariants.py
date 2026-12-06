from hypothesis import given, strategies as st

from callaudit.engine import audit_call_stage_a
from callaudit.normalize import normalize_text
from callaudit.schema import Call, MalformedCall, parse_call


@given(st.text(max_size=500))
def test_i7_parse_call_never_crashes_on_arbitrary_strings(raw: str):
    res = parse_call(raw)
    assert isinstance(res, (Call, MalformedCall))
    if isinstance(res, Call):
        audit_res, _ = audit_call_stage_a(res)
        assert audit_res.call_id == res.call_id


def test_i7_null_bytes_and_huge_string_handled():
    huge = "a" * 200_000 + "\x00" + "hello"
    nt = normalize_text(huge)
    assert nt.truncated is True
    assert "\x00" not in nt.text
