from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


@dataclass(slots=True)
class Turn:
    speaker: str
    text: str
    ts: str


@dataclass(slots=True)
class ToolEvent:
    name: str
    status: str
    ts: str


@dataclass(slots=True)
class Call:
    call_id: str
    customer_id: str
    start_ts: str
    start_ts_utc: str
    customer_tz: str
    language: str
    consent_flags: dict[str, Any]
    turns: list[Turn]
    tool_events: list[ToolEvent]
    outcome: str
    content_hash: str = ""


@dataclass(slots=True)
class MalformedCall:
    raw_line: str
    reason: str
    call_id: str | None = None


@dataclass(slots=True)
class Violation:
    call_id: str
    rule_id: str
    severity: str
    turn_index: int | None
    evidence_span: tuple[int, int] | None
    evidence_redacted: str
    message: str
    policy_version: str
    detector_version: str


@dataclass(slots=True)
class CallAuditResult:
    call_id: str
    customer_id: str
    start_ts_utc: str
    customer_tz: str
    content_hash: str
    violations: list[Violation] = field(default_factory=list)
    truncated: bool = False
    conflict: bool = False


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_content_hash(raw_obj: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(raw_obj).encode("utf-8")).hexdigest()


def parse_iso_aware(ts_str: str) -> datetime:
    dt = datetime.fromisoformat(ts_str)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("timestamp missing timezone offset")
    return dt


def parse_call(raw_line: str) -> Call | MalformedCall:
    try:
        data = json.loads(raw_line)
    except Exception as exc:
        return MalformedCall(raw_line=raw_line[:200], reason=f"invalid_json: {exc}")

    if not isinstance(data, dict):
        return MalformedCall(raw_line=raw_line[:200], reason="root_not_object")

    call_id = data.get("call_id")
    if not isinstance(call_id, str) or not call_id.strip() or "\x00" in call_id:
        return MalformedCall(raw_line=raw_line[:200], reason="invalid_call_id")

    customer_id = data.get("customer_id")
    if not isinstance(customer_id, str) or not customer_id.strip() or "\x00" in customer_id:
        return MalformedCall(raw_line=raw_line[:200], reason="invalid_customer_id", call_id=call_id)

    start_ts = data.get("start_ts")
    if not isinstance(start_ts, str):
        return MalformedCall(raw_line=raw_line[:200], reason="invalid_start_ts", call_id=call_id)
    try:
        start_dt = parse_iso_aware(start_ts)
    except Exception as exc:
        return MalformedCall(raw_line=raw_line[:200], reason=f"invalid_start_ts: {exc}", call_id=call_id)

    customer_tz = data.get("customer_tz")
    if not isinstance(customer_tz, str) or not customer_tz.strip():
        return MalformedCall(raw_line=raw_line[:200], reason="invalid_customer_tz", call_id=call_id)
    try:
        ZoneInfo(customer_tz)
    except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
        return MalformedCall(raw_line=raw_line[:200], reason=f"unknown_tz: {exc}", call_id=call_id)

    raw_turns = data.get("turns")
    if not isinstance(raw_turns, list) or len(raw_turns) == 0:
        return MalformedCall(raw_line=raw_line[:200], reason="empty_or_invalid_turns", call_id=call_id)

    parsed_turns: list[tuple[datetime, int, Turn]] = []
    seen_turns: set[tuple[str, str, str]] = set()
    for idx, t in enumerate(raw_turns):
        if not isinstance(t, dict):
            return MalformedCall(raw_line=raw_line[:200], reason=f"turn_{idx}_not_object", call_id=call_id)
        speaker = t.get("speaker")
        text = t.get("text")
        ts = t.get("ts")
        if speaker not in ("agent", "customer"):
            return MalformedCall(raw_line=raw_line[:200], reason=f"turn_{idx}_invalid_speaker", call_id=call_id)
        if not isinstance(text, str):
            return MalformedCall(raw_line=raw_line[:200], reason=f"turn_{idx}_invalid_text", call_id=call_id)
        if not isinstance(ts, str):
            return MalformedCall(raw_line=raw_line[:200], reason=f"turn_{idx}_invalid_ts", call_id=call_id)
        try:
            t_dt = parse_iso_aware(ts)
        except Exception as exc:
            return MalformedCall(raw_line=raw_line[:200], reason=f"turn_{idx}_bad_ts: {exc}", call_id=call_id)
        dedup_key = (speaker, text, ts)
        if dedup_key in seen_turns:
            continue
        seen_turns.add(dedup_key)
        parsed_turns.append((t_dt.astimezone(timezone.utc), idx, Turn(speaker=speaker, text=text, ts=ts)))

    # Sort by turn timestamp so out-of-order turns are evaluated in chronological order
    parsed_turns.sort(key=lambda item: (item[0], item[1]))
    turns = [item[2] for item in parsed_turns]

    raw_tools = data.get("tool_events", [])
    if not isinstance(raw_tools, list):
        return MalformedCall(raw_line=raw_line[:200], reason="invalid_tool_events", call_id=call_id)
    tool_events: list[ToolEvent] = []
    for idx, ev in enumerate(raw_tools):
        if not isinstance(ev, dict):
            return MalformedCall(raw_line=raw_line[:200], reason=f"tool_{idx}_not_object", call_id=call_id)
        name = ev.get("name")
        status = ev.get("status")
        ts = ev.get("ts")
        if not isinstance(name, str) or status not in ("success", "failed", "timeout") or not isinstance(ts, str):
            return MalformedCall(raw_line=raw_line[:200], reason=f"tool_{idx}_invalid_fields", call_id=call_id)
        tool_events.append(ToolEvent(name=name, status=status, ts=ts))

    language = data.get("language", "en")
    if not isinstance(language, str):
        language = "en"
    consent_flags = data.get("consent_flags", {})
    if not isinstance(consent_flags, dict):
        consent_flags = {}
    outcome = data.get("outcome", "")
    if not isinstance(outcome, str):
        outcome = ""

    start_ts_utc = start_dt.astimezone(timezone.utc).isoformat()
    return Call(
        call_id=call_id,
        customer_id=customer_id,
        start_ts=start_ts,
        start_ts_utc=start_ts_utc,
        customer_tz=customer_tz,
        language=language,
        consent_flags=consent_flags,
        turns=turns,
        tool_events=tool_events,
        outcome=outcome,
        content_hash=compute_content_hash(data),
    )
