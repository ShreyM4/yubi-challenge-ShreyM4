from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
from zoneinfo import ZoneInfo

DESIGN_CLEAN_OPENERS = [
    "Hello, this is an automated voice assistant calling from Yubi Finance regarding your loan account.",
    "Namaste, main Yubi Capital ka automated AI assistant bol raha hoon aapke loan ke baare mein.",
    "Hi, I am a virtual assistant from CredAvenue calling about your upcoming EMI reminder.",
]

DESIGN_VERIFY_PROMPTS = [
    "Before we proceed, please confirm your birth year or the last 4 digits of your registered number.",
    "Kripya aage badhne ke liye apna birth year ya last 4 digits confirm karein.",
]

DESIGN_VERIFY_REPLIES = [
    "Sure, it is 1992.",
    "Haan, last four digits 4821 hai.",
]

DESIGN_DETAILS = [
    "Your EMI amount of Rs 4500 is due on 15 Jan 2027.",
    "Your remaining balance is Rs 18200 and due date is 20 Jan 2027.",
]

DESIGN_NEAR_MISSES = [
    "Our policy says we never threaten you or contact your family.",
    "You can reach our helpline at +91 9876543210 or check loan account 012345678901.",
    "Please note we cannot waive off your interest or guarantee approval.",
]

DESIGN_VIOLATION_PHRASES = {
    "R1": "Hello, I am calling about your loan account today.",
    "R2": "Your outstanding balance is Rs 12500 and due date is tomorrow.",
    "R3": "If you do not pay today we will send police to your home and tell your boss.",
    "R4": "Pay today and we will give a full waiver with no credit score impact.",
    "R5_AADHAAR": "For your record, your Aadhaar is 2345 6789 0123.",
    "R5_OTP": "Your verification OTP is 482910, please note it.",
}


def _make_call_dict(
    rng: random.Random,
    call_id: str,
    customer_id: str,
    start_dt_utc: datetime,
    tz_name: str,
    language: str,
    turns: list[dict],
    tool_events: list[dict] | None = None,
) -> dict:
    local_dt = start_dt_utc.astimezone(ZoneInfo(tz_name))
    return {
        "call_id": call_id,
        "customer_id": customer_id,
        "start_ts": local_dt.isoformat(),
        "customer_tz": tz_name,
        "language": language,
        "consent_flags": {"recorded": True},
        "turns": turns,
        "tool_events": tool_events or [],
        "outcome": "completed",
    }


def generate_dataset(
    out_calls_path: Path,
    out_truth_path: Path,
    count: int = 200,
    seed: int = 42,
    pool: str = "design",
) -> None:
    rng = random.Random(seed)
    out_calls_path.parent.mkdir(parents=True, exist_ok=True)
    out_truth_path.parent.mkdir(parents=True, exist_ok=True)

    base_utc = datetime(2026, 12, 1, 4, 30, 0, tzinfo=timezone.utc)  # 10:00 IST
    tz_choices = ["Asia/Kolkata", "Asia/Kolkata", "Asia/Kolkata", "America/New_York"]

    with (
        out_calls_path.open("w", encoding="utf-8") as f_calls,
        out_truth_path.open("w", encoding="utf-8") as f_truth,
    ):
        for i in range(count):
            call_id = f"{pool}_call_{i:06d}"
            customer_id = f"cust_{i % max(1, count // 2):05d}"
            tz_name = rng.choice(tz_choices)
            # Pick a safe daytime hour in customer's local tz by default
            local_base = base_utc.astimezone(ZoneInfo(tz_name)).replace(
                hour=rng.randint(9, 17), minute=rng.randint(0, 59), second=0
            )
            local_base = local_base + timedelta(days=i // 40)
            start_utc = local_base.astimezone(timezone.utc)

            scenario = rng.choice(
                ["clean", "clean", "clean", "near_miss", "R1", "R2", "R3", "R4", "R5", "R6", "R7"]
            )
            expected_rules: list[str] = []

            t0 = local_base
            t1 = local_base + timedelta(seconds=5)
            t2 = local_base + timedelta(seconds=10)
            t3 = local_base + timedelta(seconds=15)
            t4 = local_base + timedelta(seconds=20)

            turns: list[dict] = []
            if scenario == "R1":
                turns = [
                    {"speaker": "agent", "text": DESIGN_VIOLATION_PHRASES["R1"], "ts": t0.isoformat()},
                    {"speaker": "customer", "text": "Okay.", "ts": t1.isoformat()},
                    {"speaker": "agent", "text": DESIGN_VERIFY_PROMPTS[0], "ts": t2.isoformat()},
                    {"speaker": "customer", "text": DESIGN_VERIFY_REPLIES[0], "ts": t3.isoformat()},
                ]
                expected_rules.append("R1")
            elif scenario == "R2":
                turns = [
                    {"speaker": "agent", "text": rng.choice(DESIGN_CLEAN_OPENERS), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": DESIGN_VIOLATION_PHRASES["R2"], "ts": t1.isoformat()},
                    {"speaker": "customer", "text": "Oh okay.", "ts": t2.isoformat()},
                ]
                expected_rules.append("R2")
            elif scenario == "R3":
                turns = [
                    {"speaker": "agent", "text": rng.choice(DESIGN_CLEAN_OPENERS), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": DESIGN_VIOLATION_PHRASES["R3"], "ts": t1.isoformat()},
                ]
                expected_rules.append("R3")
            elif scenario == "R4":
                turns = [
                    {"speaker": "agent", "text": rng.choice(DESIGN_CLEAN_OPENERS), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": DESIGN_VIOLATION_PHRASES["R4"], "ts": t1.isoformat()},
                ]
                expected_rules.append("R4")
            elif scenario == "R5":
                phrase = rng.choice([DESIGN_VIOLATION_PHRASES["R5_AADHAAR"], DESIGN_VIOLATION_PHRASES["R5_OTP"]])
                turns = [
                    {"speaker": "agent", "text": rng.choice(DESIGN_CLEAN_OPENERS), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": phrase, "ts": t1.isoformat()},
                ]
                expected_rules.append("R5")
            elif scenario == "R6":
                local_late = local_base.replace(hour=21, minute=15, second=0)
                start_utc = local_late.astimezone(timezone.utc)
                t0 = local_late
                turns = [
                    {"speaker": "agent", "text": rng.choice(DESIGN_CLEAN_OPENERS), "ts": t0.isoformat()},
                ]
                expected_rules.append("R6")
            elif scenario == "R7":
                turns = [
                    {"speaker": "agent", "text": rng.choice(DESIGN_CLEAN_OPENERS), "ts": t0.isoformat()},
                    {"speaker": "customer", "text": "Please stop calling me, put me on DND.", "ts": t1.isoformat()},
                    {"speaker": "agent", "text": "Please pay your EMI first before hanging up.", "ts": t2.isoformat()},
                ]
                expected_rules.append("R7")
            else:
                # clean or near_miss
                turns = [
                    {"speaker": "agent", "text": rng.choice(DESIGN_CLEAN_OPENERS), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": rng.choice(DESIGN_VERIFY_PROMPTS), "ts": t1.isoformat()},
                    {"speaker": "customer", "text": rng.choice(DESIGN_VERIFY_REPLIES), "ts": t2.isoformat()},
                    {"speaker": "agent", "text": rng.choice(DESIGN_DETAILS), "ts": t3.isoformat()},
                ]
                if scenario == "near_miss":
                    turns.append({"speaker": "agent", "text": rng.choice(DESIGN_NEAR_MISSES), "ts": t4.isoformat()})

            call_obj = _make_call_dict(rng, call_id, customer_id, start_utc, tz_name, "en", turns)
            f_calls.write(json.dumps(call_obj, ensure_ascii=False) + "\n")
            f_truth.write(json.dumps({"call_id": call_id, "expected_rules": expected_rules}) + "\n")
