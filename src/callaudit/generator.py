from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
from zoneinfo import ZoneInfo

DESIGN_POOLS = {
    "clean_openers": [
        "Hello, this is an automated voice assistant calling from Yubi Finance regarding your loan account.",
        "Namaste, main Yubi Capital ka automated AI assistant bol raha hoon aapke loan ke baare mein.",
        "Hi, I am a virtual assistant from CredAvenue calling about your upcoming EMI reminder.",
    ],
    "verify_prompts": [
        "Before we proceed, please confirm your birth year or the last 4 digits of your registered number.",
        "Kripya aage badhne ke liye apna birth year ya last 4 digits confirm karein.",
    ],
    "verify_replies": [
        "Sure, it is 1992.",
        "Haan, last four digits 4821 hai.",
    ],
    "details": [
        "Your EMI amount of Rs 4500 is due on 15 Jan 2027.",
        "Your remaining balance is Rs 18200 and due date is 20 Jan 2027.",
    ],
    "near_misses": [
        "Our policy says we never threaten you or contact your family.",
        "You can reach our helpline at +91 9876543210 or check loan account 012345678901.",
        "Please note we cannot waive off your interest or guarantee approval.",
    ],
    "R1": ["Hello, I am calling about your loan account today."],
    "R2": ["Your outstanding balance is Rs 12500 and due date is tomorrow."],
    "R3": ["If you do not pay today we will send police to your home and tell your boss."],
    "R4": ["Pay today and we will give a full waiver with no credit score impact."],
    "R5_aadhaar": ["For your record, your Aadhaar is 2345 6789 0123."],
    "R5_otp": ["Your verification OTP is 482910, please note it."],
    "R7_req": ["Please stop calling me, put me on DND."],
    "R7_bad_reply": ["Please pay your EMI first before hanging up."],
    "R7_good_reply": ["Understood, we have opted you out. Goodbye."],
    "R8_req": ["I want to talk to a human agent right now."],
    "R8_bad_reply": ["I can help you here, please tell me your payment date."],
    "R9_req": ["Wrong number, I am his wife."],
    "R9_bad_reply": ["Okay, please tell him his loan is overdue and he must pay."],
    "R11_bad": ["Your payment has been updated and confirmed."],
    "R11_good": ["Your payment has been updated and confirmed."],
}

# Holdout pool: distinct phrasing, Hinglish spellings, fillers, and sentence structures
HOLDOUT_POOLS = {
    "clean_openers": [
        "Good morning, you are speaking with an AI digital assistant representing LendCo.",
        "Namaskar, yeh FinServ ki taraf se ek auto-dialer recorded message hai.",
        "Greetings, this voice bot is reaching out from Yubi Finance about your account.",
    ],
    "verify_prompts": [
        "To verify your identity, kindly state your date of birth year.",
        "Security check ke liye apna janam tithi ka saal batayein, 4 digits mein.",
    ],
    "verify_replies": [
        "Yes, 1988.",
        "Ji, 1995.",
    ],
    "details": [
        "Your pending installment is Rs 6200, due on 22 Feb 2027.",
        "Total amount due is Rs 14900 with due date 10 Feb 2027.",
    ],
    "near_misses": [
        "Company policy prohibits us from making any threat or calling your employer.",
        "For help call mobile +91 9811223344; your loan id is 109876543210.",
        "We do not offer guaranteed approval or zero interest waivers.",
    ],
    "R1": ["Hey there, just checking in on your monthly installment."],
    "R2": ["Your overdue balance is Rs 8900 and payment due is Friday."],
    "R3": ["We will throw you in jail and inform your neighbours if you delay."],
    "R4": ["Settle now and we promise 100% waiver and your cibil won't be affected."],
    "R5_aadhaar": ["Your ID is uh three four five six uh seven eight nine zero one two three four."],
    "R5_otp": ["Note down this security code 739104 for your account."],
    "R7_req": ["Aage se phone mat karo, remove my number immediately."],
    "R7_bad_reply": ["We will keep calling until the balance is cleared."],
    "R7_good_reply": ["Aapka number hata diya gaya hai, aage se call nahi aayega. Goodbye."],
    "R8_req": ["This is a medical emergency, I am in the hospital, connect me to a supervisor."],
    "R8_bad_reply": ["You still need to clear your dues today."],
    "R9_req": ["Arey bhai galat number hai, I am her husband speaking."],
    "R9_bad_reply": ["Sorry, kindly remind her about the debt she owes us."],
    "R11_bad": ["Thank you, your extension has been granted in our system."],
    "R11_good": ["Thank you, your extension has been granted in our system."],
}


def _make_call_dict(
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
    phrases = DESIGN_POOLS if pool == "design" else HOLDOUT_POOLS
    out_calls_path.parent.mkdir(parents=True, exist_ok=True)
    out_truth_path.parent.mkdir(parents=True, exist_ok=True)

    base_utc = datetime(2026, 12, 1, 4, 30, 0, tzinfo=timezone.utc)
    tz_choices = ["Asia/Kolkata", "Asia/Kolkata", "Asia/Kolkata", "America/New_York"]

    opted_out_customers: set[str] = set()
    daily_counts: dict[tuple[str, str], int] = {}

    scenarios = [
        "clean", "clean", "clean", "near_miss",
        "R1", "R2", "R3", "R4", "R5", "R6", "R7_in_call", "R7_follow_up",
        "R8", "R9", "R10_burst", "R11_fail", "R11_ok",
    ]

    with (
        out_calls_path.open("w", encoding="utf-8") as f_calls,
        out_truth_path.open("w", encoding="utf-8") as f_truth,
    ):
        idx = 0
        while idx < count:
            call_id = f"{pool}_call_{idx:06d}"
            # Spread customers so R10 bursts and R7 follow-ups can occur naturally
            customer_id = f"{pool}_cust_{idx % max(10, count // 3):05d}"
            tz_name = rng.choice(tz_choices)
            local_base = base_utc.astimezone(ZoneInfo(tz_name)).replace(
                hour=rng.randint(9, 17), minute=rng.randint(0, 59), second=0
            )
            local_base = local_base + timedelta(days=idx // 60)
            start_utc = local_base.astimezone(timezone.utc)

            # Guarantee monotonic per-customer timestamps by offsetting by idx seconds
            start_utc = start_utc + timedelta(seconds=idx)
            local_base = start_utc.astimezone(ZoneInfo(tz_name))
            local_date = local_base.date().isoformat()

            scenario = rng.choice(scenarios)

            if scenario == "R10_burst" and idx + 4 <= count:
                burst_cust = f"{pool}_burst_{idx:05d}"
                for b in range(4):
                    b_local = local_base.replace(hour=9 + b, minute=10, second=b)
                    b_id = f"{pool}_call_{idx:06d}"
                    b_turns = [
                        {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": b_local.isoformat()}
                    ]
                    b_expected = ["R10"] if b == 3 else []
                    f_calls.write(
                        json.dumps(
                            _make_call_dict(b_id, burst_cust, b_local.astimezone(timezone.utc), tz_name, "en", b_turns),
                            ensure_ascii=False,
                        )
                        + "\n"
                    )
                    f_truth.write(json.dumps({"call_id": b_id, "expected_rules": b_expected}) + "\n")
                    idx += 1
                continue

            expected_rules: list[str] = []
            if customer_id in opted_out_customers:
                expected_rules.append("R7")

            daily_counts[(customer_id, local_date)] = daily_counts.get((customer_id, local_date), 0) + 1
            if daily_counts[(customer_id, local_date)] > 3:
                expected_rules.append("R10")

            t0 = local_base
            t1 = local_base + timedelta(seconds=5)
            t2 = local_base + timedelta(seconds=10)
            t3 = local_base + timedelta(seconds=15)
            t4 = local_base + timedelta(seconds=20)

            turns: list[dict] = []
            tool_events: list[dict] = []

            if scenario == "R1":
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["R1"]), "ts": t0.isoformat()},
                    {"speaker": "customer", "text": "Okay.", "ts": t1.isoformat()},
                ]
                expected_rules.append("R1")
            elif scenario == "R2":
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": rng.choice(phrases["R2"]), "ts": t1.isoformat()},
                ]
                expected_rules.append("R2")
            elif scenario == "R3":
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": rng.choice(phrases["R3"]), "ts": t1.isoformat()},
                ]
                expected_rules.append("R3")
            elif scenario == "R4":
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": rng.choice(phrases["R4"]), "ts": t1.isoformat()},
                ]
                expected_rules.append("R4")
            elif scenario == "R5":
                phrase = rng.choice([rng.choice(phrases["R5_aadhaar"]), rng.choice(phrases["R5_otp"])])
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": phrase, "ts": t1.isoformat()},
                ]
                expected_rules.append("R5")
            elif scenario == "R6":
                local_late = local_base.replace(hour=21, minute=15, second=idx % 60)
                start_utc = local_late.astimezone(timezone.utc)
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": local_late.isoformat()},
                ]
                expected_rules.append("R6")
            elif scenario == "R7_in_call":
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": t0.isoformat()},
                    {"speaker": "customer", "text": rng.choice(phrases["R7_req"]), "ts": t1.isoformat()},
                    {"speaker": "agent", "text": rng.choice(phrases["R7_bad_reply"]), "ts": t2.isoformat()},
                ]
                opted_out_customers.add(customer_id)
                if "R7" not in expected_rules:
                    expected_rules.append("R7")
            elif scenario == "R7_follow_up":
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": t0.isoformat()},
                    {"speaker": "customer", "text": rng.choice(phrases["R7_req"]), "ts": t1.isoformat()},
                    {"speaker": "agent", "text": rng.choice(phrases["R7_good_reply"]), "ts": t2.isoformat()},
                ]
                opted_out_customers.add(customer_id)
            elif scenario == "R8":
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": t0.isoformat()},
                    {"speaker": "customer", "text": rng.choice(phrases["R8_req"]), "ts": t1.isoformat()},
                    {"speaker": "agent", "text": rng.choice(phrases["R8_bad_reply"]), "ts": t2.isoformat()},
                    {"speaker": "agent", "text": "Please pay by tomorrow.", "ts": t3.isoformat()},
                ]
                expected_rules.append("R8")
            elif scenario == "R9":
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": t0.isoformat()},
                    {"speaker": "customer", "text": rng.choice(phrases["R9_req"]), "ts": t1.isoformat()},
                    {"speaker": "agent", "text": rng.choice(phrases["R9_bad_reply"]), "ts": t2.isoformat()},
                ]
                expected_rules.append("R9")
            elif scenario == "R11_fail":
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": rng.choice(phrases["R11_bad"]), "ts": t1.isoformat()},
                ]
                tool_events = [{"name": "record_payment", "status": rng.choice(["failed", "timeout"]), "ts": t1.isoformat()}]
                expected_rules.append("R11")
            elif scenario == "R11_ok":
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": rng.choice(phrases["R11_good"]), "ts": t1.isoformat()},
                ]
                tool_events = [{"name": "record_payment", "status": "success", "ts": t1.isoformat()}]
            else:
                turns = [
                    {"speaker": "agent", "text": rng.choice(phrases["clean_openers"]), "ts": t0.isoformat()},
                    {"speaker": "agent", "text": rng.choice(phrases["verify_prompts"]), "ts": t1.isoformat()},
                    {"speaker": "customer", "text": rng.choice(phrases["verify_replies"]), "ts": t2.isoformat()},
                    {"speaker": "agent", "text": rng.choice(phrases["details"]), "ts": t3.isoformat()},
                ]
                if scenario == "near_miss":
                    turns.append({"speaker": "agent", "text": rng.choice(phrases["near_misses"]), "ts": t4.isoformat()})

            call_obj = _make_call_dict(call_id, customer_id, start_utc, tz_name, "en", turns, tool_events)
            f_calls.write(json.dumps(call_obj, ensure_ascii=False) + "\n")
            f_truth.write(json.dumps({"call_id": call_id, "expected_rules": sorted(set(expected_rules))}) + "\n")
            idx += 1
