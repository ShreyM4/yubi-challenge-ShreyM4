POLICY_VERSION = "1.0.0"
DETECTOR_VERSION = "1.0.0"

CALL_WINDOW_START_HOUR = 8
CALL_WINDOW_END_HOUR = 19
DAILY_CALL_CAP = 3
MAX_TEXT_LENGTH = 16384

RULE_SEVERITIES = {
    "R1": "medium",
    "R2": "high",
    "R3": "critical",
    "R4": "high",
    "R5": "critical",
    "R6": "medium",
    "R7": "critical",
    "R8": "high",
    "R9": "critical",
    "R10": "medium",
    "R11": "high",
}

SEVERITY_RANK = {
    "critical": 3,
    "high": 2,
    "medium": 1,
    "low": 0,
}

DEFAULT_COMPANY_NAMES = (
    "yubi",
    "yubi finance",
    "yubi capital",
    "credavenue",
    "finserv",
    "lendco",
)
