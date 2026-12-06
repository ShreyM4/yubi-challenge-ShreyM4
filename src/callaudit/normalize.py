from dataclasses import dataclass
import re
import unicodedata

from callaudit.config import MAX_TEXT_LENGTH

DEVANAGARI_DIGITS = str.maketrans("०१२३४५६७८९", "0123456789")
# Strip ASCII control characters except \t (9), \n (10), and space (32)
ASCII_CTRL_STRIP = str.maketrans("", "", "".join(chr(c) for c in range(32) if c not in (9, 10)) + "\x7f")

NUMBER_WORDS = {
    "zero": "0",
    "oh": "0",
    "shunya": "0",
    "sifar": "0",
    "शून्य": "0",
    "one": "1",
    "ek": "1",
    "एक": "1",
    "two": "2",
    "do": "2",
    "दो": "2",
    "three": "3",
    "teen": "3",
    "तीन": "3",
    "four": "4",
    "char": "4",
    "chaar": "4",
    "चार": "4",
    "five": "5",
    "paanch": "5",
    "panch": "5",
    "पांच": "5",
    "पाँच": "5",
    "six": "6",
    "chhe": "6",
    "che": "6",
    "chhah": "6",
    "छह": "6",
    "छः": "6",
    "seven": "7",
    "saat": "7",
    "सात": "7",
    "eight": "8",
    "aath": "8",
    "ath": "8",
    "आठ": "8",
    "nine": "9",
    "nau": "9",
    "नौ": "9",
}

MULTIPLIER_WORDS = {
    "double": 2,
    "triple": 3,
}

# Filler words that commonly appear between spoken digits in Hindi/Hinglish/English
DIGIT_FILLERS = {"uh", "um", "umm", "uhh", "haan", "ji", "arey", "matlab", "like", "and", "aur"}

CLAUSE_BOUNDARY_RE = re.compile(r"[.!?;,\n]")
SUBCLAUSE_SHIFT_RE = re.compile(r"\b(?:we|i|they)\s+(?:will|'ll|shall|are\s+going\s+to)\b", re.IGNORECASE)
NEGATION_WORDS_RE = re.compile(
    r"\b(?:not|never|won't|wont|cannot|can't|cant|don't|dont|do not|will not|would not|nahi|nahin|na|mat)\b|नहीं|मत",
    re.IGNORECASE,
)
POLICY_MARKER_RE = re.compile(
    r"\b(?:our policy says|company policy|policy prohibits|policy forbids|we cannot|we do not|we never|never allowed to|is prohibited|strictly prohibited|for example|hypothetical(?:ly)?)\b",
    re.IGNORECASE,
)

TOKEN_RE = re.compile(r"\S+")


@dataclass(slots=True)
class NormalizedTurn:
    raw: str
    text: str
    # Maps index in `text` -> (start, end) in `raw`
    offsets: list[tuple[int, int]]
    truncated: bool


def _is_control(ch: str) -> bool:
    if ch == "\x00":
        return True
    cat = unicodedata.category(ch)
    return cat.startswith("C") and ch not in ("\n", "\t", " ")


def normalize_text(raw: str, max_len: int = MAX_TEXT_LENGTH) -> NormalizedTurn:
    truncated = len(raw) > max_len
    bounded = raw[:max_len] if truncated else raw

    # Fast path for pure ASCII: NFKC and Devanagari digit translation are no-ops,
    # and control-char stripping can be done in C with str.translate.
    if bounded.isascii():
        cleaned = bounded.translate(ASCII_CTRL_STRIP)
        stage1 = cleaned.lower()
        if len(cleaned) == len(bounded):
            char_spans = [(i, i + 1) for i in range(len(stage1))]
        else:
            char_spans = []
            for idx, ch in enumerate(bounded):
                if not _is_control(ch):
                    char_spans.append((idx, idx + 1))
    else:
        chars: list[str] = []
        char_spans = []
        for idx, ch in enumerate(bounded):
            if _is_control(ch):
                continue
            norm_ch = unicodedata.normalize("NFKC", ch).lower().translate(DEVANAGARI_DIGITS)
            for out_ch in norm_ch:
                if _is_control(out_ch):
                    continue
                chars.append(out_ch)
                char_spans.append((idx, idx + 1))
        stage1 = "".join(chars)

    # Step 4: convert number words (including "double X", "triple X") to digits
    tokens = list(TOKEN_RE.finditer(stage1))
    out_parts: list[str] = []
    out_spans: list[tuple[int, int]] = []

    i = 0
    prev_was_digit = False
    while i < len(tokens):
        m = tokens[i]
        tok = m.group(0)
        tok_start_raw = char_spans[m.start()][0]
        tok_end_raw = char_spans[m.end() - 1][1]

        # Strip trailing punctuation for word lookup while preserving punctuation
        stripped = tok.strip(".,!?;:\"'()[]{}")
        lead_len = len(tok) - len(tok.lstrip(".,!?;:\"'()[]{}"))
        trail_len = len(tok) - len(tok.rstrip(".,!?;:\"'()[]{}"))
        lead_punct = tok[:lead_len]
        trail_punct = tok[len(tok) - trail_len :] if trail_len else ""

        # Check "double <digit_word>" or "triple <digit_word>"
        if stripped in MULTIPLIER_WORDS and i + 1 < len(tokens):
            next_tok = tokens[i + 1].group(0)
            next_stripped = next_tok.strip(".,!?;:\"'()[]{}")
            next_digit = NUMBER_WORDS.get(next_stripped)
            if next_digit is None and len(next_stripped) == 1 and next_stripped.isdigit():
                next_digit = next_stripped
            if next_digit is not None:
                rep = next_digit * MULTIPLIER_WORDS[stripped]
                next_end_raw = char_spans[tokens[i + 1].end() - 1][1]
                next_trail_len = len(next_tok) - len(next_tok.rstrip(".,!?;:\"'()[]{}"))
                next_trail = next_tok[len(next_tok) - next_trail_len :] if next_trail_len else ""
                if out_parts and not prev_was_digit:
                    out_parts.append(" ")
                    out_spans.append((tok_start_raw, tok_start_raw))
                for c in lead_punct + rep + next_trail:
                    out_parts.append(c)
                    out_spans.append((tok_start_raw, next_end_raw))
                prev_was_digit = not next_trail
                i += 2
                continue

        digit_val = NUMBER_WORDS.get(stripped)
        if digit_val is not None:
            if out_parts and not prev_was_digit:
                out_parts.append(" ")
                out_spans.append((tok_start_raw, tok_start_raw))
            for c in lead_punct + digit_val + trail_punct:
                out_parts.append(c)
                out_spans.append((tok_start_raw, tok_end_raw))
            prev_was_digit = not trail_punct
            i += 1
            continue

        # Check if token is a pure digit group (or digits separated by - or .)
        clean_num = re.sub(r"[-.]", "", stripped)
        if clean_num and clean_num.isdigit():
            if out_parts and not prev_was_digit:
                out_parts.append(" ")
                out_spans.append((tok_start_raw, tok_start_raw))
            for c in lead_punct + clean_num + trail_punct:
                out_parts.append(c)
                out_spans.append((tok_start_raw, tok_end_raw))
            prev_was_digit = not trail_punct
            i += 1
            continue

        # Skip short filler words if we are in the middle of a digit sequence
        if prev_was_digit and stripped in DIGIT_FILLERS and i + 1 < len(tokens):
            nxt = tokens[i + 1].group(0).strip(".,!?;:\"'()[]{}")
            nxt_clean = re.sub(r"[-.]", "", nxt)
            if nxt in NUMBER_WORDS or nxt in MULTIPLIER_WORDS or (nxt_clean and nxt_clean.isdigit()):
                i += 1
                continue

        if out_parts:
            out_parts.append(" ")
            out_spans.append((tok_start_raw, tok_start_raw))
        for j in range(m.start(), m.end()):
            out_parts.append(stage1[j])
            out_spans.append(char_spans[j])
        prev_was_digit = False
        i += 1

    return NormalizedTurn(
        raw=raw,
        text="".join(out_parts),
        offsets=out_spans,
        truncated=truncated,
    )


def map_span(norm: NormalizedTurn, start: int, end: int) -> tuple[int, int]:
    if not norm.offsets or start >= len(norm.offsets):
        return (0, 0)
    clamped_end = max(start, min(end - 1, len(norm.offsets) - 1))
    raw_start = norm.offsets[start][0]
    raw_end = norm.offsets[clamped_end][1]
    return (raw_start, max(raw_start, raw_end))


def has_negation_or_policy(norm_text: str, match_start: int) -> bool:
    """Check current clause before match_start for negation or policy-reading markers."""
    window_start = max(0, match_start - 100)
    prefix = norm_text[window_start:match_start]
    # Restrict to the current clause
    last_boundary = -1
    for m in CLAUSE_BOUNDARY_RE.finditer(prefix):
        last_boundary = m.end()
    clause_prefix = prefix[last_boundary:] if last_boundary != -1 else prefix
    if POLICY_MARKER_RE.search(clause_prefix):
        return True
    for neg in NEGATION_WORDS_RE.finditer(clause_prefix):
        # Ignore negators in an earlier conditional sub-clause (e.g. "If you do not pay, we will...")
        if not SUBCLAUSE_SHIFT_RE.search(clause_prefix[neg.end() :]):
            return True
    return False


SENSITIVE_DIGIT_RUN_RE = re.compile(r"\b\d[\d\s\-\.]{4,}\d\b")
PAN_LIKE_RE = re.compile(r"\b[A-Za-z]{5}\s*\d{4}\s*[A-Za-z]\b")


def redact_snippet(text: str, max_len: int = 120) -> str:
    """Mask sensitive digit sequences and PANs, keeping only last 2 chars."""
    def _mask_digits(m: re.Match[str]) -> str:
        s = m.group(0)
        digits = [c for c in s if c.isdigit()]
        if len(digits) < 6:
            return s
        return "*" * (len(digits) - 2) + "".join(digits[-2:])

    masked = PAN_LIKE_RE.sub(lambda m: "********" + m.group(0)[-2:], text)
    masked = SENSITIVE_DIGIT_RUN_RE.sub(_mask_digits, masked)
    if len(masked) > max_len:
        return masked[: max_len - 3] + "..."
    return masked
