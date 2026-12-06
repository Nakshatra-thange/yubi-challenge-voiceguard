from __future__ import annotations

import re

from .normalize import digit_view, fold

_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

_DIGIT_RUN = re.compile(r"(?<!\d)\d{12,19}(?!\d)")
_ANY_DIGIT_RUN = re.compile(r"(?<![#\d])\d{4,}")
_PAN = re.compile(r"(?<![a-z0-9])[a-z]{3}[pcfhatbljg][a-z]\d{4}[a-z](?![a-z0-9])")
_MULTISPACE = re.compile(r"\s{2,}")
_EMAIL = re.compile(r"(?<![a-z0-9._%+-])[a-z0-9._%+-]++@[a-z0-9-]++(?:\.[a-z0-9-]++)*+")


def luhn_valid(number: str) -> bool:
    if not number.isdigit() or len(number) < 2:
        return False
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(partial: str) -> str:
    for d in "0123456789":
        if luhn_valid(partial + d):
            return d
    raise ValueError("no luhn digit")


def verhoeff_valid(number: str) -> bool:
    if not number.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][ord(ch) - 48]]
    return c == 0


def verhoeff_check_digit(partial: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(partial)):
        c = _D[c][_P[(i + 1) % 8][ord(ch) - 48]]
    return str(_INV[c])


def is_card(number: str) -> bool:
    return 13 <= len(number) <= 19 and number[0] in "23456" and luhn_valid(number)


def is_aadhaar(number: str) -> bool:
    return len(number) == 12 and number[0] in "23456789" and verhoeff_valid(number)


def find_pii(text: str) -> list[str]:
    folded = fold(text)
    return find_pii_in(folded, digit_view(folded))


def find_pii_in(folded: str, digits: str) -> list[str]:
    kinds: list[str] = []
    for m in _DIGIT_RUN.finditer(digits):
        n = m.group(0)
        if is_card(n):
            kinds.append("card")
        elif is_aadhaar(n):
            kinds.append("aadhaar")
    if _PAN.search(folded):
        kinds.append("pan")
    return kinds


def _mask_run(m: re.Match[str]) -> str:
    n = m.group(0)
    if len(n) >= 8:
        return "#" * (len(n) - 4) + n[-4:]
    return "#" * len(n)


def redact(text: str, limit: int = 200) -> str:
    folded = fold(text)
    if "@" in folded:
        folded = _EMAIL.sub("zzemailzz", folded)
    folded = _PAN.sub("zzpanzz", folded)
    out = digit_view(folded)
    out = _ANY_DIGIT_RUN.sub(_mask_run, out)
    out = out.replace("zzemailzz", "[email]").replace("zzpanzz", "[pan]")
    out = _MULTISPACE.sub(" ", out).strip()
    if len(out) > limit:
        out = out[: limit - 3] + "..."
    return out
