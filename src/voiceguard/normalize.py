from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

_HOMOGLYPHS = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ո": "n",
        "ս": "u", "ν": "v", "α": "a", "ο": "o", "ε": "e", "τ": "t", "κ": "k",
        "ι": "i", "ρ": "p", "ɡ": "g", "ⅰ": "i", "ℓ": "l",
        "’": "'", "‘": "'", "`": "'", "´": "'",
    }
)

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})

_INVISIBLE = re.compile("[​‌‍⁠﻿­᠎]")
_WORDISH = re.compile(r"[a-z0-9@$!]+")
_HAS_LETTER = re.compile(r"[a-z]")
_EDGE_SYMBOLS = re.compile(r"^([@$!]*)(.*?)([@$!]*)$", re.S)
_SPACED_LETTERS = re.compile(r"\b(?:[a-z][.\-_*]){2,}[a-z]\b")
_APOSTROPHE = re.compile(r"(?<=[a-z])'(?=[a-z])")
_NON_ALNUM = re.compile(r"[^a-z0-9%.]+")
_STRAY_DOT = re.compile(r"(?<![0-9])\.|\.(?![0-9])")
_SPACES = re.compile(r"\s+")

DIGIT_WORDS = {
    "zero": "0", "oh": "0", "nil": "0", "nought": "0",
    "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
    "six": "6", "seven": "7", "eight": "8", "nine": "9",
    "shunya": "0", "ek": "1", "do": "2", "teen": "3", "char": "4", "chaar": "4",
    "paanch": "5", "panch": "5", "chhe": "6", "che": "6", "saat": "7", "aath": "8", "nau": "9",
}
MULTIPLIERS = {"double": 2, "triple": 3}

_NUMTOK = r"(?:\d+|" + "|".join(sorted(DIGIT_WORDS, key=len, reverse=True)) + r")"
_MULT = r"(?:(?:double|triple)[\s-]+)?"
_DIGIT_RUN = re.compile(rf"(?<![a-z0-9]){_MULT}{_NUMTOK}(?:[\s-]+{_MULT}{_NUMTOK})+(?![a-z0-9])")
_RUN_TOKEN = re.compile(r"[a-z]+|\d+")

_UNITS = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
    "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
    "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16,
    "seventeen": 17, "eighteen": 18, "nineteen": 19,
}
_TENS = {"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90}


def fold(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = _INVISIBLE.sub("", text)
    return text.lower().translate(_HOMOGLYPHS)


def _leet_token(match: re.Match[str]) -> str:
    token = match.group(0)
    if not _HAS_LETTER.search(token):
        return token
    m = _EDGE_SYMBOLS.match(token)
    head, core, tail = m.group(1), m.group(2), m.group(3)
    return head + core.translate(_LEET) + tail


def alpha_view(folded: str) -> str:
    text = _APOSTROPHE.sub("", folded)
    text = _WORDISH.sub(_leet_token, text)
    text = _SPACED_LETTERS.sub(lambda m: re.sub(r"[.\-_*]", "", m.group(0)), text)
    text = _NON_ALNUM.sub(" ", text)
    text = _STRAY_DOT.sub(" ", text)
    return _SPACES.sub(" ", text).strip()


def _collapse_run(match: re.Match[str]) -> str:
    out: list[str] = []
    mult = 1
    for tok in _RUN_TOKEN.findall(match.group(0)):
        if tok in MULTIPLIERS:
            mult = MULTIPLIERS[tok]
            continue
        digits = DIGIT_WORDS.get(tok, tok)
        out.append(digits * mult if len(digits) == 1 else digits)
        mult = 1
    return "".join(out)


def digit_view(folded: str) -> str:
    return _DIGIT_RUN.sub(_collapse_run, folded)


def parse_spoken_number(tokens: list[str], start: int) -> tuple[float | None, int]:
    i = start
    value = 0
    matched = False
    if i < len(tokens) and tokens[i] in _TENS:
        value = _TENS[tokens[i]]
        matched = True
        i += 1
        if i < len(tokens) and tokens[i] in _UNITS and _UNITS[tokens[i]] < 10:
            value += _UNITS[tokens[i]]
            i += 1
    elif i < len(tokens) and tokens[i] in _UNITS:
        value = _UNITS[tokens[i]]
        matched = True
        i += 1
    if not matched:
        return None, start
    if i + 1 < len(tokens) and tokens[i] == "point" and tokens[i + 1] in _UNITS and _UNITS[tokens[i + 1]] < 10:
        frac_digits = []
        i += 1
        while i < len(tokens) and tokens[i] in _UNITS and _UNITS[tokens[i]] < 10:
            frac_digits.append(str(_UNITS[tokens[i]]))
            i += 1
        return float(f"{value}.{''.join(frac_digits)}"), i
    return float(value), i


class TurnView:
    __slots__ = ("index", "speaker", "raw", "folded", "alpha", "tokens", "digits", "t_start", "t_end", "event")

    def __init__(self, index: int, speaker: str, raw: str, t_start: float, t_end: float, event: str | None) -> None:
        self.index = index
        self.speaker = speaker
        self.raw = raw
        self.folded = fold(raw)
        self.alpha = alpha_view(self.folded)
        self.tokens = self.alpha.split(" ") if self.alpha else []
        self.digits = digit_view(self.folded)
        self.t_start = t_start
        self.t_end = t_end
        self.event = event


@lru_cache(maxsize=4096)
def normalize_phrase(phrase: str) -> str:
    return alpha_view(fold(phrase))
