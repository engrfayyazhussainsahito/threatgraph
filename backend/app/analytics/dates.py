"""Find dates that a report writes in its own text (the "event date" candidates).

Pure and deterministic. Only unambiguous forms are read:
  * ISO year-first numbers: 2026-03-01, 2026/03/01 (an optional time after it is ignored)
  * day-month-year words:   1 March 2026, 01 Mar 2026, 1st of March 2026
  * month-day-year words:   March 1, 2026, Mar 1st 2026
  * month and year only:    March 2026 (precision "month", dated to the 1st)
Numeric day-first or month-first forms (03/04/2026) are NOT guessed: they are reported in `ambiguous`.
A date must be a real calendar date and lie between MIN_YEAR and MAX_YEAR."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date

MIN_YEAR = 1990
MAX_YEAR = 2100

_MONTHS = {
    "january": 1, "jan": 1, "february": 2, "feb": 2, "march": 3, "mar": 3, "april": 4, "apr": 4,
    "may": 5, "june": 6, "jun": 6, "july": 7, "jul": 7, "august": 8, "aug": 8,
    "september": 9, "sept": 9, "sep": 9, "october": 10, "oct": 10, "november": 11, "nov": 11,
    "december": 12, "dec": 12,
}  # fmt: skip
_MONTH_I = "(?i:" + "|".join(sorted(_MONTHS, key=len, reverse=True)) + r")\.?"
_NO_WORD_BEFORE = r"(?<![\w.\-/])"
_NO_WORD_AFTER = r"(?![\w])"

ISO_RE = re.compile(rf"{_NO_WORD_BEFORE}(\d{{4}})[-/](\d{{1,2}})[-/](\d{{1,2}})(?![\d/\-])")
DMY_RE = re.compile(
    rf"{_NO_WORD_BEFORE}(\d{{1,2}})(?:st|nd|rd|th)?(?:\s+of)?\s+({_MONTH_I})\s*,?\s+(\d{{4}}){_NO_WORD_AFTER}"
)
MDY_RE = re.compile(
    rf"{_NO_WORD_BEFORE}({_MONTH_I})\s+(\d{{1,2}})(?:st|nd|rd|th)?\s*,?\s+(\d{{4}}){_NO_WORD_AFTER}"
)
MY_RE = re.compile(rf"{_NO_WORD_BEFORE}({_MONTH_I})\s*,?\s+(\d{{4}}){_NO_WORD_AFTER}")
AMBIGUOUS_RE = re.compile(rf"{_NO_WORD_BEFORE}\d{{1,2}}[/.\-]\d{{1,2}}[/.\-]\d{{4}}{_NO_WORD_AFTER}")


@dataclass(frozen=True)
class DateMention:
    date: date
    precision: str  # "day" | "month"
    start: int
    end: int
    text: str  # exactly as written


@dataclass
class DateScan:
    mentions: list[DateMention] = field(default_factory=list)
    ambiguous: list[str] = field(default_factory=list)  # numeric dates that were not guessed


def _month(word: str) -> int | None:
    word = word.rstrip(".")
    if word.lower() == "may" and word[0] != "M":  # "may 2026" is far more likely the verb than the month
        return None
    return _MONTHS.get(word.lower())


def _valid(year: int, month: int, day: int) -> date | None:
    if not (MIN_YEAR <= year <= MAX_YEAR):
        return None
    try:
        return date(year, month, day)
    except ValueError:
        return None


def find_dates(text: str) -> DateScan:
    scan = DateScan()
    taken: list[tuple[int, int]] = []

    def free(s: int, e: int) -> bool:
        return all(e <= a or s >= b for a, b in taken)

    def add(d: date | None, precision: str, m: re.Match[str]) -> None:
        if not free(m.start(), m.end()):
            return
        taken.append(
            (m.start(), m.end())
        )  # reserved even when invalid, so "31 April 2026" is not read as "April 2026"
        if d is not None:
            scan.mentions.append(DateMention(d, precision, m.start(), m.end(), m.group()))

    for m in ISO_RE.finditer(text):
        add(_valid(int(m.group(1)), int(m.group(2)), int(m.group(3))), "day", m)
    for m in DMY_RE.finditer(text):
        month = _month(m.group(2))
        if month:
            add(_valid(int(m.group(3)), month, int(m.group(1))), "day", m)
    for m in MDY_RE.finditer(text):
        month = _month(m.group(1))
        if month:
            add(_valid(int(m.group(3)), month, int(m.group(2))), "day", m)
    for m in MY_RE.finditer(text):
        month = _month(m.group(1))
        if month:
            add(_valid(int(m.group(2)), month, 1), "month", m)
    for m in AMBIGUOUS_RE.finditer(text):
        if free(m.start(), m.end()):
            scan.ambiguous.append(m.group())
    scan.mentions.sort(key=lambda d: d.start)
    return scan
