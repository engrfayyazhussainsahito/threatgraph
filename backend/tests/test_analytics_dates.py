from __future__ import annotations

from datetime import date

import pytest

from app.analytics.dates import find_dates


def found(text):
    scan = find_dates(text)
    return [(m.text, m.date.isoformat(), m.precision, m.start, m.end) for m in scan.mentions]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Seen 2026-03-01 today", [("2026-03-01", "2026-03-01", "day", 5, 15)]),
        ("at 2026-03-01T10:00:00Z", [("2026-03-01", "2026-03-01", "day", 3, 13)]),
        ("on 2026/3/2.", [("2026/3/2", "2026-03-02", "day", 3, 11)]),
        ("1 March 2026", [("1 March 2026", "2026-03-01", "day", 0, 12)]),
        ("on 01 Mar 2026,", [("01 Mar 2026", "2026-03-01", "day", 3, 14)]),
        ("1st of March 2026", [("1st of March 2026", "2026-03-01", "day", 0, 17)]),
        ("March 1, 2026", [("March 1, 2026", "2026-03-01", "day", 0, 13)]),
        ("Sept 5th 2026", [("Sept 5th 2026", "2026-09-05", "day", 0, 13)]),
        ("Mar. 3, 2026", [("Mar. 3, 2026", "2026-03-03", "day", 0, 12)]),
        ("early in March 2026 the", [("March 2026", "2026-03-01", "month", 9, 19)]),
        ("DECEMBER 31, 2025", [("DECEMBER 31, 2025", "2025-12-31", "day", 0, 17)]),
    ],
)
def test_unambiguous_forms_are_read_with_exact_offsets(text, expected):
    assert found(text) == expected
    for t, _, _, s, e in expected:
        assert text[s:e] == t


def test_multiple_dates_come_back_in_text_order():
    assert [m[1] for m in found("Mar 3 2026 then 2026-01-02 then 5 February 2026")] == [
        "2026-03-03",
        "2026-01-02",
        "2026-02-05",
    ]


def test_a_day_date_is_not_also_reported_as_a_month_date():
    assert found("March 1, 2026") == [("March 1, 2026", "2026-03-01", "day", 0, 13)]
    assert len(find_dates("1 March 2026 and March 2026").mentions) == 2


@pytest.mark.parametrize(
    "text",
    [
        "2026-02-30",  # not a calendar date
        "2026-13-01",
        "31 April 2026",
        "1989-12-31",  # before MIN_YEAR
        "2101-01-01",
        "v2026-03-01x",  # glued to other text
        "log-2026-03-01.txt",
        "1.2026-03-01",
        "20260301",
        "may 2026 we will",  # the verb, not the month
        "March",  # no year
        "Marchesa 5, 2026",
    ],
)
def test_things_that_are_not_dates_are_not_read(text):
    assert found(text) == []


def test_capitalised_may_is_the_month():
    assert found("In May 2026") == [("May 2026", "2026-05-01", "month", 3, 11)]


def test_numeric_day_or_month_first_dates_are_reported_not_guessed():
    scan = find_dates("03/04/2026, 25.12.2026 and 1-2-2026")
    assert scan.mentions == []
    assert scan.ambiguous == ["03/04/2026", "25.12.2026", "1-2-2026"]


def test_iso_dates_are_not_double_counted_as_ambiguous():
    scan = find_dates("2026-03-01")
    assert len(scan.mentions) == 1 and scan.ambiguous == []


def test_empty_and_dateless_text():
    assert find_dates("").mentions == [] and find_dates("no dates here, 203.0.113.45").mentions == []


def test_the_mention_carries_a_real_date_object():
    m = find_dates("2026-03-01").mentions[0]
    assert m.date == date(2026, 3, 1)


def test_pathological_input_is_fast():
    import time

    text = ("1 " * 200_000) + ("March " * 50_000) + ("2026-" * 100_000)
    t = time.perf_counter()
    find_dates(text)
    assert time.perf_counter() - t < 2.0
