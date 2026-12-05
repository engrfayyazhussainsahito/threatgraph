from __future__ import annotations

import time

import pytest

from app.attack.suggest import MAX_SUGGESTIONS, TechniqueRef, suggest

REFS = [
    TechniqueRef(1, "T1566", "Phishing", True),
    TechniqueRef(2, "T1566.001", "Spearphishing Attachment", True),
    TechniqueRef(3, "T1059", "Command and Scripting Interpreter", True),
    TechniqueRef(4, "T1059.001", "PowerShell", True),
    TechniqueRef(5, "T1053.002", "At", True),
    TechniqueRef(6, "T9001.001", "Duplicate Name Example", True),
    TechniqueRef(7, "T9002.001", "Duplicate Name Example", True),
    TechniqueRef(8, "T1070", "Indicator Removal", False),
    TechniqueRef(9, "T1204", "User Execution", True),
]


def run(text: str):
    r = suggest(text, REFS)
    return {s.attack_id: s for s in r.suggestions}, r


def test_explicit_attack_id_is_the_strongest_evidence():
    got, _ = run("The actor used T1566.001 for delivery.")
    s = got["T1566.001"]
    assert (s.method, s.confidence) == ("attack_id", 0.90)
    assert s.evidence_text == "The actor used T1566.001 for delivery."
    assert "The actor used T1566.001 for delivery."[s.start : s.end] == "T1566.001"
    assert set(got) == {"T1566.001"}  # the parent is not implied by its sub-technique


def test_technique_name_without_an_id_is_a_weaker_suggestion():
    got, _ = run("The loader launches User Execution style lures.")
    assert (got["T1204"].method, got["T1204"].confidence) == ("name", 0.50)
    assert "without citing an ATT&CK ID" in got["T1204"].explanation


def test_id_and_name_together_are_corroborated():
    got, _ = run("Spearphishing Attachment (T1566.001) was observed.")
    s = got["T1566.001"]
    assert (s.method, s.confidence, s.mentions) == ("attack_id+name", 0.95, 2)
    assert (s.start, s.end) == (0, 24)  # earliest mention


def test_single_long_word_names_are_weak_and_short_names_never_match():
    got, _ = run("Phishing emails arrived. They ran PowerShell. We looked at the logs at noon.")
    assert (got["T1566"].method, got["T1566"].confidence) == ("name", 0.30)
    assert got["T1059.001"].confidence == 0.30
    assert "T1053.002" not in got  # "At" is far too common a word


def test_a_name_shared_by_several_techniques_is_marked_ambiguous_for_each():
    got, _ = run("We saw Duplicate Name Example in the report.")
    assert {k: (v.method, v.confidence) for k, v in got.items()} == {
        "T9001.001": ("name_ambiguous", 0.20),
        "T9002.001": ("name_ambiguous", 0.20),
    }


def test_unknown_and_deprecated_ids_are_ignored_with_a_reason():
    got, r = run("T9999 and T1070 and T1566")
    assert set(got) == {"T1566"}
    assert r.ignored == [
        {"what": "T9999", "reason": "not an ATT&CK ID in the loaded release"},
        {"what": "T1070", "reason": "technique is deprecated or revoked"},
    ]


def test_deprecated_techniques_are_not_suggested_by_name_either():
    got, _ = run("They performed Indicator Removal afterwards.")
    assert got == {}


@pytest.mark.parametrize(
    "text",
    [
        "XT1566",
        "T15661",
        "T1566x",
        "t1566",
        "1T1566",
        "v1.T1566.0019",
        "Spearphishing. Attachment",  # sentence boundary inside the name
        "Spearphishing and Attachment",  # extra word
        "Spearphishing Attachments",  # different token
        "xPowerShell",
        "Command, and Scripting Interpreter",
    ],
)
def test_near_misses_do_not_match(text):
    got, _ = run(text)
    assert not any(k in got for k in ("T1566", "T1566.001", "T1059", "T1059.001")), text


@pytest.mark.parametrize(
    "text",
    [
        "spearphishing attachment",
        "SPEARPHISHING ATTACHMENT",
        "Spearphishing\nAttachment",
        "Spearphishing-Attachment",
        "Spearphishing  Attachment",
    ],
)
def test_case_line_breaks_and_hyphens_are_tolerated(text):
    got, _ = run(f"see {text} here")
    assert got["T1566.001"].method == "name"
    s = got["T1566.001"]
    assert f"see {text} here"[s.start : s.end] == text


def test_longest_name_wins_and_matches_do_not_overlap():
    got, _ = run("Command and Scripting Interpreter, then PowerShell")
    assert set(got) == {"T1059", "T1059.001"}
    assert got["T1059"].confidence == 0.50 and got["T1059.001"].confidence == 0.30


def test_mentions_are_counted_and_first_context_is_quoted():
    text = "x " * 100 + "T1566 here. " + "y " * 100 + "T1566 again."
    got, _ = run(text)
    s = got["T1566"]
    assert s.mentions == 2 and s.start == 200
    assert (
        s.evidence_text.startswith("…") and s.evidence_text.endswith("…") and "T1566 here." in s.evidence_text
    )
    assert len(s.evidence_text) < 300


def test_results_are_sorted_by_confidence_then_position():
    got, r = run("PowerShell first. Then T1204 and User Execution, and later T1566.")
    assert [s.attack_id for s in r.suggestions] == ["T1204", "T1566", "T1059.001"]


def test_suggestion_count_is_capped():
    refs = [TechniqueRef(i, f"T{1000 + i}", f"Name {i}", True) for i in range(MAX_SUGGESTIONS + 20)]
    text = " ".join(r.attack_id for r in refs)
    r = suggest(text, refs)
    assert len(r.suggestions) == MAX_SUGGESTIONS and r.truncated


def test_empty_inputs():
    assert suggest("", REFS).suggestions == []
    assert suggest("T1566", []).suggestions == []


def test_every_explanation_says_a_mention_is_not_proof():
    got, _ = run("T1566 and User Execution")
    assert all("not proof" in s.explanation for s in got.values())


def test_large_text_with_a_full_size_technique_list_is_fast():
    refs = [TechniqueRef(i, f"T{1000 + i}", f"Alpha{i} Beta{i} Gamma{i}", True) for i in range(900)]
    text = ("the quick brown fox jumps over the lazy dog " * 40 + "T1005 ") * 1500  # about 2.7 MB
    start = time.monotonic()
    r = suggest(text, refs)
    assert time.monotonic() - start < 5
    assert [s.attack_id for s in r.suggestions] == ["T1005"]
