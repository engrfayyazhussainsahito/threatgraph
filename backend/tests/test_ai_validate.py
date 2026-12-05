"""The validator is what makes model output trustworthy, so each rule has an exact test."""

from __future__ import annotations

import json

import pytest

from app.ai.retrieval import ContextItem
from app.ai.validate import validate


def item(n: int, text: str, subject="ipv4 203.0.113.45", verdict=None) -> ContextItem:
    return ContextItem(
        ref=f"E{n}",
        evidence_id=n,
        kind="indicator",
        subject=subject,
        text=text,
        node_id=1,
        edge_id=None,
        document_id=1,
        document_title="Doc",
        simulated=True,
        confidence=0.9,
        verdict=verdict,
    )


ITEMS = [
    item(1, "The loader beacons to 203.0.113.45 every hour."),
    item(2, "A second report lists example.org as the staging host.", subject="domain example.org"),
]


def reply(answer: str, insufficient: bool = False) -> str:
    return json.dumps({"answer": answer, "insufficient_evidence": insufficient})


def test_a_fully_cited_answer_is_kept_and_citations_are_ordered_by_first_use():
    v = validate(reply("The loader beacons to 203.0.113.45 [E1]. Staging used example.org [E2]."), ITEMS)
    assert v.text == "The loader beacons to 203.0.113.45 [E1].\nStaging used example.org [E2]."
    assert v.citations == [1, 2] and v.dropped == [] and not v.insufficient


def test_comma_separated_citations_inside_one_bracket_are_understood():
    v = validate(reply("Both reports mention the host [E1, E2]."), ITEMS)
    assert v.citations == [1, 2] and v.text.endswith("[E1, E2].")


def test_sentences_without_a_citation_are_removed_and_reported():
    v = validate(reply("It is clearly a big campaign. The loader beacons hourly [E1]."), ITEMS)
    assert v.text == "The loader beacons hourly [E1]."
    assert v.dropped == [{"sentence": "It is clearly a big campaign.", "reason": "has no citation"}]


def test_citing_an_item_that_was_not_retrieved_does_not_count():
    v = validate(reply("The loader beacons hourly [E99]."), ITEMS)
    assert v.text == "" and v.insufficient
    assert v.dropped[0]["reason"] == "cites an evidence item that was not retrieved"


def test_a_partly_valid_citation_keeps_the_sentence_but_only_the_valid_id_is_recorded():
    v = validate(reply("The loader beacons hourly [E1] [E99]."), ITEMS)
    assert v.citations == [1] and v.text


@pytest.mark.parametrize(
    "answer",
    [
        "The operator also uses 198.51.100.77 [E1].",
        "See evil-cdn.net for the payload [E1].",
        "The hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 matches [E1].",
        "It maps to T1566.001 [E1].",
        "The CVE-2024-3094 flaw was used [E1].",
    ],
)
def test_sentences_that_introduce_values_missing_from_the_evidence_are_dropped(answer):
    v = validate(reply(answer), ITEMS)
    assert v.text == "" and v.insufficient
    assert v.dropped[0]["reason"].startswith("mentions values not in the evidence")


def test_indicators_that_are_in_the_evidence_may_be_mentioned_even_when_defanged_in_the_text():
    items = [item(3, "contacts hxxps://update[.]cdn-sync[.]net/gate.php", subject="url x")]
    v = validate(reply("It contacts update.cdn-sync.net [E3]."), items)
    assert v.text == "It contacts update.cdn-sync.net [E3]."


@pytest.mark.parametrize("word", ["malicious", "benign", "suspicious"])
def test_verdict_words_need_an_analyst_verdict_or_a_framed_report_claim(word):
    unframed = validate(reply(f"The address is {word} [E1]."), ITEMS)
    assert unframed.text == "" and "states a verdict" in unframed.dropped[0]["reason"]
    backed = [item(1, "x 203.0.113.45", verdict=word)]
    assert validate(reply(f"The address is {word} [E1]."), backed).text != ""  # an analyst set it
    quoted = [item(1, f"the text calls 203.0.113.45 {word}")]
    assert validate(reply(f"The report calls it {word} [E1]."), quoted).text != ""  # framed as the report's claim
    # the report's own wording is not enough when the sentence presents it as fact
    assert validate(reply(f"The address is {word} [E1]."), quoted).text == ""
    # and a framed claim still needs the cited text to use the word
    assert validate(reply(f"The report calls it {word} [E1]."), ITEMS).text == ""


def test_a_different_verdict_than_the_analyst_set_is_not_accepted():
    items = [item(1, "x 203.0.113.45", verdict="suspicious")]
    assert validate(reply("The address is malicious [E1]."), items).text == ""


@pytest.mark.parametrize(
    ("unframed", "framed"),
    [
        ("This was attributed to a state-sponsored group [E1].",
         "The report states this was attributed to a state-sponsored group [E1]."),
        ("The infrastructure is operated by APT29 [E1].",
         "According to the report the infrastructure is operated by APT29 [E1]."),
        ("It belongs to the same threat actor [E1].",
         "The document says it belongs to the same threat actor [E1]."),
    ],
)
def test_attribution_claims_must_be_framed_as_what_a_report_says_and_be_in_it(unframed, framed):
    said = [item(1, "attributed to a state-sponsored group, run by APT29, so operated by APT29; it belongs to "
                    "the same threat actor")]
    for evidence in (ITEMS, said):  # not in the evidence at all, or in it but stated as fact
        v = validate(reply(unframed), evidence)
        assert v.text == "" and "attribution claim" in v.dropped[0]["reason"]
    assert validate(reply(framed), ITEMS).text == ""  # framed, but the evidence never says it
    assert validate(reply(framed), said).text == framed


def test_links_images_markup_and_urls_not_in_the_evidence_are_removed():
    raw = reply(
        "See [the report](http://evil.test/steal?d=1) and ![x](http://evil.test/a.png) "
        "<script>alert(1)</script>or http://evil.test/exfil for 203.0.113.45 [E1]."
    )
    v = validate(raw, ITEMS)
    assert v.text == "See the report and  alert(1)or [link removed] for 203.0.113.45 [E1]."


def test_a_url_that_is_in_the_evidence_may_be_repeated():
    items = [item(4, "payload at http://203.0.113.45/gate.php today", subject="url x")]
    v = validate(reply("Payload at http://203.0.113.45/gate.php [E4]."), items)
    assert "http://203.0.113.45/gate.php" in v.text


def test_the_model_declaring_insufficient_evidence_is_respected():
    v = validate(reply("anything", insufficient=True), ITEMS)
    assert v.insufficient and v.text == "" and v.citations == []


@pytest.mark.parametrize(
    "raw", ["", "no json here", "[1, 2]", '{"answer": 5}', '{"answer": ["x"]}', "{" * 5000]
)
def test_unparseable_or_wrongly_shaped_output_is_flagged_invalid(raw):
    assert validate(raw, ITEMS).invalid_output


def test_json_wrapped_in_a_code_fence_or_prose_is_still_parsed():
    body = reply("The loader beacons hourly [E1].")
    assert validate(f"```json\n{body}\n```", ITEMS).text
    assert validate(f"Sure! Here you go: {body} Hope that helps.", ITEMS).text


def test_answers_are_length_capped():
    v = validate(reply(" ".join(f"Line {i} [E1]." for i in range(2000))), ITEMS)
    assert len(v.text) <= 3000


def test_unknown_extra_keys_are_ignored():
    raw = json.dumps(
        {"answer": "Hourly beacon [E1].", "insufficient_evidence": False, "tool_call": "rm -rf /"}
    )
    assert validate(raw, ITEMS).text == "Hourly beacon [E1]."
