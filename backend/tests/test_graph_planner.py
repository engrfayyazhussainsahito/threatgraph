from __future__ import annotations

import time

from app.extraction import extract
from app.graph import planner
from app.graph.planner import CO_OCCURS, plan_links


def links(text: str):
    return plan_links(text, extract(text).indicators)


def edges(text: str) -> set[tuple[str, str, str]]:
    return {(lk.relation, lk.src[1], lk.dst[1]) for lk in links(text).links}


def test_url_links_to_its_host_and_email_to_its_domain():
    got = edges("beacon hxxps://evil[.]example[.]net/gate.php and mail bob@evil-example.org")
    assert got == {
        ("url_host", "https://evil.example.net/gate.php", "evil.example.net"),
        ("email_domain", "bob@evil-example.org", "evil-example.org"),
        (CO_OCCURS, "bob@evil-example.org", "https://evil.example.net/gate.php"),
    }


def test_structural_links_are_directed_parent_to_host_and_cite_both_spans():
    text = "see http://198.51.100.7:8080/x now"
    (link,) = [lk for lk in links(text).links if lk.relation == "url_host"]
    assert link.src == ("url", "http://198.51.100.7:8080/x") and link.dst == ("ipv4", "198.51.100.7")
    assert text[link.src_span.start : link.src_span.end] == link.src_span.raw
    assert text[link.dst_span.start : link.dst_span.end] == link.dst_span.raw == "198.51.100.7"


def test_a_url_and_its_own_host_are_never_reported_as_co_occurring():
    assert {r for r, *_ in edges("http://evil.example.net/a")} == {"url_host"}


def test_nearby_indicators_co_occur_and_far_ones_do_not():
    near = "C2 203.0.113.9 talks to evil.example.net."
    assert edges(near) == {(CO_OCCURS, "evil.example.net", "203.0.113.9")}
    far = "203.0.113.9" + " filler" * 60 + " evil.example.net"
    assert edges(far) == set()


def test_paragraph_break_separates_indicators_even_when_close():
    assert edges("203.0.113.9\n\nevil.example.net") == set()
    assert edges("203.0.113.9\nevil.example.net") == {(CO_OCCURS, "evil.example.net", "203.0.113.9")}
    assert edges("page one 203.0.113.9\fpage two evil.example.net") == set()


def test_confidence_rule_is_transparent_same_line_vs_same_paragraph():
    line = [lk for lk in links("203.0.113.9 evil.example.net").links][0]
    para = [lk for lk in links("203.0.113.9\nevil.example.net").links][0]
    assert line.same_line and not para.same_line
    assert line.confidence == round(0.40 * 0.85, 3) and para.confidence == round(0.25 * 0.85, 3)
    assert 0 < para.confidence < line.confidence < 0.5  # co-occurrence is never strong


def test_pair_direction_is_deterministic_regardless_of_text_order():
    a = edges("evil.example.net then 203.0.113.9")
    b = edges("203.0.113.9 then evil.example.net")
    assert a == b == {(CO_OCCURS, "evil.example.net", "203.0.113.9")}


def test_same_indicator_repeated_is_not_a_self_edge():
    assert edges("203.0.113.9 again 203.0.113.9") == set()


def test_ioc_lists_are_skipped_instead_of_exploding_into_a_clique():
    lst = "\n".join(f"198.51.100.{i}" for i in range(1, 14))  # 13 distinct in one paragraph
    plan = links(lst)
    assert plan.links == [] and plan.dense_paragraphs_skipped == 1
    ok = "\n".join(f"198.51.100.{i}" for i in range(1, 13))  # exactly the limit: still linked
    assert links(ok).links and links(ok).dense_paragraphs_skipped == 0


def test_repeated_passages_are_capped_per_edge_and_counted():
    text = "203.0.113.9 evil.example.net. " * 20
    plan = links(text)
    cooc = [lk for lk in plan.links if lk.relation == CO_OCCURS]
    assert len(cooc) == planner.MAX_PASSAGES_PER_EDGE and plan.passages_not_stored > 0


def test_edges_per_document_are_capped():
    # many short paragraphs of two indicators each -> many distinct pairs
    text = "\n\n".join(f"198.51.{i // 250}.{i % 250 + 1} evil{i}.example.net" for i in range(700))
    plan = links(text)
    pairs = {(lk.src, lk.dst) for lk in plan.links if lk.relation == CO_OCCURS}
    assert len(pairs) == planner.MAX_COOCCURRENCE_EDGES and plan.edges_not_created > 0


def test_spans_always_point_at_the_exact_source_text():
    text = "x hxxp://bad[.]example[.]org/p and 203.0.113.5\ny bob[at]mail-example[.]com 192.0.2.1"
    for lk in links(text).links:
        assert text[lk.src_span.start : lk.src_span.end] == lk.src_span.raw
        assert text[lk.dst_span.start : lk.dst_span.end] == lk.dst_span.raw


def test_no_indicators_no_links_and_pathological_input_is_fast():
    assert links("nothing to see here").links == []
    blob = "a.example.net 203.0.113.9 " * 20000
    found = extract(blob).indicators
    t = time.perf_counter()
    plan = plan_links(blob, found)
    assert time.perf_counter() - t < 1.0 and len(plan.links) <= 600
