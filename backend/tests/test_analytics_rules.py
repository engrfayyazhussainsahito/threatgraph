from __future__ import annotations

import pytest

from app.analytics.rules import (
    CORRELATION_CAP,
    RULES,
    DocRef,
    Factor,
    Link,
    NodeRef,
    Sighting,
    Snapshot,
    run,
)


def node(i, subtype, value, *, type_="ioc", tags=(), simulated=False, verdict="unknown"):
    return NodeRef(i, type_, subtype, value, verdict, simulated, tuple(tags))


def snap(nodes=(), docs=(), sightings=(), links=()):
    s = Snapshot()
    s.nodes = {n.id: n for n in nodes}
    s.docs = {d.id: d for d in docs}
    s.sightings = list(sightings)
    s.links = list(links)
    return s


DOCS = [
    DocRef(1, "Report A", False),
    DocRef(2, "Report B", False),
    DocRef(3, "Report C", True),
    DocRef(4, "Report D", False),
]


def seen(node_id, *doc_ids, ev0=100):
    return [Sighting(node_id, d, ev0 + node_id * 10 + d) for d in doc_ids]


def only(result):
    assert len(result.findings) == 1, [f.id for f in result.findings]
    return result.findings[0]


# ------------------------------------------------------------------ catalog
def test_every_rule_is_documented_with_scoring_cap_and_what_it_does_not_show():
    assert set(RULES) == {
        "shared-infrastructure",
        "shared-file-hash",
        "repeated-co-occurrence",
        "shared-host-cluster",
        "shared-technique",
    }
    for r in RULES.values():
        assert r.version >= 1 and r.summary and r.method and r.scoring and r.applies_to
        assert 0 < r.cap <= CORRELATION_CAP
        assert len(r.does_not_show) > 60 and r.does_not_show[0].isupper()
    assert (
        RULES["shared-infrastructure"].scoring
        == "0.30 for two documents, plus 0.10 for each further document, never above 0.60."
    )
    assert RULES["shared-technique"].cap == 0.30


# ------------------------------------------------------------------ shared infrastructure
def test_an_address_in_two_documents_scores_030_with_its_factors_and_evidence():
    ip = node(1, "ipv4", "203.0.113.45")
    f = only(run(snap([ip], DOCS, seen(1, 1, 2)), ["shared-infrastructure"]))
    assert (f.id, f.rule_id, f.rule_version, f.score, f.raw_score, f.cap) == (
        "shared-infrastructure:node:1",
        "shared-infrastructure",
        1,
        0.3,
        0.3,
        0.6,
    )
    assert f.factors == [Factor("Seen in 2 documents", 0.3, "2 documents contain it")]
    assert (
        f.document_ids == [1, 2]
        and f.evidence_ids == [111, 112]
        and f.subjects == [ip]
        and f.simulated is False
    )
    assert f.explanation == (
        "The 203.0.113.45 appears in 2 different documents (“Report A”, “Report B”). "
        "This is a correlation signal only: it does not show a common operator."
    )
    assert "CDN" in f.does_not_show


@pytest.mark.parametrize(("docs", "score"), [(2, 0.3), (3, 0.4), (4, 0.5)])
def test_each_further_document_adds_010(docs, score):
    f = only(
        run(
            snap([node(1, "domain", "evil.example.org")], DOCS, seen(1, *range(1, docs + 1))),
            ["shared-infrastructure"],
        )
    )
    assert f.score == score and f.score == f.raw_score
    assert sum(x.points for x in f.factors) == pytest.approx(score)


def test_the_score_is_capped_at_060_and_the_finding_says_the_raw_value():
    many = [DocRef(i, f"R{i}", False) for i in range(1, 9)]
    f = only(
        run(snap([node(1, "ipv4", "198.51.100.7")], many, seen(1, *range(1, 9))), ["shared-infrastructure"])
    )
    assert (f.score, f.raw_score, f.cap) == (0.6, 0.9, 0.6)


def test_one_document_is_not_a_finding_and_two_mentions_in_one_document_do_not_count_twice():
    s = snap([node(1, "ipv4", "203.0.113.45")], DOCS, seen(1, 1) + seen(1, 1, ev0=500))
    assert run(s).findings == []


def test_non_routable_addresses_are_left_out_and_counted():
    s = snap([node(1, "ipv4", "10.0.0.5", tags=["non-routable"])], DOCS, seen(1, 1, 2))
    r = run(s, ["shared-infrastructure"])
    assert r.findings == [] and r.excluded == {"non-routable address": 1}


def test_other_indicator_types_are_not_infrastructure():
    s = snap(
        [node(1, "email", "a@example.org"), node(2, "url", "http://x.example.org/")],
        DOCS,
        seen(1, 1, 2) + seen(2, 1, 2),
    )
    assert run(s, ["shared-infrastructure"]).findings == []


def test_a_finding_from_simulated_documents_only_is_marked_simulated():
    docs = [DocRef(1, "S1", True), DocRef(2, "S2", True), DocRef(3, "Real", False)]
    n = node(1, "ipv4", "203.0.113.45")
    assert only(run(snap([n], docs, seen(1, 1, 2)), ["shared-infrastructure"])).simulated is True
    assert only(run(snap([n], docs, seen(1, 1, 3)), ["shared-infrastructure"])).simulated is False


def test_long_document_lists_are_abbreviated():
    many = [DocRef(i, f"R{i}", False) for i in range(1, 7)]
    f = only(
        run(snap([node(1, "ipv4", "203.0.113.45")], many, seen(1, *range(1, 7))), ["shared-infrastructure"])
    )
    assert "(“R1”, “R2”, “R3”, “R4”, …)" in f.explanation


# ------------------------------------------------------------------ file hash
def test_a_shared_hash_scores_040_for_two_documents_and_names_the_limit():
    h = node(1, "sha256", "a" * 64)
    f = only(run(snap([h], DOCS, seen(1, 1, 2)), ["shared-file-hash"]))
    assert (f.score, f.rule_id) == (0.4, "shared-file-hash")
    assert f.explanation.endswith("The reports discuss the same file; that does not show a common operator.")
    assert only(run(snap([h], DOCS, seen(1, 1, 2, 3, 4)), ["shared-file-hash"])).score == 0.6


def test_the_hash_of_empty_input_is_left_out():
    h = node(
        1,
        "sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        tags=["hash-of-empty-input"],
    )
    r = run(snap([h], DOCS, seen(1, 1, 2)), ["shared-file-hash"])
    assert r.findings == [] and r.excluded == {"hash of empty input": 1}


# ------------------------------------------------------------------ techniques
def test_an_accepted_technique_in_two_documents_is_a_weak_signal_capped_at_030():
    t = node(1, "attack", "T1566.001", type_="technique")
    assert only(run(snap([t], DOCS, seen(1, 1, 2)), ["shared-technique"])).score == 0.1
    f = only(run(snap([t], DOCS, seen(1, 1, 2, 3, 4)), ["shared-technique"]))
    assert (f.score, f.raw_score, f.cap) == (0.2, 0.2, 0.3)
    many = [DocRef(i, f"R{i}", False) for i in range(1, 9)]
    f = only(run(snap([t], many, seen(1, *range(1, 9))), ["shared-technique"]))
    assert (f.score, f.raw_score) == (0.3, 0.4)


# ------------------------------------------------------------------ co-occurrence
def co(edge_id, a, b, docs, conf=0.45):
    return Link(
        edge_id, "co_occurs_with", a, b, conf, tuple(docs), tuple(900 + edge_id * 10 + d for d in docs)
    )


def test_a_pair_seen_together_in_two_documents_takes_the_graph_confidence():
    a, b = node(1, "ipv4", "203.0.113.45"), node(2, "domain", "update.example.org")
    f = only(run(snap([a, b], DOCS, links=[co(7, 1, 2, [1, 2], 0.45)]), ["repeated-co-occurrence"]))
    assert (f.id, f.score) == ("repeated-co-occurrence:edge:7", 0.45)
    assert f.factors[0].name == "Relationship confidence" and f.factors[0].points == 0.45
    assert f.subjects == [a, b] and f.evidence_ids == [971, 972]
    assert (
        "written close together in 2 different documents" in f.explanation
        and "correlation signal only" in f.explanation
    )


def test_a_pair_in_one_document_or_of_another_relation_is_not_a_finding():
    a, b = node(1, "ipv4", "203.0.113.45"), node(2, "domain", "update.example.org")
    links = [co(7, 1, 2, [1]), Link(8, "url_host", 1, 2, 0.9, (1, 2), (1, 2))]
    assert run(snap([a, b], DOCS, links=links), ["repeated-co-occurrence"]).findings == []


def test_a_confidence_above_the_cap_is_still_capped():
    a, b = node(1, "ipv4", "203.0.113.45"), node(2, "domain", "update.example.org")
    f = only(run(snap([a, b], DOCS, links=[co(7, 1, 2, [1, 2], 0.95)]), ["repeated-co-occurrence"]))
    assert (f.score, f.raw_score) == (0.6, 0.95)


def test_a_non_routable_member_excludes_the_pair():
    a, b = node(1, "ipv4", "10.0.0.5", tags=["non-routable"]), node(2, "domain", "update.example.org")
    r = run(snap([a, b], DOCS, links=[co(7, 1, 2, [1, 2])]), ["repeated-co-occurrence"])
    assert r.findings == [] and r.excluded == {"non-routable address": 1}


# ------------------------------------------------------------------ host clusters
def sh(edge_id, url_id, host_id, docs, rel="url_host"):
    return Link(edge_id, rel, url_id, host_id, 0.9, tuple(docs), tuple(800 + edge_id * 10 + d for d in docs))


def test_two_urls_on_one_host_score_015_and_a_third_adds_005():
    host = node(1, "domain", "files.example.net")
    u1, u2, u3 = (node(i, "url", f"http://files.example.net/{i}") for i in (2, 3, 4))
    f = only(
        run(snap([host, u1, u2], DOCS, links=[sh(1, 2, 1, [1]), sh(2, 3, 1, [1])]), ["shared-host-cluster"])
    )
    assert f.score == 0.15 and [x.name for x in f.factors] == ["Two members on the host"]
    assert f.subjects[0] == host and [s.id for s in f.subjects[1:]] == [2, 3]
    f = only(
        run(
            snap([host, u1, u2, u3], DOCS, links=[sh(1, 2, 1, [1]), sh(2, 3, 1, [1]), sh(3, 4, 1, [1])]),
            ["shared-host-cluster"],
        )
    )
    assert f.score == 0.2 and [x.points for x in f.factors] == [0.15, 0.05]


def test_members_from_several_documents_add_010_and_emails_count_as_members():
    host = node(1, "domain", "mail.example.org")
    e1, e2 = node(2, "email", "a@mail.example.org"), node(3, "email", "b@mail.example.org")
    links = [sh(1, 2, 1, [1], "email_domain"), sh(2, 3, 1, [2], "email_domain")]
    f = only(run(snap([host, e1, e2], DOCS, links=links), ["shared-host-cluster"]))
    assert f.score == 0.25 and f.factors[-1] == Factor(
        "Members come from several documents", 0.1, "2 documents"
    )
    assert f.document_ids == [1, 2]


def test_one_member_is_not_a_cluster_and_non_routable_hosts_are_left_out():
    host = node(1, "ipv4", "10.0.0.5", tags=["non-routable"])
    u1, u2 = node(2, "url", "http://10.0.0.5/a"), node(3, "url", "http://10.0.0.5/b")
    r = run(snap([host, u1, u2], DOCS, links=[sh(1, 2, 1, [1]), sh(2, 3, 1, [1])]), ["shared-host-cluster"])
    assert r.findings == [] and r.excluded == {"non-routable address": 1}
    ok = node(1, "ipv4", "203.0.113.9")
    assert run(snap([ok, u1], DOCS, links=[sh(1, 2, 1, [1])]), ["shared-host-cluster"]).findings == []


# ------------------------------------------------------------------ ordering and selection
def test_findings_are_ordered_by_score_then_rule_and_rules_can_be_chosen():
    nodes = [
        node(1, "ipv4", "203.0.113.45"),
        node(2, "sha256", "b" * 64),
        node(3, "attack", "T1059", type_="technique"),
    ]
    s = snap(nodes, DOCS, seen(1, 1, 2) + seen(2, 1, 2) + seen(3, 1, 2))
    r = run(s)
    assert [(f.rule_id, f.score) for f in r.findings] == [
        ("shared-file-hash", 0.4),
        ("shared-infrastructure", 0.3),
        ("shared-technique", 0.1),
    ]
    assert [f.rule_id for f in run(s, ["shared-technique"]).findings] == ["shared-technique"]
    assert run(s, []).findings == []


def test_running_twice_gives_identical_results():
    s = snap([node(1, "ipv4", "203.0.113.45")], DOCS, seen(1, 1, 2, 3))
    assert run(s).findings == run(s).findings


def test_no_finding_ever_exceeds_the_global_cap_or_its_rule_cap():
    many = [DocRef(i, f"R{i}", False) for i in range(1, 30)]
    nodes = [
        node(1, "ipv4", "203.0.113.45"),
        node(2, "sha1", "c" * 40),
        node(3, "attack", "T1059", type_="technique"),
    ]
    s = snap(nodes, many, seen(1, *range(1, 30)) + seen(2, *range(1, 30)) + seen(3, *range(1, 30)))
    for f in run(s).findings:
        assert f.score <= f.cap <= CORRELATION_CAP and f.score <= f.raw_score
