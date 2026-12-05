"""Correlation rules. Each rule is a named, versioned, documented function over a plain snapshot of the data.

Transparency requirements met here:
  * every finding states its score as a list of factors (name, points, why) that add up to the raw score;
  * the cap that was applied is shown, and no finding can exceed CORRELATION_CAP (0.60);
  * every finding cites the evidence ids and documents it rests on, so a reader can check the quotes;
  * every finding says what it does NOT show. A correlation is a signal for an analyst to look at, never proof
    of a common operator, and these rules never set a verdict or name an actor.
The weights are fixed heuristics chosen to rank findings, not probabilities estimated from data.

The rules are pure (no database, no clock), so tests pin exact outputs."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

CORRELATION_CAP = 0.60
MIN_DOCUMENTS = 2
INFRA_SUBTYPES = ("ipv4", "ipv6", "domain")
HASH_SUBTYPES = ("md5", "sha1", "sha256")
MAX_EVIDENCE_IDS = 20
MAX_NAMED = 4

# weights (all points, summed then capped)
INFRA_BASE, INFRA_EXTRA_DOC = 0.30, 0.10
HASH_BASE, HASH_EXTRA_DOC = 0.40, 0.10
HOST_BASE, HOST_EXTRA_MEMBER, HOST_MULTI_DOC = 0.15, 0.05, 0.10
TECH_BASE, TECH_EXTRA_DOC, TECH_CAP = 0.10, 0.05, 0.30

EXCLUDED_TAGS = {"non-routable": "non-routable address", "hash-of-empty-input": "hash of empty input"}


@dataclass(frozen=True)
class NodeRef:
    id: int
    type: str
    subtype: str | None
    value: str
    verdict: str
    simulated: bool
    tags: tuple[str, ...] = ()

    @property
    def excluded_reason(self) -> str | None:
        for tag, reason in EXCLUDED_TAGS.items():
            if tag in self.tags:
                return reason
        return None


@dataclass(frozen=True)
class DocRef:
    id: int
    title: str
    simulated: bool


@dataclass(frozen=True)
class Sighting:
    """One evidence row that supports a node (the quote is fetched later, only for what is shown)."""

    node_id: int
    document_id: int
    evidence_id: int


@dataclass(frozen=True)
class Link:
    """One stored relationship (edge) with the documents and evidence rows that support it."""

    edge_id: int
    relation: str
    src: int
    dst: int
    confidence: float
    document_ids: tuple[int, ...]
    evidence_ids: tuple[int, ...]


@dataclass
class Snapshot:
    nodes: dict[int, NodeRef] = field(default_factory=dict)
    docs: dict[int, DocRef] = field(default_factory=dict)
    sightings: list[Sighting] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)


@dataclass(frozen=True)
class Factor:
    name: str
    points: float
    detail: str


@dataclass(frozen=True)
class Rule:
    id: str
    version: int
    name: str
    summary: str
    method: str
    scoring: str
    cap: float
    applies_to: str
    does_not_show: str


@dataclass
class Finding:
    id: str
    rule_id: str
    rule_version: int
    rule_name: str
    score: float
    raw_score: float
    cap: float
    factors: list[Factor]
    explanation: str
    does_not_show: str
    subjects: list[NodeRef]
    document_ids: list[int]
    evidence_ids: list[int]
    simulated: bool


@dataclass
class RunResult:
    findings: list[Finding] = field(default_factory=list)
    excluded: dict[str, int] = field(default_factory=dict)  # reason -> number of candidates left out


def _pct(x: float) -> str:
    return f"{x:.2f}"


RULES: dict[str, Rule] = {
    r.id: r
    for r in (
        Rule(
            id="shared-infrastructure",
            version=1,
            name="Shared infrastructure",
            summary="An IP address or domain that appears in two or more different documents.",
            method=(
                "Counts the distinct documents that contain the address or domain. Non-routable addresses "
                "are left out, because sharing them says nothing."
            ),
            scoring=(
                f"{_pct(INFRA_BASE)} for two documents, plus {_pct(INFRA_EXTRA_DOC)} for each further "
                f"document, never above {_pct(CORRELATION_CAP)}."
            ),
            cap=CORRELATION_CAP,
            applies_to="IPv4, IPv6 and domain indicators",
            does_not_show=(
                "A common operator. The same address or domain can be shared hosting, a CDN, a public "
                "service or coincidence. There is no allow-list of common public infrastructure yet."
            ),
        ),
        Rule(
            id="shared-file-hash",
            version=1,
            name="Same file in several reports",
            summary="The same MD5, SHA-1 or SHA-256 hash appears in two or more different documents.",
            method=(
                "Counts the distinct documents that contain the hash. The hash of empty input is left out."
            ),
            scoring=(
                f"{_pct(HASH_BASE)} for two documents, plus {_pct(HASH_EXTRA_DOC)} for each further "
                f"document, never above {_pct(CORRELATION_CAP)}."
            ),
            cap=CORRELATION_CAP,
            applies_to="MD5, SHA-1 and SHA-256 indicators",
            does_not_show=(
                "A common operator. It shows the reports discuss the same file; tools are shared, sold and "
                "reused by unrelated actors. A hash copied from another report is also counted as a "
                "separate mention."
            ),
        ),
        Rule(
            id="repeated-co-occurrence",
            version=1,
            name="Pair seen together in several reports",
            summary="Two indicators that were written close together in two or more different documents.",
            method=(
                "Takes the stored 'appear together' relationships (see the graph rule) that have evidence in "
                "two or more distinct documents."
            ),
            scoring=(
                f"The relationship's own confidence from the graph rule, never above {_pct(CORRELATION_CAP)}."
            ),
            cap=CORRELATION_CAP,
            applies_to="Pairs of indicators joined by an 'appear together' relationship",
            does_not_show=(
                "That the two are related. Indicators are often listed together in unrelated contexts, and "
                "one report may simply copy another."
            ),
        ),
        Rule(
            id="shared-host-cluster",
            version=1,
            name="Several URLs or addresses on one host",
            summary="One host or domain that carries two or more different URLs or e-mail addresses.",
            method=(
                "Groups URLs by their host and e-mail addresses by their domain, using the stored "
                "'URL contains host' and 'e-mail uses domain' relationships. Non-routable hosts are left out."
            ),
            scoring=(
                f"{_pct(HOST_BASE)} for two members, plus {_pct(HOST_EXTRA_MEMBER)} for each further member, "
                f"plus {_pct(HOST_MULTI_DOC)} if the members come from two or more documents, never above "
                f"{_pct(CORRELATION_CAP)}."
            ),
            cap=CORRELATION_CAP,
            applies_to="Hosts and domains with URL or e-mail members",
            does_not_show=(
                "Who runs the host. Any web site serves many URLs; a mail domain has many addresses. It only "
                "groups indicators that sit on the same host."
            ),
        ),
        Rule(
            id="shared-technique",
            version=1,
            name="Same ATT&CK technique in several reports",
            summary="An analyst-accepted ATT&CK technique mapped from two or more different documents.",
            method=(
                "Counts distinct documents with an accepted mapping to the technique. Suggested or rejected "
                "mappings are not used."
            ),
            scoring=(
                f"{_pct(TECH_BASE)} for two documents, plus {_pct(TECH_EXTRA_DOC)} for each further "
                f"document, never above {_pct(TECH_CAP)}. The cap is low on purpose."
            ),
            cap=TECH_CAP,
            applies_to="Technique nodes created by accepted ATT&CK mappings",
            does_not_show=(
                "A common actor. Many unrelated actors use the same common techniques, so this is a very "
                "weak signal."
            ),
        ),
    )
}


# ------------------------------------------------------------------ helpers
def _finding(
    rule: Rule,
    key: str,
    factors: list[Factor],
    explanation: str,
    subjects: list[NodeRef],
    doc_ids: set[int],
    evidence_ids: set[int],
    snap: Snapshot,
) -> Finding:
    raw = round(sum(f.points for f in factors), 3)
    docs = sorted(doc_ids)
    return Finding(
        id=f"{rule.id}:{key}",
        rule_id=rule.id,
        rule_version=rule.version,
        rule_name=rule.name,
        score=round(min(rule.cap, raw), 3),
        raw_score=raw,
        cap=rule.cap,
        factors=factors,
        explanation=explanation,
        does_not_show=rule.does_not_show,
        subjects=subjects,
        document_ids=docs,
        evidence_ids=sorted(evidence_ids)[:MAX_EVIDENCE_IDS],
        simulated=bool(docs) and all(snap.docs[d].simulated for d in docs if d in snap.docs),
    )


def _titles(snap: Snapshot, doc_ids: list[int]) -> str:
    names = [f"“{snap.docs[d].title[:60]}”" for d in doc_ids[:MAX_NAMED] if d in snap.docs]
    return ", ".join(names) + (", …" if len(doc_ids) > MAX_NAMED else "")


def _per_node(snap: Snapshot) -> dict[int, tuple[set[int], set[int]]]:
    out: dict[int, tuple[set[int], set[int]]] = defaultdict(lambda: (set(), set()))
    for s in snap.sightings:
        docs, ev = out[s.node_id]
        docs.add(s.document_id)
        ev.add(s.evidence_id)
    return out


def _docs_rule(
    snap: Snapshot,
    result: RunResult,
    rule: Rule,
    *,
    subtypes: tuple[str, ...] | None,
    node_type: str | None,
    base: float,
    extra: float,
    what: str,
    tail: str,
) -> None:
    per = _per_node(snap)
    for node_id in sorted(per):
        node = snap.nodes.get(node_id)
        if node is None:
            continue
        if subtypes is not None and node.subtype not in subtypes:
            continue
        if node_type is not None and node.type != node_type:
            continue
        docs, evidence = per[node_id]
        if len(docs) < MIN_DOCUMENTS:
            continue
        reason = node.excluded_reason
        if reason:
            result.excluded[reason] = result.excluded.get(reason, 0) + 1
            continue
        n = len(docs)
        factors = [Factor(f"Seen in {MIN_DOCUMENTS} documents", base, f"{n} documents contain it")]
        if n > MIN_DOCUMENTS:
            factors.append(
                Factor(
                    f"{n - MIN_DOCUMENTS} further document{'s' * (n - MIN_DOCUMENTS != 1)}",
                    round(extra * (n - MIN_DOCUMENTS), 3),
                    f"{_pct(extra)} each",
                )
            )
        doc_list = sorted(docs)
        explanation = (
            f"{what} {node.value} appears in {n} different documents ({_titles(snap, doc_list)}). {tail}"
        )
        result.findings.append(
            _finding(rule, f"node:{node.id}", factors, explanation, [node], docs, evidence, snap)
        )


# ------------------------------------------------------------------ the rules
def shared_infrastructure(snap: Snapshot, result: RunResult) -> None:
    _docs_rule(
        snap, result, RULES["shared-infrastructure"],
        subtypes=INFRA_SUBTYPES, node_type=None, base=INFRA_BASE, extra=INFRA_EXTRA_DOC, what="The",
        tail="This is a correlation signal only: it does not show a common operator.",
    )  # fmt: skip


def shared_file_hash(snap: Snapshot, result: RunResult) -> None:
    _docs_rule(
        snap, result, RULES["shared-file-hash"],
        subtypes=HASH_SUBTYPES, node_type=None, base=HASH_BASE, extra=HASH_EXTRA_DOC, what="The hash",
        tail="The reports discuss the same file; that does not show a common operator.",
    )  # fmt: skip


def shared_technique(snap: Snapshot, result: RunResult) -> None:
    _docs_rule(
        snap, result, RULES["shared-technique"],
        subtypes=None, node_type="technique", base=TECH_BASE, extra=TECH_EXTRA_DOC,
        what="The ATT&CK technique",
        tail="Many unrelated actors use common techniques, so this is a very weak signal.",
    )  # fmt: skip


def repeated_co_occurrence(snap: Snapshot, result: RunResult) -> None:
    rule = RULES["repeated-co-occurrence"]
    for link in sorted(snap.links, key=lambda lk: lk.edge_id):
        if link.relation != "co_occurs_with" or len(set(link.document_ids)) < MIN_DOCUMENTS:
            continue
        a, b = snap.nodes.get(link.src), snap.nodes.get(link.dst)
        if a is None or b is None:
            continue
        reasons = [r for r in (a.excluded_reason, b.excluded_reason) if r]
        if reasons:
            result.excluded[reasons[0]] = result.excluded.get(reasons[0], 0) + 1
            continue
        docs = set(link.document_ids)
        factors = [
            Factor(
                "Relationship confidence",
                round(link.confidence, 3),
                f"seen close together in {len(docs)} documents; the graph rule already adds a bonus for that",
            )
        ]
        explanation = (
            f"{a.value} and {b.value} were written close together in {len(docs)} different documents "
            f"({_titles(snap, sorted(docs))}). Appearing together is a correlation signal only."
        )
        result.findings.append(
            _finding(
                rule, f"edge:{link.edge_id}", factors, explanation, [a, b], docs, set(link.evidence_ids), snap
            )
        )


def shared_host_cluster(snap: Snapshot, result: RunResult) -> None:
    rule = RULES["shared-host-cluster"]
    members: dict[int, dict[int, Link]] = defaultdict(dict)  # hub node -> member node -> link
    for link in snap.links:
        if link.relation in ("url_host", "email_domain"):
            members[link.dst][link.src] = link
    for hub_id in sorted(members):
        hub = snap.nodes.get(hub_id)
        mem = {m: link for m, link in members[hub_id].items() if m in snap.nodes}
        if hub is None or len(mem) < 2:
            continue
        if hub.excluded_reason:
            result.excluded[hub.excluded_reason] = result.excluded.get(hub.excluded_reason, 0) + 1
            continue
        docs: set[int] = set()
        evidence: set[int] = set()
        for link in mem.values():
            docs.update(link.document_ids)
            evidence.update(link.evidence_ids)
        n = len(mem)
        factors = [Factor("Two members on the host", HOST_BASE, f"{n} different URLs or addresses")]
        if n > 2:
            factors.append(
                Factor(
                    f"{n - 2} further member{'s' * (n - 2 != 1)}",
                    round(HOST_EXTRA_MEMBER * (n - 2), 3),
                    f"{_pct(HOST_EXTRA_MEMBER)} each",
                )
            )
        if len(docs) >= MIN_DOCUMENTS:
            factors.append(
                Factor("Members come from several documents", HOST_MULTI_DOC, f"{len(docs)} documents")
            )
        ordered = sorted(mem, key=lambda m: snap.nodes[m].value)
        named = ", ".join(snap.nodes[m].value[:80] for m in ordered[:MAX_NAMED]) + (
            ", …" if n > MAX_NAMED else ""
        )
        explanation = (
            f"{hub.value} carries {n} different URLs or e-mail addresses ({named}). "
            "Any site serves many URLs and any mail domain has many addresses, so this only groups "
            "indicators that sit on the same host."
        )
        result.findings.append(
            _finding(
                rule,
                f"node:{hub.id}",
                factors,
                explanation,
                [hub, *[snap.nodes[m] for m in ordered]],
                docs,
                evidence,
                snap,
            )
        )


RUNNERS = {
    "shared-infrastructure": shared_infrastructure,
    "shared-file-hash": shared_file_hash,
    "repeated-co-occurrence": repeated_co_occurrence,
    "shared-host-cluster": shared_host_cluster,
    "shared-technique": shared_technique,
}
assert set(RUNNERS) == set(RULES)


def run(snap: Snapshot, rule_ids: list[str] | None = None) -> RunResult:
    """Run the chosen rules (all by default). Findings are ordered by score, then rule, then id."""
    result = RunResult()
    for rid in RULES:
        if rule_ids is None or rid in rule_ids:
            RUNNERS[rid](snap, result)
    result.findings.sort(key=lambda f: (-f.score, f.rule_id, f.id))
    return result
