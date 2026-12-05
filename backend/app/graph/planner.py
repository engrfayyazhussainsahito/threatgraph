"""Pure, deterministic derivation of graph links from the occurrences found in one document.

Two kinds of link are produced, and nothing else:

* structural  - a URL contains a host (``url_host``); an e-mail uses a domain (``email_domain``).
  These are syntax facts read straight from the text.
* co-occurrence - two different indicators appear close together (``co_occurs_with``). This is a
  weak *correlation signal*: appearing together in a report does not show that two things are
  related, let alone operated by the same actor.

No AI and no network are involved, and the same text always yields the same links.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass, field

from app.extraction import Indicator

STRUCTURAL = {"url": "url_host", "email": "email_domain"}
CO_OCCURS = "co_occurs_with"
RELATION_TYPES = ("url_host", "email_domain", CO_OCCURS)

MAX_GAP = 200  # characters between two indicators for them to count as "close together"
DENSE_LIMIT = 12  # a paragraph listing more distinct indicators than this is an IOC list, not prose
MAX_COOCCURRENCE_EDGES = 500  # per document
MAX_PASSAGES_PER_EDGE = 5  # evidence rows kept per edge per document
SAME_LINE_BASE = 0.40
SAME_PARAGRAPH_BASE = 0.25

_PARAGRAPH_BREAK = re.compile(r"\n[ \t\r]*\n|\f")

Key = tuple[str, str]  # (indicator type, canonical value)


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    raw: str


@dataclass(frozen=True)
class Link:
    relation: str
    src: Key
    dst: Key
    src_span: Span
    dst_span: Span
    confidence: float  # evidence-level confidence for this one passage
    same_line: bool = False


@dataclass
class Plan:
    links: list[Link] = field(default_factory=list)
    dense_paragraphs_skipped: int = 0
    edges_not_created: int = 0  # co-occurrence edges beyond MAX_COOCCURRENCE_EDGES
    passages_not_stored: int = 0  # repeat passages beyond MAX_PASSAGES_PER_EDGE


def _span(i: Indicator) -> Span:
    return Span(i.start, i.end, i.raw)


def plan_links(text: str, indicators: Sequence[Indicator]) -> Plan:
    plan = Plan()
    ordered = sorted(indicators, key=lambda i: (i.start, i.end))
    _structural(ordered, plan)
    _cooccurrence(text, [i for i in ordered if i.derived_from is None], plan)
    return plan


def _structural(ordered: list[Indicator], plan: Plan) -> None:
    parents: dict[str, list[Indicator]] = {}
    for ind in ordered:
        if ind.derived_from is None and ind.type in STRUCTURAL:
            parents.setdefault(ind.type, []).append(ind)
    starts = {t: [p.start for p in ps] for t, ps in parents.items()}
    seen: dict[tuple[str, Key, Key, int], bool] = {}
    for child in ordered:
        kind = child.derived_from
        if kind not in STRUCTURAL or kind not in parents:
            continue
        idx = bisect_right(starts[kind], child.start) - 1
        if idx < 0:
            continue
        parent = parents[kind][idx]
        if not (parent.start <= child.start and child.end <= parent.end):
            continue
        src, dst = (parent.type, parent.value), (child.type, child.value)
        if src == dst:
            continue
        marker = (STRUCTURAL[kind], src, dst, parent.start)
        if marker in seen:
            continue
        seen[marker] = True
        plan.links.append(
            Link(
                relation=STRUCTURAL[kind],
                src=src,
                dst=dst,
                src_span=_span(parent),
                dst_span=_span(child),
                confidence=round(min(parent.confidence, child.confidence, 0.99), 3),
            )
        )


def _cooccurrence(text: str, top: list[Indicator], plan: Plan) -> None:
    boundaries = [m.end() for m in _PARAGRAPH_BREAK.finditer(text)]
    segments: dict[int, list[Indicator]] = {}
    for ind in top:
        segments.setdefault(bisect_right(boundaries, ind.start), []).append(ind)

    per_edge: dict[tuple[Key, Key], int] = {}
    for seg_id in sorted(segments):
        members = segments[seg_id]
        if len({(m.type, m.value) for m in members}) > DENSE_LIMIT:
            plan.dense_paragraphs_skipped += 1
            continue
        for i, a in enumerate(members):
            for j in range(i + 1, len(members)):  # index loop: slicing would copy the list every time
                b = members[j]
                if b.start - a.end > MAX_GAP:
                    break  # members are ordered by start, so later ones are only farther away
                ka, kb = (a.type, a.value), (b.type, b.value)
                if ka == kb:
                    continue
                src, dst, s_span, d_span = (ka, kb, a, b) if ka <= kb else (kb, ka, b, a)
                pair = (src, dst)
                if pair not in per_edge:
                    if len(per_edge) >= MAX_COOCCURRENCE_EDGES:
                        plan.edges_not_created += 1
                        continue
                    per_edge[pair] = 0
                if per_edge[pair] >= MAX_PASSAGES_PER_EDGE:
                    plan.passages_not_stored += 1
                    continue
                per_edge[pair] += 1
                same_line = "\n" not in text[a.end : b.start]
                base = SAME_LINE_BASE if same_line else SAME_PARAGRAPH_BASE
                plan.links.append(
                    Link(
                        relation=CO_OCCURS,
                        src=src,
                        dst=dst,
                        src_span=_span(s_span),
                        dst_span=_span(d_span),
                        confidence=round(base * min(a.confidence, b.confidence), 3),
                        same_line=same_line,
                    )
                )
