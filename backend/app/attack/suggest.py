"""Deterministic technique suggestions from report text. Pure: no database, no network, no AI.

Two kinds of evidence, both quoted from the document:
  * an explicit ATT&CK ID ("T1566.001") that exists in the loaded release  -> 0.90
  * the technique's name written out ("Spearphishing Attachment")           -> 0.50 for names of two
    or more words, 0.30 for a single long word, 0.20 when the name belongs to several techniques
When both are present the suggestion is corroborated (0.95). These are suggestions for an analyst to
accept or reject, never conclusions. A report can name a technique while saying it was *not* used.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

ID_RE = re.compile(r"(?<![A-Za-z0-9.])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9])")
TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
GAP_OK = re.compile(r"^[\s\-/]{1,3}$")

CONF_ID = 0.90
CONF_BOTH = 0.95
CONF_NAME_MULTI = 0.50
CONF_NAME_SINGLE = 0.30
CONF_NAME_AMBIGUOUS = 0.20
MIN_SINGLE_WORD_LEN = 6  # shorter one-word names ("At", "Cron", "Proxy") are far too common as ordinary words
MAX_SUGGESTIONS = 150
CONTEXT = 120


@dataclass(frozen=True)
class TechniqueRef:
    key: int  # database id
    attack_id: str
    name: str
    usable: bool  # False for deprecated or revoked techniques


@dataclass
class Suggestion:
    technique_key: int
    attack_id: str
    method: str  # attack_id | name | name_ambiguous | attack_id+name
    confidence: float
    explanation: str
    evidence_text: str
    start: int
    end: int
    mentions: int


@dataclass
class SuggestResult:
    suggestions: list[Suggestion] = field(default_factory=list)
    ignored: list[dict] = field(default_factory=list)  # {"what", "reason"}
    truncated: bool = False


def _context(text: str, start: int, end: int) -> str:
    lo, hi = max(0, start - CONTEXT), min(len(text), end + CONTEXT)
    return ("…" if lo else "") + text[lo:hi].replace("\r", " ") + ("…" if hi < len(text) else "")


def _tokens(name: str) -> tuple[str, ...]:
    return tuple(t.lower() for t in TOKEN_RE.findall(name))


def build_name_index(techniques: list[TechniqueRef]) -> dict[tuple[str, ...], list[TechniqueRef]]:
    index: dict[tuple[str, ...], list[TechniqueRef]] = {}
    for t in techniques:
        if not t.usable:
            continue
        key = _tokens(t.name)
        if not key:
            continue
        if len(key) == 1 and len(key[0]) < MIN_SINGLE_WORD_LEN:
            continue
        index.setdefault(key, []).append(t)
    return index


def _name_matches(text: str, index: dict[tuple[str, ...], list[TechniqueRef]]):
    """Yield (start, end, key) for each place a technique name is written, longest match first,
    without overlaps. Words may be separated by whitespace, hyphens or slashes only."""
    if not index:
        return
    lengths = sorted({len(k) for k in index}, reverse=True)
    spans = [(m.start(), m.end(), m.group().lower()) for m in TOKEN_RE.finditer(text)]
    i, n = 0, len(spans)
    while i < n:
        hit = None
        for length in lengths:
            if i + length > n:
                continue
            window = spans[i : i + length]
            if any(not GAP_OK.match(text[window[j][1] : window[j + 1][0]]) for j in range(length - 1)):
                continue
            key = tuple(w[2] for w in window)
            if key in index:
                hit = (window[0][0], window[-1][1], key, length)
                break
        if hit:
            yield hit[0], hit[1], hit[2]
            i += hit[3]
        else:
            i += 1


def suggest(text: str, techniques: list[TechniqueRef]) -> SuggestResult:
    by_id = {t.attack_id: t for t in techniques}
    index = build_name_index(techniques)
    result = SuggestResult()

    # key -> first-seen record
    found: dict[int, dict] = {}

    for m in ID_RE.finditer(text):
        ref = by_id.get(m.group())
        if ref is None:
            result.ignored.append({"what": m.group(), "reason": "not an ATT&CK ID in the loaded release"})
            continue
        if not ref.usable:
            result.ignored.append({"what": m.group(), "reason": "technique is deprecated or revoked"})
            continue
        rec = found.setdefault(ref.key, {"ref": ref, "id": [], "name": [], "ambiguous": False})
        rec["id"].append((m.start(), m.end()))

    for start, end, key in _name_matches(text, index):
        refs = index[key]
        for ref in refs:
            rec = found.setdefault(ref.key, {"ref": ref, "id": [], "name": [], "ambiguous": False})
            rec["name"].append((start, end))
            rec["ambiguous"] = len(refs) > 1
            rec["single"] = len(key) == 1

    for rec in found.values():
        ref: TechniqueRef = rec["ref"]
        ids, names = rec["id"], rec["name"]
        if ids and names:
            method, conf = "attack_id+name", CONF_BOTH
            why = f"The report cites {ref.attack_id} and also names the technique ({ref.name})."
        elif ids:
            method, conf = "attack_id", CONF_ID
            why = f"The report cites the ATT&CK ID {ref.attack_id} ({ref.name})."
        elif rec["ambiguous"]:
            method, conf = "name_ambiguous", CONF_NAME_AMBIGUOUS
            why = (
                f"The report contains the words '{ref.name}', which is the name of more than one ATT&CK "
                "technique, so this match is weak."
            )
        elif rec.get("single"):
            method, conf = "name", CONF_NAME_SINGLE
            why = f"The report contains the word '{ref.name}', which is also an ordinary word; weak match."
        else:
            method, conf = "name", CONF_NAME_MULTI
            why = f"The report contains the technique name '{ref.name}' without citing an ATT&CK ID."
        spans = sorted(ids + names)
        start, end = spans[0]
        result.suggestions.append(
            Suggestion(
                technique_key=ref.key,
                attack_id=ref.attack_id,
                method=method,
                confidence=conf,
                explanation=why
                + " A mention is not proof the behavior occurred; an analyst must confirm the context.",
                evidence_text=_context(text, start, end),
                start=start,
                end=end,
                mentions=len(spans),
            )
        )
    result.suggestions.sort(key=lambda s: (-s.confidence, s.start, s.attack_id))
    if len(result.suggestions) > MAX_SUGGESTIONS:
        result.suggestions = result.suggestions[:MAX_SUGGESTIONS]
        result.truncated = True
    if len(result.ignored) > 100:
        result.ignored = result.ignored[:100]
    return result
