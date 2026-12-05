"""Check what a model returned, in code, before anyone sees it.

A model can be steered by hostile text in a report. These checks do not depend on the model behaving:
  * the output must be a JSON object with a text answer;
  * markup, links, images and URLs that are not in the evidence are removed (no exfiltration channel);
  * every kept sentence must cite at least one retrieved evidence item (unknown IDs do not count);
  * a sentence that names an indicator or technique ID absent from the evidence is dropped;
  * verdict words are only allowed where a cited item carries that analyst verdict, or where the sentence says
    "the report says ..." and a cited item's own text uses the word;
  * attribution wording is only allowed as "the report says ..." where a cited item's own text uses it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from app.ai.retrieval import TECHNIQUE_RE, ContextItem
from app.extraction.extractor import extract

MAX_ANSWER = 3000
CITE_RE = re.compile(r"\[((?:E\d{1,9}[\s,;]*)+)\]")
REF_RE = re.compile(r"E(\d{1,9})")
SENTENCE_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]*)\]\((?:[^)]*)\)")
_TAG = re.compile(r"</?[A-Za-z][^>]{0,200}>")
_URL = re.compile(r"(?i)\b(?:https?|ftp|file|data|javascript)://\S+|\bwww\.\S+")
# A sentence that only relays what a report says must say so ("the report calls it malicious"). Without that
# framing, a verdict or attribution word is accepted only for a cited analyst verdict.
FRAMING_RE = re.compile(
    r"\b(according to|as per|reported(?:ly)? as|described as|"
    r"(?:the|this|that|a|one)\s+(?:report|document|source|text|write-?up|article)s?\b[^.\n]{0,60}?"
    r"\b(?:says?|states?|claims?|calls?|describes?|labels?|mentions?|notes?|lists?|refers?|asserts?|alleges?))",
    re.IGNORECASE,
)
VERDICT_WORDS = {"malicious": "malicious", "benign": "benign", "suspicious": "suspicious"}
ATTRIBUTION_RE = re.compile(
    r"\b(attribut\w*|operated by|run by|belongs? to|linked to the group|threat actor|apt\s?\d+|"
    r"nation[- ]state|state[- ]sponsored)\b",
    re.IGNORECASE,
)


@dataclass
class Validated:
    text: str = ""
    citations: list[int] = field(default_factory=list)  # evidence ids, in order of first use
    dropped: list[dict] = field(default_factory=list)  # {"sentence": ..., "reason": ...}
    insufficient: bool = False
    invalid_output: bool = False


def _parse(raw: str) -> dict | None:
    raw = raw.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", raw)
    start, end = raw.find("{"), raw.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(raw[start : end + 1])
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _canonical_values(text: str) -> set[str]:
    return {value for (_t, value) in extract(text).unique()} | set(TECHNIQUE_RE.findall(text))


def _scrub(text: str, allowed_text: str) -> str:
    text = _MD_IMAGE.sub("", text)
    text = _MD_LINK.sub(lambda m: m.group(1), text)
    text = _TAG.sub("", text)
    return _URL.sub(lambda m: m.group(0) if m.group(0) in allowed_text else "[link removed]", text)


def validate(raw: str, items: list[ContextItem]) -> Validated:
    out = Validated()
    data = _parse(raw)
    if data is None or not isinstance(data.get("answer", ""), str):
        out.invalid_output = True
        return out
    if data.get("insufficient_evidence") is True:
        out.insufficient = True
        return out

    by_ref = {i.ref: i for i in items}
    allowed_text = " ".join(f"{i.subject} {i.text}" for i in items)
    allowed_values = _canonical_values(allowed_text)
    answer = _scrub(data.get("answer", "")[: MAX_ANSWER * 2], allowed_text)

    kept: list[str] = []
    for sentence in (s.strip() for s in SENTENCE_RE.split(answer)):
        if not sentence:
            continue
        refs = [f"E{n}" for group in CITE_RE.findall(sentence) for n in REF_RE.findall(group)]
        valid = [r for r in refs if r in by_ref]
        if not valid:
            reason = "cites an evidence item that was not retrieved" if refs else "has no citation"
            out.dropped.append({"sentence": sentence[:300], "reason": reason})
            continue
        bare = CITE_RE.sub("", sentence)
        cited = [by_ref[r] for r in valid]
        cited_text = " ".join(f"{c.subject} {c.text}" for c in cited)
        extra = _canonical_values(bare) - allowed_values
        if extra:
            out.dropped.append(
                {
                    "sentence": sentence[:300],
                    "reason": f"mentions values not in the evidence: {', '.join(sorted(extra))[:120]}",
                }
            )
            continue
        bad_word = None
        framed = bool(FRAMING_RE.search(bare))
        for word in VERDICT_WORDS:
            if re.search(rf"\b{word}\b", bare, re.IGNORECASE) and not any(
                c.verdict == word or (framed and re.search(rf"\b{word}\b", c.text, re.IGNORECASE))
                for c in cited
            ):
                bad_word = (
                    f"states a verdict ('{word}') that no cited analyst verdict or reported text supports"
                )
        m = ATTRIBUTION_RE.search(bare)
        if m and not (framed and ATTRIBUTION_RE.search(cited_text)):
            bad_word = f"makes an attribution claim ('{m.group(0)}') that is not framed as what a report says"
        if bad_word:
            out.dropped.append({"sentence": sentence[:300], "reason": bad_word})
            continue
        kept.append(sentence)
        for r in valid:
            n = int(r[1:])
            if n not in out.citations:
                out.citations.append(n)
    out.text = "\n".join(kept)[:MAX_ANSWER]
    if not kept:
        out.insufficient = True
    return out
