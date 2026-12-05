"""Verdict rules.

* `malicious` needs a written reason AND the analyst must cite specific Evidence records of this
  indicator that support it. Extraction evidence only proves the string appeared in a document,
  so merely having evidence rows is not enough: the analyst chooses which passages justify it.
* `suspicious` and `benign` need a written reason.
* `example` and `unknown` need nothing.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import Evidence, Node, Verdict


class VerdictError(ValueError):
    pass


def set_node_verdict(
    db: Session,
    node: Node,
    verdict: Verdict | str,
    reason: str | None,
    evidence_ids: list[int] | None = None,
    set_by: str | None = None,
) -> Node:
    verdict = Verdict(verdict)  # raises ValueError for anything outside the vocabulary
    reason = (reason or "").strip() or None
    cited: list[int] = sorted(set(evidence_ids or []))

    if verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.BENIGN) and not reason:
        raise VerdictError(f"a '{verdict.value}' verdict requires a written reason")
    if verdict is Verdict.MALICIOUS:
        if not cited:
            raise VerdictError("a 'malicious' verdict requires citing at least one evidence record")
        valid = set(
            db.scalars(
                select(Evidence.id).where(
                    Evidence.node_id == node.id, Evidence.id.in_(cited), Evidence.evidence_text != ""
                )
            )
        )
        unknown = [i for i in cited if i not in valid]
        if unknown:
            raise VerdictError(f"evidence {unknown} does not belong to this indicator")
    if verdict is not Verdict.MALICIOUS:
        cited = []

    node.verdict = verdict.value
    node.verdict_reason = reason
    node.verdict_evidence_ids = cited or None
    node.verdict_set_by = set_by
    node.verdict_set_at = utcnow()
    db.add(node)
    db.commit()
    return node
