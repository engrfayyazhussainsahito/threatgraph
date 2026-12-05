"""Answer a question: retrieve, (optionally) ask the model, validate, label, record."""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.ai import PROMPT_VERSION, prompt, validate
from app.ai.llm import LLM, LLMError, build_llm
from app.ai.retrieval import ContextItem, Retrieval, retrieve, retrieve_document
from app.core.config import Settings
from app.core.ratelimit import HitLimiter
from app.db.models import AiQuery, User

DISCLAIMER_AI = (
    "AI-generated from the cited evidence items. Check each citation before relying on it. "
    "The AI does not set verdicts and does not attribute activity to actors."
)
DISCLAIMER_EXTRACTIVE = (
    "No AI model wrote this. It lists the stored evidence that best matches the question, "
    "quoted as it appears in the documents."
)
REFUSAL_NO_EVIDENCE = (
    "No stored evidence in this database matches the question, so there is nothing to answer from."
)
REFUSAL_UNSUPPORTED = "The retrieved evidence does not support an answer to this question."
REFUSAL_INVALID = (
    "The model's reply could not be validated, so it was discarded. The retrieved evidence is shown instead."
)


class RateLimited(Exception):
    pass


@dataclass
class Answer:
    query: AiQuery
    items: list[ContextItem]
    ai_generated: bool
    disclaimer: str
    notes: list[str] = field(default_factory=list)
    matched: list[str] = field(default_factory=list)


def extractive_text(items: list[ContextItem]) -> str:
    lines = []
    for it in items:
        where = f" ({it.document_title})" if it.document_title else ""
        lines.append(f"[{it.ref}] {it.subject}: “{it.text}”{where}")
        if it.note:
            lines.append(f"    {it.note}")
    return "\n".join(lines)


class AnalystService:
    def __init__(self, settings: Settings, llm: LLM | None = None, fetcher_factory=None) -> None:  # noqa: ANN001
        self.settings = settings
        self.llm: LLM | None = llm if llm is not None else build_llm(settings, fetcher_factory)
        self.limiter = HitLimiter(settings.ai_rate_limit, settings.ai_rate_window_seconds)

    @property
    def model_label(self) -> str | None:
        return f"{self.llm.name} {self.llm.model}" if self.llm else None

    def ask(
        self,
        db: Session,
        user: User,
        question: str,
        *,
        document_id: int | None = None,
        use_ai: bool = True,
        summarize: bool = False,
    ) -> Answer:
        if not self.limiter.allow(f"user:{user.id}"):
            raise RateLimited
        retrieval: Retrieval = (
            retrieve_document(db, document_id)
            if summarize and document_id is not None
            else retrieve(db, question, document_id)
        )
        items = retrieval.items
        notes: list[str] = []
        record = AiQuery(
            user_id=user.id,
            user_email=user.email,
            question=question,
            document_id=document_id,
            mode="refused",
            retrieved=[i.evidence_id for i in items],
            prompt_version=PROMPT_VERSION,
        )

        def finish(ai: bool, disclaimer: str) -> Answer:
            db.add(record)
            db.commit()
            return Answer(record, items, ai, disclaimer, notes, retrieval.matched)

        if not items:
            record.refusal_reason, record.answer = REFUSAL_NO_EVIDENCE, ""
            return finish(False, "Nothing was sent to any model.")

        if not (use_ai and self.llm):
            if use_ai and not self.llm:
                notes.append(
                    "No AI model is configured (TG_ANTHROPIC_API_KEY), so the stored evidence is shown as is."
                )
            record.mode, record.answer = "extractive", extractive_text(items)
            record.citations = [i.evidence_id for i in items]
            return finish(False, DISCLAIMER_EXTRACTIVE)

        system, user_msg, _nonce = prompt.build(question, items)
        try:
            raw = self.llm.complete(system, user_msg)
        except LLMError as exc:
            notes.append(f"The AI model could not be used: {exc}. The stored evidence is shown as is.")
            record.mode, record.answer = "extractive", extractive_text(items)
            record.citations = [i.evidence_id for i in items]
            return finish(False, DISCLAIMER_EXTRACTIVE)

        checked = validate.validate(raw, items)
        record.dropped = checked.dropped
        if checked.invalid_output:
            notes.append(REFUSAL_INVALID)
            record.mode, record.answer = "extractive", extractive_text(items)
            record.citations = [i.evidence_id for i in items]
            return finish(False, DISCLAIMER_EXTRACTIVE)
        if checked.insufficient or not checked.text:
            record.refusal_reason = REFUSAL_UNSUPPORTED
            return finish(False, "A model was consulted but its answer was not supported by the evidence.")
        record.mode, record.model = "ai", self.llm.model
        record.answer, record.citations = checked.text, checked.citations
        if checked.dropped:
            n = len(checked.dropped)
            notes.append(f"{n} sentence(s) from the model were removed: the evidence did not support them.")
        return finish(True, DISCLAIMER_AI)
