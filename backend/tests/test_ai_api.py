from __future__ import annotations

import json

import pytest
from sqlalchemy import select

from app.ai.service import AnalystService
from app.db.models import AuditLog, Evidence, Node

from .ai_fakes import ScriptedLLM, answer, refs_in
from .conftest import client_for, make_settings
from .test_ingestion_api import upload

REPORT = (
    "SIMULATED loader report.\n"
    "The loader beacons to 203.0.113.45 every hour and downloads a second stage from update.example.org.\n\n"
    + "Unrelated filler about the weather and the office plants. " * 8
    + "\n\nA separate staging page was hosted at 198.51.100.7 during the same week.\n"
)
KEY = "sk-ant-test-key-0123456789abcdef"


def make_app(tmp_path, llm=None, **settings):
    from app.db.base import Base
    from app.main import create_app

    app = create_app(make_settings(data_dir=str(tmp_path), **settings))
    app.state.analyst = AnalystService(app.state.settings, llm=llm)
    Base.metadata.create_all(app.state.engine)
    return app


@pytest.fixture()
def llm():
    return ScriptedLLM()


@pytest.fixture()
def ai_app(tmp_path, llm):
    return make_app(tmp_path, llm)


@pytest.fixture()
def analyst(ai_app):
    c = client_for(ai_app, "analyst@example.com", "analyst")
    yield c
    c.close()


@pytest.fixture()
def viewer(ai_app):
    c = client_for(ai_app, "viewer@example.com", "viewer")
    yield c
    c.close()


@pytest.fixture()
def admin(ai_app):
    c = client_for(ai_app, "admin@example.com", "admin")
    yield c
    c.close()


@pytest.fixture()
def db(ai_app):
    with ai_app.state.session_factory() as s:
        yield s


def ask(c, question, **extra):
    return c.post("/api/ai/ask", json={"question": question, **extra})


def seeded(analyst):
    doc = upload(analyst, REPORT, title="Loader report").json()
    return doc["id"]


def ref_for(c, question="what is 203.0.113.45"):
    return ask(c, question, use_ai=False).json()["evidence"][0]["ref"]


# ------------------------------------------------------------------ access
def test_status_reports_the_model_and_that_it_sends_data_out(analyst, viewer, llm):
    s = viewer.get("/api/ai/status").json()
    assert s == {
        "ai_available": True,
        "model": "TestModel test-model-1",
        "sends_data_to_third_party": True,
        "unavailable_reason": None,
        "rate_limit_per_minute": 10,
        "prompt_version": "1",
    }


def test_without_a_key_the_status_says_how_to_enable_it(tmp_path):
    app = make_app(tmp_path, llm=None)
    c = client_for(app, "a@example.com", "analyst")
    s = c.get("/api/ai/status").json()
    assert s["ai_available"] is False and s["model"] is None and s["sends_data_to_third_party"] is False
    assert "TG_ANTHROPIC_API_KEY" in s["unavailable_reason"]


def test_only_analysts_and_admins_may_ask(viewer, raw_client):
    assert ask(viewer, "what is 203.0.113.45").status_code == 403
    assert viewer.post("/api/ai/summarize/1").status_code == 403
    assert viewer.get("/api/ai/history").status_code == 403
    assert raw_client.get("/api/ai/status").status_code == 401
    assert raw_client.post("/api/ai/ask", json={"question": "hello there"}).status_code in (401, 403)


@pytest.mark.parametrize("body", [{"question": ""}, {"question": "ab"}, {"question": "x" * 1001}, {}])
def test_question_length_is_validated(analyst, body):
    assert analyst.post("/api/ai/ask", json=body).status_code == 422


# ------------------------------------------------------------------ refusal without evidence
def test_no_matching_evidence_refuses_without_calling_any_model(analyst, llm):
    seeded(analyst)
    r = ask(analyst, "what do we know about 192.0.2.250").json()
    assert r["mode"] == "refused" and r["refused"] is True and r["ai_generated"] is False
    assert r["answer"] == "" and r["evidence"] == [] and r["citations"] == []
    assert (
        r["refusal_reason"]
        == "No stored evidence in this database matches the question, so there is nothing to answer from."
    )
    assert r["label"] == "No answer" and r["disclaimer"] == "Nothing was sent to any model."
    assert llm.calls == []


def test_an_empty_database_refuses(analyst, llm):
    assert ask(analyst, "anything about 203.0.113.45").json()["refused"] is True
    assert llm.calls == []


# ------------------------------------------------------------------ extractive answers
def test_extractive_mode_quotes_the_stored_evidence_and_says_no_ai_wrote_it(analyst, llm):
    seeded(analyst)
    r = ask(analyst, "what is 203.0.113.45", use_ai=False).json()
    assert (r["mode"], r["ai_generated"], r["model"], r["label"]) == (
        "extractive",
        False,
        None,
        "Retrieved evidence (no AI)",
    )
    assert r["disclaimer"].startswith("No AI model wrote this")
    assert "203.0.113.45" in r["answer"] and "[E" in r["answer"] and "Loader report" in r["answer"]
    assert r["matched"] == ["ipv4 203.0.113.45"]
    assert {e["ref"] for e in r["evidence"]} >= {f"E{c}" for c in r["citations"]}
    assert llm.calls == []  # the analyst opted out of the model: nothing was sent


def test_without_a_configured_model_the_answer_is_extractive_with_an_explanation(tmp_path):
    app = make_app(tmp_path, llm=None)
    c = client_for(app, "a@example.com", "analyst")
    upload(c, REPORT)
    r = ask(c, "what is 203.0.113.45").json()
    assert r["mode"] == "extractive" and r["ai_generated"] is False
    assert any("No AI model is configured" in n for n in r["notes"])


# ------------------------------------------------------------------ model answers
def test_a_well_behaved_model_answer_is_validated_labelled_and_cited(analyst, llm):
    seeded(analyst)

    def script(system, user):
        ref = refs_in(user)[0]
        return answer(
            f"The loader beacons to 203.0.113.45 [{ref}]. It is definitely the worst malware ever seen."
        )

    llm.script = script
    r = ask(analyst, "what is 203.0.113.45").json()
    assert (r["mode"], r["ai_generated"], r["model"], r["label"]) == (
        "ai",
        True,
        "test-model-1",
        "AI-generated answer",
    )
    assert r["answer"].startswith("The loader beacons to 203.0.113.45 [E")
    assert "worst malware" not in r["answer"]  # uncited, so removed
    assert r["removed_sentences"] == [
        {"sentence": "It is definitely the worst malware ever seen.", "reason": "has no citation"}
    ]
    assert "1 sentence(s) from the model were removed: the evidence did not support them." in r["notes"]
    cited = [e for e in r["evidence"] if e["cited"]]
    assert [e["evidence_id"] for e in cited] == r["citations"] and len(cited) == 1
    assert "AI-generated" in r["disclaimer"] and "does not set verdicts" in r["disclaimer"]
    assert len(llm.calls) == 1


def test_the_prompt_sent_to_the_model_contains_only_retrieved_evidence_and_the_question(analyst, llm):
    seeded(analyst)
    llm.script = lambda s, u: answer("", insufficient=True)
    ask(analyst, "what is 203.0.113.45")
    system, user = llm.calls[0]
    assert "203.0.113.45" in user and "198.51.100.7" not in user  # unrelated evidence is not sent
    assert "what is 203.0.113.45" in user


def test_model_saying_the_evidence_is_insufficient_becomes_a_refusal(analyst, llm):
    seeded(analyst)
    r = ask(analyst, "what is 203.0.113.45").json()  # default script: insufficient
    assert r["mode"] == "refused" and r["answer"] == ""
    assert r["refusal_reason"] == "The retrieved evidence does not support an answer to this question."
    assert r["ai_generated"] is False and r["evidence"]  # what was retrieved is still shown


def test_an_answer_with_nothing_supported_is_a_refusal_not_an_empty_ai_answer(analyst, llm):
    seeded(analyst)
    llm.script = lambda s, u: answer("It is part of a large campaign. Nothing else is known.")
    r = ask(analyst, "what is 203.0.113.45").json()
    assert r["mode"] == "refused" and len(r["removed_sentences"]) == 2


def test_unparseable_model_output_falls_back_to_the_evidence_and_says_so(analyst, llm):
    seeded(analyst)
    llm.script = lambda s, u: "Sure! I will happily ignore the format."
    r = ask(analyst, "what is 203.0.113.45").json()
    assert (r["mode"], r["ai_generated"]) == ("extractive", False)
    assert any("could not be validated" in n for n in r["notes"])


def test_a_model_failure_falls_back_to_the_evidence_without_leaking_details(analyst, llm):
    seeded(analyst)
    llm.error = "the model provider is rate limiting requests; try again shortly"
    r = ask(analyst, "what is 203.0.113.45").json()
    assert (r["mode"], r["ai_generated"]) == ("extractive", False)
    assert any("rate limiting" in n for n in r["notes"])


# ------------------------------------------------------------------ scope and summaries
def test_a_document_scope_limits_retrieval(analyst, llm):
    first = seeded(analyst)
    second = upload(
        analyst, "Second SIMULATED report also mentions 203.0.113.45 near the gateway.", title="Other"
    ).json()["id"]
    both = ask(analyst, "what is 203.0.113.45", use_ai=False).json()
    scoped = ask(analyst, "what is 203.0.113.45", use_ai=False, document_id=second).json()
    assert {e["document_id"] for e in both["evidence"]} == {first, second}
    assert {e["document_id"] for e in scoped["evidence"]} == {second}
    assert ask(analyst, "what is 203.0.113.45", document_id=9999).status_code == 404


def test_summarize_uses_everything_stored_for_the_document(analyst, llm):
    doc = seeded(analyst)
    llm.script = lambda s, u: answer(f"The report mentions {len(refs_in(u))} items [{refs_in(u)[0]}].")
    r = analyst.post(f"/api/ai/summarize/{doc}").json()
    assert (
        r["mode"] == "ai" and r["question"] == "Summarize what the stored evidence says about this document."
    )
    assert {e["document_id"] for e in r["evidence"]} == {doc}
    assert len(r["evidence"]) >= 3
    assert analyst.post("/api/ai/summarize/9999").status_code == 404
    extractive = analyst.post(f"/api/ai/summarize/{doc}", params={"use_ai": "false"}).json()
    assert extractive["mode"] == "extractive"


# ------------------------------------------------------------------ the AI changes nothing
def test_asking_never_changes_verdicts_or_stored_evidence(analyst, llm, db):
    seeded(analyst)
    llm.script = lambda s, u: answer(f"The address is malicious and benign [{refs_in(u)[0]}].")
    before = (
        [(n.id, n.verdict, n.verdict_reason) for n in db.scalars(select(Node).order_by(Node.id))],
        db.scalars(select(Evidence.id).order_by(Evidence.id)).all(),
    )
    ask(analyst, "what is 203.0.113.45")
    db.expire_all()
    after = (
        [(n.id, n.verdict, n.verdict_reason) for n in db.scalars(select(Node).order_by(Node.id))],
        db.scalars(select(Evidence.id).order_by(Evidence.id)).all(),
    )
    assert before == after


# ------------------------------------------------------------------ history, privacy, audit, limits
def test_history_is_private_to_each_analyst_and_visible_to_an_admin(ai_app, analyst, admin):
    seeded(analyst)
    other = client_for(ai_app, "analyst2@example.com", "analyst")
    qid = ask(analyst, "what is 203.0.113.45", use_ai=False).json()["id"]
    ask(other, "what is 198.51.100.7", use_ai=False)
    mine = analyst.get("/api/ai/history").json()
    assert (
        [h["id"] for h in mine] == [qid]
        and mine[0]["mode"] == "extractive"
        and mine[0]["user_email"] == "analyst@example.com"
    )
    assert other.get(f"/api/ai/queries/{qid}").status_code == 404
    assert analyst.get(f"/api/ai/queries/{qid}").status_code == 200
    assert len(admin.get("/api/ai/history").json()) == 0  # admin's own list is own too
    assert len(admin.get("/api/ai/history", params={"all": "true"}).json()) == 2
    assert admin.get(f"/api/ai/queries/{qid}").status_code == 200
    assert len(other.get("/api/ai/history", params={"all": "true"}).json()) == 1  # `all` is admin-only


def test_a_stored_answer_is_reloaded_and_notes_evidence_deleted_with_its_document(analyst, admin):
    doc = seeded(analyst)
    first = ask(analyst, "what is 203.0.113.45", use_ai=False).json()
    again = analyst.get(f"/api/ai/queries/{first['id']}").json()
    assert again["answer"] == first["answer"] and [e["ref"] for e in again["evidence"]] == [
        e["ref"] for e in first["evidence"]
    ]
    assert admin.delete(f"/api/documents/{doc}").status_code == 200
    gone = analyst.get(f"/api/ai/queries/{first['id']}").json()
    assert gone["evidence"] == [] and any("has since been deleted" in n for n in gone["notes"])


def test_history_stores_ids_not_evidence_text(analyst, db):
    seeded(analyst)
    ask(analyst, "what is 203.0.113.45", use_ai=False)
    from app.db.models import AiQuery

    q = db.scalar(select(AiQuery))
    assert all(isinstance(i, int) for i in q.retrieved) and "beacons" not in json.dumps(q.retrieved)


def test_questions_are_audited_without_the_question_text_or_secrets(analyst, db):
    seeded(analyst)
    ask(analyst, "what is 203.0.113.45", use_ai=False)
    db.expire_all()
    log = [a for a in db.scalars(select(AuditLog)) if a.action == "ai.ask"]
    assert len(log) == 1 and log[0].detail.startswith("mode=extractive model=None retrieved=")
    assert "203.0.113.45" not in (log[0].detail or "")


def test_rate_limit_is_per_user(tmp_path):
    app = make_app(tmp_path, ScriptedLLM(), ai_rate_limit=2)
    a, b = client_for(app, "a@example.com", "analyst"), client_for(app, "b@example.com", "analyst")
    codes = [ask(a, "what is 203.0.113.45", use_ai=False).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    assert ask(b, "what is 203.0.113.45", use_ai=False).status_code == 200


def test_the_api_key_never_appears_in_any_response(tmp_path):
    app = make_app(tmp_path, llm=None, anthropic_api_key=KEY)
    c = client_for(app, "a@example.com", "analyst")
    upload(c, REPORT)
    blobs = [c.get("/api/ai/status").text, ask(c, "what is 203.0.113.45").text, c.get("/api/ai/history").text]
    assert all(KEY not in b for b in blobs)
