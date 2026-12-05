"""Markdown rendering of a report. Document text is untrusted, so every quoted value is flattened to one
line, has angle brackets and backticks neutralised, and is rendered inside a blockquote or code span."""

from __future__ import annotations

import re

_WS = re.compile(r"\s+")


def clean(text: object, limit: int = 600) -> str:
    s = _WS.sub(" ", str(text if text is not None else "")).strip()[:limit]
    return s.replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")


def _loc(loc: dict | None) -> str:
    if not loc or "start" not in loc:
        return "position unknown"
    return f"chars {loc.get('start')}-{loc.get('end')}"


def render_markdown(report: dict) -> str:
    s = report["sections"]
    out: list[str] = [f"# {clean(report['title'], 300)}", ""]
    out.append(
        f"Report {report['id']} - status: **{report['status']}** - created by {clean(report['created_by'])} "
        f"at {report['created_at']}"
        + (
            f" - finalized by {clean(report['finalized_by'])} at {report['finalized_at']}"
            if report["finalized_at"]
            else ""
        )
    )
    out.append("")
    out.append(
        "> Four sections follow. They are kept apart on purpose: what the documents say, what outside "
        "providers say, what a model wrote, and what an analyst decided."
    )
    out.append("")
    out.append("## Scope")
    for d in s["scope"]["documents"]:
        sim = " **[SIMULATED]**" if d["simulated"] else ""
        out.append(
            f"- Document {d['id']}: `{clean(d['title'], 200)}`{sim} - published {d['published_at'] or 'unknown'}, "
            f"collected {d['collected_at'] or 'unknown'}, sha256 `{clean(d['sha256'] or 'n/a', 64)}`"
        )
    if s["scope"]["missing_document_ids"]:
        out.append(f"- Documents no longer present: {s['scope']['missing_document_ids']}")
    out.append("")

    o = s["observed_facts"]
    out += ["## 1. Observed facts (from the documents)", "", o["description"], ""]
    out.append(f"### Indicators ({len(o['indicators'])} of {o['indicators_total']} shown)")
    for i in o["indicators"]:
        sim = " [SIMULATED]" if i["simulated"] else ""
        cls = (
            f" - classified `{i['system_classification']}` by `{clean(i['classified_by'])}`"
            if i["system_classification"]
            else ""
        )
        out.append(
            f"- `{clean(i['value'], 300)}` ({i['subtype']}){sim}{cls} - {i['evidence_total']} evidence row(s)"
        )
        for e in i["evidence"]:
            out.append(
                f"  - [E{e['id']}] doc {e['document_id']}, {_loc(e['location'])}, confidence {e['confidence']}: > {clean(e['text'])}"
            )
    out += ["", f"### Relationships ({len(o['relationships'])} of {o['relationships_total']} shown)"]
    for r in o["relationships"]:
        out.append(
            f"- `{clean(r['src'].get('value'), 200)}` --{clean(r['relation_type'], 40)}--> "
            f"`{clean(r['dst'].get('value'), 200)}` (confidence {r['confidence']})"
        )
        for e in r["evidence"]:
            out.append(
                f"  - [E{e['id']}] doc {e['document_id']}, {_loc(e['location'])}: > {clean(e['text'])}"
            )
    out += ["", "### Heuristic correlation signals", "", o["correlation_note"], ""]
    if not o["correlation_signals"]:
        out.append("- None for these documents.")
    for f in o["correlation_signals"]:
        out.append(
            f"- **{clean(f['rule_name'], 100)}** v{f['rule_version']}, score {f['score']} (cap {f['cap']}): {clean(f['explanation'])}"
        )
        out.append(f"  - Does not show: {clean(f['does_not_show'])}")
    out.append("")

    x = s["external_data"]
    out += ["## 2. External data (third-party, cached)", "", x["description"], ""]
    if not x["results"]:
        out.append("- No enrichment results are stored for these indicators.")
    for r in x["results"]:
        out.append(
            f"- `{clean(r['value'], 300)}` via **{clean(r['provider'], 40)}**: {r['status']}, fetched {r['fetched_at']}, "
            f"expires {r['expires_at']}"
            + (f", source {clean(r['source_url'], 300)}" if r["source_url"] else "")
        )
    out.append("")

    a = s["ai_assessments"]
    out += ["## 3. AI assessments (model-written, validator-checked)", "", a["description"], ""]
    if not a["items"]:
        out.append("- No validated AI answers relate to these documents.")
    for q in a["items"]:
        cites = ", ".join(f"E{c}" for c in q["citations"])
        out.append(
            f"- Q: {clean(q['question'], 300)} (model {clean(q['model'], 64)}, {q['created_at']}, asked by {clean(q['asked_by'])})"
        )
        out.append(f"  - A: > {clean(q['answer'], 1500)}")
        out.append(f"  - Cites: {cites or 'none'}")
    out.append("")

    c = s["analyst_conclusions"]
    out += ["## 4. Analyst conclusions (human decisions)", "", c["description"], ""]
    out.append("### Verdicts")
    if not c["verdicts"]:
        out.append("- No analyst verdicts for these indicators.")
    for v in c["verdicts"]:
        cites = ", ".join(f"E{i}" for i in v["evidence_ids"])
        out.append(
            f"- `{clean(v['value'], 300)}` = **{v['verdict']}** by {clean(v['set_by'])} at {v['set_at']}: {clean(v['reason'])} (evidence: {cites or 'none'})"
        )
    out.append("")
    out.append("### Accepted ATT&CK mappings")
    if not c["accepted_techniques"]:
        out.append("- None accepted.")
    for t in c["accepted_techniques"]:
        out.append(
            f"- {clean(t['attack_id'], 16)} {clean(t['name'], 120)} ({clean(t['attack_version'], 60)}), accepted by {clean(t['decided_by'])}: > {clean(t['quote'])}"
        )
    out.append("")
    out.append("### Conclusions")
    if not c["conclusions"]:
        out.append("- No conclusions recorded.")
    for k in c["conclusions"]:
        cites = ", ".join(f"E{i}" for i in k["evidence_ids"])
        out.append(
            f"- {clean(k['text'], 2000)} - {clean(k['author'])}, {k['created_at']} (evidence: {cites})"
        )
    out.append("")
    return "\n".join(out)
