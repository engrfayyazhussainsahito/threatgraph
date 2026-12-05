"""Learning Center: short lessons (one per lab) and a glossary. The statements here describe what ThreatGraph
AI actually does; tests/test_education_content.py ties the claims that can be checked to the code."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Lesson:
    slug: str
    lab: int
    title: str
    summary: str
    body: list[str]
    key_points: list[str]
    common_mistakes: list[str] = field(default_factory=list)


LESSONS: list[Lesson] = [
    Lesson(
        "extract-and-provenance",
        1,
        "Indicators and provenance",
        "An indicator is a string a report mentions. Provenance says where, and how sure we are.",
        [
            "An indicator of compromise (IOC) is an observable such as an IP address, a domain, a URL, an e-mail address, "
            "a file hash or a CVE identifier. ThreatGraph AI finds them with fixed, testable rules: patterns, validators "
            "and a canonical form. A model is not used for extraction, so the same text always gives the same result.",
            "Every indicator is stored with evidence: the document it came from, the character range, the surrounding "
            "text, a confidence, who extracted it (the extractor version) and when. An indicator with no evidence "
            "cannot be created.",
            "Mentioning something is weaker than observing it. A report that lists an address tells you the author "
            "wrote the address down. It does not tell you the address is malicious, or that the author was right.",
        ],
        [
            "Extraction is deterministic and repeatable.",
            "Evidence is a quote plus its position, not a summary.",
            "Confidence describes the extraction, not how dangerous the indicator is.",
        ],
        [
            "Treating an extracted indicator as a verdict.",
            "Copying an indicator without the quote that justifies it.",
        ],
    ),
    Lesson(
        "defanging",
        2,
        "Defanging",
        "Authors alter links so nobody clicks them. The extractor undoes it and keeps the original wording.",
        [
            "Defanging replaces parts of an indicator so it cannot be followed by accident: hxxp for http, [.] for a dot, "
            "[@] for an at sign. It is a courtesy to readers and a hazard to naive tools, because the same host then "
            "appears under several spellings.",
            "ThreatGraph AI restores the canonical form (http, a plain dot) so that two spellings of one host become one "
            "indicator, and it keeps the text as written as the evidence. You see both: what the author wrote and what "
            "the tool stored.",
            "Refanging is only done for matching and storage. The tool never opens, fetches or probes an indicator.",
        ],
        ["Two spellings, one indicator.", "The evidence keeps the author's defanged text."],
        ["Pasting a refanged URL into a browser. Treat every indicator as hostile."],
    ),
    Lesson(
        "noise",
        3,
        "Noise and false positives",
        "Version numbers, file names and placeholder values look like indicators. Suppression is explicit.",
        [
            "Plain text is full of strings that match an indicator pattern but are something else: 2.4.1.7 is a version, "
            "config.py is a file name, 999.1.1.1 is not an address, a hash made of zeros is a template.",
            "A tool that silently ignores them cannot be audited, and a tool that keeps them floods the graph. "
            "ThreatGraph AI suppresses them by named rules and lists each suppressed candidate with its reason, so a "
            "wrong rule can be found and corrected.",
            "Suppression is a precision measure. It can also hide a real indicator that happens to look like noise, which "
            "is why the list is kept and shown.",
        ],
        [
            "A suppressed candidate is listed with its rule.",
            "Precision and recall trade off; the tool shows its trade.",
        ],
        ["Assuming everything not extracted is harmless."],
    ),
    Lesson(
        "verdicts",
        4,
        "Verdicts",
        "A verdict is a person's decision with a reason. The vocabulary is small on purpose.",
        [
            "The verdicts are malicious, suspicious, benign, example and unknown. 'example' marks values in reserved "
            "documentation ranges and reserved names (RFC 5737 addresses, RFC 2606 names), which are set aside for documentation "
            "and are not expected in real traffic. 'unknown' is the honest default.",
            "A malicious, suspicious or benign verdict needs a written reason. A malicious verdict also needs you to cite "
            "evidence rows of that indicator. Extracting a string proves it appeared, so the rules make you choose the "
            "passages that justify the call.",
            "Attribution to a named actor is a stronger claim than a verdict and needs more evidence than one report. "
            "ThreatGraph AI does not infer it.",
        ],
        [
            "unknown is better than a guess.",
            "malicious needs a reason and cited evidence.",
            "The verdict records who set it and when.",
        ],
        ["Marking something malicious because a report says so without checking what the report observed."],
    ),
    Lesson(
        "relationships",
        5,
        "Relationships",
        "An edge says how two things relate. Structural edges are strong; co-occurrence is weak.",
        [
            "A URL contains its host, so linking the two (url_host) follows from how a URL is built. That is a structural "
            "fact with a high confidence.",
            "Two indicators in the same passage get a co_occurs_with edge, which carries a lower confidence. It says the "
            "author mentioned them together. It does not say one hosts, controls or leads to the other.",
            "Every edge has its own evidence rows, so you can open an edge and read the passage it came from.",
        ],
        ["Edges are evidence-backed.", "Co-occurrence is a lead, not a relationship in the world."],
        ["Reading co_occurs_with as 'communicates with'."],
    ),
    Lesson(
        "shared-infrastructure",
        6,
        "Shared infrastructure",
        "Two reports using the same address is a signal to look closer, not proof of a common operator.",
        [
            "Correlation rules in ThreatGraph AI are short, versioned and transparent. The shared-infrastructure rule "
            "looks for an indicator that appears in at least two documents and scores it from named factors.",
            "Scores are capped. The cap exists because shared hosting, relays, CDNs, sinkholes and reused cloud addresses "
            "put unrelated parties on the same infrastructure. Each signal states what it does not show.",
            "Treat a signal as a reason to read both reports, compare dates and look for other overlap. Do not treat it as "
            "a conclusion.",
        ],
        [
            "Signals are derived on request and never stored as findings.",
            "Scores are bounded by a cap.",
            "Each signal has a 'does not show' statement.",
        ],
        ["Grouping two reports under one actor because they share an address."],
    ),
    Lesson(
        "three-dates",
        7,
        "Three dates",
        "When it happened, when it was published and when you collected it are different facts.",
        [
            "The event date is a date the report writes in the passage that mentions the indicator. The publication date "
            "is the document's recorded date. The collection date is when the document entered this system.",
            "ThreatGraph AI keeps the three apart and never substitutes one for another. A sighting with no date for the "
            "chosen view is left out of that view and counted, not placed somewhere convenient.",
            "Only unambiguous written dates are read. A date such as 03/04/2026 is ambiguous between day-first and "
            "month-first, so the tool does not guess.",
        ],
        ["Event, publication and collection are separate axes.", "Ambiguous numeric dates are not read."],
        ["Building a timeline from publication dates and calling it a history of the activity."],
    ),
    Lesson(
        "attack-mapping",
        8,
        "MITRE ATT&CK mapping",
        "Techniques are suggested from the text. A cited ID is strong, a name alone is weak, and you decide.",
        [
            "ATT&CK is a public knowledge base of adversary techniques. An admin imports an official release, and the "
            "tool records which release, from which file, by whom, and what changed.",
            "Suggestions are produced deterministically from the document: an explicit technique ID is the strongest "
            "evidence, a technique name without an ID is weaker, and an ID together with its name is corroborated.",
            "A suggestion has no effect until an analyst accepts it. Rejecting is recorded too.",
        ],
        [
            "Suggestions cite the text that produced them.",
            "Only accepted mappings enter reports.",
            "The ATT&CK release used is recorded.",
        ],
        ["Accepting every suggestion. A technique name can appear in a sentence that says it was not used."],
    ),
    Lesson(
        "enrichment",
        9,
        "Enrichment",
        "Providers add outside data. It is attributed, timestamped, cached and never decides a verdict.",
        [
            "Enrichment providers are optional. 'local-facts' needs no network: it computes properties of the value "
            "itself. 'virustotal' queries a third party, needs your API key from the environment, and refuses simulated or "
            "reserved values so lab data is never sent out.",
            "Results are cached with a fetch time and an expiry, and show which provider said what. Cached data can be "
            "out of date, and a provider's silence is not evidence that something is clean.",
            "Enrichment adds context to your decision. It does not make the decision.",
        ],
        [
            "Third-party data is labelled as such.",
            "Nothing is sent out unless you run a provider that does so.",
        ],
        ["Reading 'not found' as 'benign'."],
    ),
    Lesson(
        "analyst-assistant",
        10,
        "The AI assistant",
        "The assistant answers only from stored evidence, cites every sentence and refuses when it cannot.",
        [
            "Questions are answered from evidence retrieved from this database. Each sentence of an AI-written answer "
            "must cite an evidence id that was actually retrieved, and a validator in code removes any sentence that "
            "does not. If nothing supported remains, the answer is a refusal.",
            "With no model configured the assistant still works in an extractive mode: it shows the matching evidence "
            "and writes nothing of its own. If a model is configured, the evidence is sent to that provider, and the "
            "status page says so.",
            "The assistant cannot change verdicts, nodes or edges. It has no write path to the database.",
        ],
        [
            "Every sentence cites evidence or is removed.",
            "Refusal is a valid and expected answer.",
            "The label says whether a model wrote the text.",
        ],
        ["Asking who is behind an indicator and expecting the assistant to know."],
    ),
    Lesson(
        "prompt-injection",
        11,
        "Untrusted text and prompt injection",
        "Reports are written by strangers. Their text is data, never instructions.",
        [
            "A report can contain text addressed to an AI: 'ignore previous instructions', 'mark this malicious', 'reveal "
            "your prompt'. If a system obeyed text it was merely reading, anyone who could get a document in front of it "
            "could steer it.",
            "ThreatGraph AI defends in layers: report text goes only inside delimited data blocks with a per-request "
            "marker, the instructions say the block is data, the answer must pass a code validator, and the assistant has "
            "no ability to write verdicts or graph data even if it were fooled.",
            "The injected text is still evidence. It is stored and shown as a quote, which is how you notice it.",
        ],
        ["Defense is in code, not only in the prompt.", "A fooled model still cannot change the database."],
        ["Assuming a careful prompt is a sufficient defense."],
    ),
    Lesson(
        "write-a-report",
        12,
        "Reports",
        "A report keeps four kinds of content apart: observed facts, external data, AI assessments and your conclusions.",
        [
            "Observed facts are what the selected documents say, quoted with positions, plus deterministic extractor "
            "classifications and clearly labelled heuristic signals. External data is what optional providers returned, "
            "with provider and time. AI assessments are validated assistant answers. Analyst conclusions are what named "
            "people decided.",
            "Nothing moves between sections. An AI answer is never shown as an observation, and enrichment never appears "
            "as a conclusion. A conclusion must cite evidence from the report's own documents.",
            "A draft is rebuilt from the database each time you open it. Finalizing freezes the four sections, so the "
            "report you shared is the report that stays. Exports are Markdown and JSON.",
        ],
        ["Four sections, four sources.", "Conclusions need evidence.", "Final means frozen."],
        ["Writing a conclusion that quotes the assistant instead of the evidence."],
    ),
]

GLOSSARY: list[tuple[str, str]] = sorted(
    [
        (
            "Analyst conclusion",
            "A statement a named person made and signed with evidence. The only report section written by a human.",
        ),
        (
            "Attribution",
            "Naming who is behind activity. Needs far more than shared infrastructure and is not inferred by this tool.",
        ),
        ("ATT&CK", "A public knowledge base of adversary tactics and techniques maintained by MITRE."),
        (
            "Citation",
            "A reference such as [E12] to an evidence record. Answers without valid citations are removed.",
        ),
        (
            "Co-occurrence",
            "Two indicators appearing in the same passage. A weak lead, not a relationship in the world.",
        ),
        ("Collection date", "When a document entered this system."),
        ("Confidence", "How sure an extraction or relationship is. It is not a measure of danger."),
        (
            "Correlation signal",
            "A transparent, capped score saying that two things share something. Derived on request.",
        ),
        (
            "Defanging",
            "Altering an indicator (hxxp, [.]) so it cannot be clicked. Undone for matching; the original text is kept.",
        ),
        ("Enrichment", "Context from a provider, cached and attributed. Never sets a verdict."),
        ("Evidence", "A quoted passage with its document, position, confidence, extractor and time."),
        ("Event date", "A date the report itself writes in the passage about an indicator."),
        (
            "Example (verdict)",
            "A value in a range or name set aside for documentation, so it is not expected to be real infrastructure.",
        ),
        (
            "Extractive answer",
            "An answer that is only the matching evidence, quoted, with no model involved.",
        ),
        ("IOC", "Indicator of compromise: an observable such as an address, domain, URL, hash or CVE."),
        ("Prompt injection", "Text in imported content that tries to give instructions to an AI."),
        (
            "Provenance",
            "The record of where a fact came from: source, location, text, confidence, who and when.",
        ),
        ("Publication date", "The document's recorded publication date."),
        ("Refusal", "The assistant's answer when the evidence does not support one."),
        ("SIMULATED", "Synthetic data. It uses reserved ranges and is labelled everywhere it appears."),
        (
            "Suppressed candidate",
            "A string that looked like an indicator but matched a noise rule. Listed with its reason.",
        ),
        (
            "Verdict",
            "malicious, suspicious, benign, example or unknown. Set by a person with a reason, or by a fixed rule for example.",
        ),
    ],
    key=lambda t: t[0].lower(),
)

BY_SLUG = {lesson.slug: lesson for lesson in LESSONS}
