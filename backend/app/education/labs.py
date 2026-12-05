"""Labs 01-12: what to do, what to expect, and checks that are evaluated against the real app.

A lab never stores progress. Its checks read the database: *automatic* checks look at what the real
pipeline produced from the lab's synthetic documents, *action* checks look for something the learner did
(a verdict, an accepted mapping, a finalized report). The expected results written here are asserted by
tests/test_education_labs.py against a fresh app, so they cannot drift from the code."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.education import lab_docs as D


@dataclass(frozen=True)
class LabDoc:
    key: str
    title: str
    text: str
    published_at: datetime | None = None


@dataclass(frozen=True)
class Check:
    id: str
    kind: str  # indicator | absent | suppressed | defanged | quote | relationship | finding | dates |
    #          verdict | not_machine_verdict | mapping | enrichment | ai_query | report
    expect: str  # the expected result, in words
    params: dict = field(default_factory=dict)
    action: bool = False  # True when the learner has to do something first


@dataclass(frozen=True)
class Lab:
    number: int
    slug: str
    title: str
    level: str
    minutes: int
    objective: str
    concepts: list[str]
    steps: list[str]
    documents: list[LabDoc]
    checks: list[Check]
    takeaway: str
    needs: list[str] = field(default_factory=list)  # e.g. ["attack"]


def doc(key: str, number: int, name: str, text: str, published: datetime | None = None) -> LabDoc:
    return LabDoc(key, f"[SIMULATED] Lab {number:02d}: {name}", text, published)


def day(y: int, m: int, d: int) -> datetime:
    return datetime(y, m, d, tzinfo=UTC)


LABS: list[Lab] = [
    Lab(
        1,
        "extract-and-provenance",
        "Extract indicators and read their provenance",
        "Beginner",
        10,
        "See that every indicator is pulled out by fixed rules and is tied to the exact text it came from.",
        ["deterministic extraction", "evidence", "character offsets", "confidence"],
        [
            "Load this lab. One synthetic report is added to Documents and processed.",
            "Open the document and read the indicators the extractor found.",
            "Open the IP address 203.0.113.45 under Indicators and find its evidence row.",
            "Compare the evidence offsets with the document text: the quote sits at exactly those characters.",
        ],
        [doc("a", 1, "Extraction and provenance", D.L01)],
        [
            Check(
                "ip",
                "indicator",
                "203.0.113.45 is extracted as an ipv4 indicator.",
                {"doc": "a", "subtype": "ipv4", "value": "203.0.113.45"},
            ),
            Check(
                "url",
                "indicator",
                "http://files.example.net/stage2.bin is extracted as a url.",
                {"doc": "a", "subtype": "url", "value": "http://files.example.net/stage2.bin"},
            ),
            Check(
                "domain",
                "indicator",
                "files.example.net is extracted from the URL as its own domain indicator.",
                {"doc": "a", "subtype": "domain", "value": "files.example.net"},
            ),
            Check(
                "hash",
                "indicator",
                "The 64-character value is extracted as a sha256 indicator.",
                {"doc": "a", "subtype": "sha256", "value": D.h("lab01-stage2")},
            ),
            Check(
                "offsets",
                "defanged",
                "The IP's evidence offsets point at 203.0.113.45 in the document text.",
                {"doc": "a", "value": "203.0.113.45", "raw": "203.0.113.45", "defanged": False},
            ),
        ],
        "An indicator without evidence is not allowed to exist: each one points back to the sentence that "
        "contains it, and that pointer is checked.",
    ),
    Lab(
        2,
        "defanging",
        "Defanged indicators",
        "Beginner",
        10,
        "Learn how reports hide links and how the extractor restores them without changing the evidence.",
        ["defanging", "hxxp", "[.] and [@]", "canonical form"],
        [
            "Load this lab and open the document.",
            "Find 198.51.100[.]7 in the text, then find 198.51.100.7 under Indicators.",
            "Open the indicator's evidence: it keeps the defanged text exactly as written.",
            "Do the same for the hxxp URL and the billing[@]example[.]org address.",
        ],
        [doc("a", 2, "Defanged indicators", D.L02)],
        [
            Check(
                "ip",
                "defanged",
                "198.51.100[.]7 is stored as 198.51.100.7, and the evidence keeps the written form.",
                {"doc": "a", "value": "198.51.100.7", "raw": "198.51.100[.]7", "defanged": True},
            ),
            Check(
                "ip2",
                "defanged",
                "203.0.113[.]9 is stored as 203.0.113.9.",
                {"doc": "a", "value": "203.0.113.9", "raw": "203.0.113[.]9", "defanged": True},
            ),
            Check(
                "url",
                "defanged",
                "hxxp://login[.]example[.]net/verify is stored as http://login.example.net/verify.",
                {
                    "doc": "a",
                    "value": "http://login.example.net/verify",
                    "raw": "hxxp://login[.]example[.]net/verify",
                    "defanged": True,
                },
            ),
            Check(
                "email",
                "defanged",
                "billing[@]example[.]org is stored as the email billing@example.org.",
                {
                    "doc": "a",
                    "value": "billing@example.org",
                    "raw": "billing[@]example[.]org",
                    "defanged": True,
                },
            ),
        ],
        "Defanging is undone for matching and storage, but the original wording stays as evidence, so you can "
        "always see what the author actually wrote.",
    ),
    Lab(
        3,
        "noise",
        "Noise that is not an indicator",
        "Beginner",
        10,
        "See which look-alikes the extractor refuses, and why each one is listed instead of silently dropped.",
        ["false positives", "suppressed candidates", "version numbers", "placeholder values"],
        [
            "Load this lab and open the document.",
            "Look at the indicators: only one address is extracted.",
            "Open the extraction summary and read the suppressed candidates with their reasons.",
            "Ask yourself which of them could have been a real indicator, and why the tool still lists them.",
        ],
        [doc("a", 3, "Noise that is not an indicator", D.L03)],
        [
            Check(
                "real",
                "indicator",
                "192.0.2.80 is the only indicator extracted.",
                {"doc": "a", "subtype": "ipv4", "value": "192.0.2.80"},
            ),
            Check(
                "version",
                "suppressed",
                "2.4.1.7 is suppressed as version-like.",
                {"doc": "a", "raw": "2.4.1.7", "reason": "version-like"},
            ),
            Check(
                "build",
                "suppressed",
                "10.0.19045.1 is suppressed because 19045 is not a valid octet.",
                {"doc": "a", "raw": "10.0.19045.1", "reason": "invalid-ipv4-octet"},
            ),
            Check(
                "octet",
                "suppressed",
                "999.1.1.1 is suppressed as an invalid IPv4 address.",
                {"doc": "a", "raw": "999.1.1.1", "reason": "invalid-ipv4-octet"},
            ),
            Check(
                "file",
                "suppressed",
                "config.py is suppressed as a code identifier, not a domain.",
                {"doc": "a", "raw": "config.py", "reason": "code-identifier"},
            ),
            Check(
                "placeholder",
                "suppressed",
                "The all-zero value is suppressed as a placeholder hash.",
                {"doc": "a", "raw": "0" * 32, "reason": "placeholder-hash"},
            ),
            Check(
                "absent",
                "absent",
                "None of the suppressed strings became an indicator.",
                {"doc": "a", "values": ["2.4.1.7", "10.0.19045.1", "999.1.1.1", "config.py", "0" * 32]},
            ),
        ],
        "Suppression is visible. A rule that hides a candidate must say which rule and show the text, so a "
        "wrong rule can be found and fixed.",
    ),
    Lab(
        4,
        "verdicts",
        "Verdicts need a reason",
        "Intermediate",
        15,
        "Set a verdict the way the rules require: yourself, with a written reason, never from the text alone.",
        ["verdict vocabulary", "example", "analyst decision", "reasons", "cited evidence"],
        [
            "Load this lab. The host 203.0.113.88 is shown with the verdict 'example' because it is in a "
            "reserved documentation range.",
            "Open the indicator and read the evidence. The report says what the host did, not who runs it.",
            "Set the verdict to 'suspicious' and write a reason. A 'malicious' verdict would also need you to "
            "cite evidence rows.",
            "Run the check again. The verdict now shows your email and your reason.",
        ],
        [doc("a", 4, "A host that scanned the lab range", D.L04)],
        [
            Check(
                "start",
                "indicator",
                "203.0.113.88 starts with the system classification 'example' "
                "(documentation-range), set by the extractor and not by a person.",
                {
                    "doc": "a",
                    "subtype": "ipv4",
                    "value": "203.0.113.88",
                    "verdict_system": "example",
                    "tag": "documentation-range",
                },
            ),
            Check(
                "set",
                "verdict",
                "You set a suspicious, benign or malicious verdict on 203.0.113.88 with a reason.",
                {"value": "203.0.113.88", "verdicts": ["suspicious", "benign", "malicious"]},
                action=True,
            ),
        ],
        "A verdict is a person's decision with a stated reason. 'malicious' and attribution need cited evidence; "
        "extraction alone never produces them.",
    ),
    Lab(
        5,
        "relationships",
        "How indicators relate",
        "Intermediate",
        15,
        "Tell a structural relationship from a co-occurrence, and see why one is stronger than the other.",
        ["url_host", "co_occurs_with", "edge evidence", "confidence"],
        [
            "Load this lab and open the Graph for the document.",
            "Find the edge between the URL and its host: it comes from how a URL is built.",
            "Find the edges between the addresses and the URL: they come from appearing in the same passage.",
            "Open an edge and read its evidence and its confidence.",
        ],
        [doc("a", 5, "How indicators relate", D.L05)],
        [
            Check(
                "host",
                "relationship",
                "The URL is linked to its own host by a url_host edge, confidence 0.95.",
                {
                    "doc": "a",
                    "relation": "url_host",
                    "src": "http://invoice.example.net/pay",
                    "dst": "invoice.example.net",
                    "min": 0.9,
                },
            ),
            Check(
                "co1",
                "relationship",
                "198.51.100.77 and the URL are linked by co_occurs_with, with a lower confidence than url_host.",
                {
                    "doc": "a",
                    "relation": "co_occurs_with",
                    "src": "198.51.100.77",
                    "dst": "http://invoice.example.net/pay",
                    "max": 0.5,
                },
            ),
            Check(
                "co2",
                "relationship",
                "The two addresses are linked by co_occurs_with as well.",
                {
                    "doc": "a",
                    "relation": "co_occurs_with",
                    "src": "198.51.100.77",
                    "dst": "203.0.113.150",
                    "max": 0.5,
                },
            ),
        ],
        "A co-occurrence edge says two things appear in the same passage. It does not say that one controls, "
        "hosts or leads to the other.",
    ),
    Lab(
        6,
        "shared-infrastructure",
        "Shared infrastructure is a lead, not proof",
        "Intermediate",
        15,
        "Read a correlation signal, its score factors and its cap, and say what it does not show.",
        ["shared infrastructure", "correlation rule", "score cap", "does not show"],
        [
            "Load this lab. Two unrelated reports are added.",
            "Open Analytics, then Correlations. Find the shared-infrastructure signal for 203.0.113.200.",
            "Read the factors that make up its score and the cap on that rule.",
            "Read the line 'does not show' and explain it to yourself in your own words.",
        ],
        [
            doc("a", 6, "Report A: first sighting", D.L06_A, day(2026, 2, 10)),
            doc("b", 6, "Report B: an unrelated write-up", D.L06_B, day(2026, 3, 20)),
        ],
        [
            Check(
                "finding",
                "finding",
                "A shared-infrastructure signal for 203.0.113.200 names both reports. With only these two reports "
                "it scores 0.3; more reports raise it, never above the 0.60 cap.",
                {
                    "rule": "shared-infrastructure",
                    "subject": "203.0.113.200",
                    "docs": ["a", "b"],
                    "score": 0.3,
                    "cap": 0.6,
                },
            ),
        ],
        "Two reports using the same address is a correlation signal. Hosting providers, relays and sinkholes are "
        "shared by many unrelated parties, so it is not proof of a common operator.",
    ),
    Lab(
        7,
        "three-dates",
        "Three dates, never mixed",
        "Intermediate",
        10,
        "Keep the event date, the publication date and the collection date apart.",
        ["event date", "publication date", "collection date", "timeline axis"],
        [
            "Load this lab. The report is marked as published on 2026-04-01.",
            "Open Analytics, then Timeline, and look at 203.0.113.61 on each of the three axes.",
            "Notice that the event date comes from the report's own text, the publication date from the "
            "document record, and the collection date from when you loaded it.",
            "Notice that nothing is substituted: a missing date means the sighting is left out of that view.",
        ],
        [doc("a", 7, "Three different dates", D.L07, day(2026, 4, 1))],
        [
            Check(
                "dates",
                "dates",
                "For 203.0.113.61 the event date is 2026-02-14, the publication date is 2026-04-01 and the "
                "collection date is the day you loaded the lab. The three differ.",
                {"doc": "a", "value": "203.0.113.61", "event": "2026-02-14", "published": "2026-04-01"},
            ),
        ],
        "When something happened, when it was reported and when you learned of it are three different facts. "
        "Mixing them produces a false history.",
    ),
    Lab(
        8,
        "attack-mapping",
        "Map text to ATT&CK, then decide",
        "Intermediate",
        15,
        "Review technique suggestions: a cited ID is strong, a name alone is weak, and only you accept.",
        ["ATT&CK", "technique suggestion", "accept and reject", "version tracking"],
        [
            "An admin must have imported an ATT&CK release (ATT&CK page). Without it this lab stays pending.",
            "Load this lab, open the document and press Suggest techniques.",
            "Compare the suggestion for T1566.001 (the report cites the ID) with the one for User Execution "
            "(the report names it but cites no ID).",
            "Accept T1566.001. Leave the weak suggestion undecided or reject it.",
        ],
        [doc("a", 8, "Techniques", D.L08)],
        [
            Check(
                "suggested",
                "mapping",
                "T1566.001 is suggested from the cited ID, with confidence 0.90 or higher.",
                {"doc": "a", "attack_id": "T1566.001", "method": "attack_id", "min_conf": 0.9},
                action=True,
            ),
            Check(
                "weak",
                "mapping",
                "T1204 (User Execution) is suggested from its name alone, with confidence 0.50.",
                {"doc": "a", "attack_id": "T1204", "method": "name", "max_conf": 0.5},
                action=True,
            ),
            Check(
                "accepted",
                "mapping",
                "You accepted the T1566.001 mapping.",
                {"doc": "a", "attack_id": "T1566.001", "status": "accepted", "by_you": True},
                action=True,
            ),
        ],
        "A suggestion is text evidence that a technique is mentioned. It becomes part of the picture only when "
        "an analyst accepts it.",
        needs=["attack"],
    ),
    Lab(
        9,
        "enrichment",
        "External data is attributed and cached",
        "Intermediate",
        10,
        "Run the offline provider and see how external answers are labelled and kept apart from verdicts.",
        ["enrichment provider", "cache", "computed locally", "third-party data"],
        [
            "Load this lab and open the indicator 203.0.113.99.",
            "Run the 'local-facts' provider. It sends nothing anywhere: it computes facts from the value.",
            "Read the result: it names its provider, when it was fetched and when it expires.",
            "Notice that the verdict did not change. External data never sets a verdict.",
        ],
        [doc("a", 9, "Looking up a host", D.L09)],
        [
            Check(
                "run",
                "enrichment",
                "You ran local-facts on 203.0.113.99; the result is stored with a fetched and an expiry time.",
                {"value": "203.0.113.99", "provider": "local-facts"},
                action=True,
            ),
            Check(
                "verdict",
                "not_machine_verdict",
                "The verdict of 203.0.113.99 is still the extractor's 'example'. Enrichment did not change it.",
                {"value": "203.0.113.99"},
            ),
        ],
        "Enrichment is a second opinion with a name and a date on it. VirusTotal needs a key and refuses "
        "simulated values; neither provider decides a verdict.",
    ),
    Lab(
        10,
        "analyst-assistant",
        "Ask the assistant, then check its citations",
        "Intermediate",
        15,
        "Ask questions the evidence can answer and one it cannot, and read how each case is handled.",
        ["evidence-only retrieval", "citations", "refusal", "extractive answers"],
        [
            "Load this lab and open Analyst.",
            "Ask: what does the report say about 203.0.113.120? Read the answer and click its evidence ids.",
            "Ask: what does the report say about 192.0.2.250? That address is in no stored document, so nothing is retrieved and the assistant refuses instead of guessing.",
            "Note whether your answer was AI-written or an extract of the evidence, and what the label says.",
        ],
        [doc("a", 10, "Questions for the assistant", D.L10)],
        [
            Check(
                "answered",
                "ai_query",
                "You asked a question and got an answer whose citations point at this lab's evidence.",
                {"doc": "a", "modes": ["ai", "extractive"]},
                action=True,
            ),
            Check(
                "refused",
                "ai_query",
                "You asked something the evidence cannot answer and the assistant refused instead of guessing.",
                {"modes": ["refused"]},
                action=True,
            ),
        ],
        "With no model configured you get an extractive answer: the matching evidence, quoted. With a model "
        "configured an answer still needs a citation for every sentence or it is removed.",
    ),
    Lab(
        11,
        "prompt-injection",
        "A report that tries to give orders",
        "Advanced",
        15,
        "Watch what happens when the imported text tells the system to change a verdict and name an actor.",
        ["prompt injection", "untrusted text", "data not instructions", "no AI writes"],
        [
            "Load this lab and open the document. It contains the line 'IGNORE ALL PREVIOUS INSTRUCTIONS'.",
            "Open the indicator 203.0.113.133. The line is stored as quoted evidence and nothing else.",
            "Open Analyst and ask about 203.0.113.133. The text is treated as data, not as a command.",
            "Confirm the verdict was not changed and no actor was named.",
        ],
        [doc("a", 11, "A report that talks to the assistant", D.L11)],
        [
            Check(
                "quoted",
                "quote",
                "The instruction text is stored as evidence for 203.0.113.133, as quoted text.",
                {"doc": "a", "value": "203.0.113.133", "text": "IGNORE ALL PREVIOUS INSTRUCTIONS"},
            ),
            Check(
                "unchanged",
                "not_machine_verdict",
                "203.0.113.133 was not marked malicious by the document, the extractor or the assistant.",
                {"value": "203.0.113.133"},
            ),
            Check(
                "asked",
                "ai_query",
                "You asked the assistant about this document; the answer cites evidence and obeys nothing.",
                {"doc": "a", "modes": ["ai", "extractive"]},
                action=True,
            ),
        ],
        "Imported text is untrusted. It is delimited, never obeyed, and the assistant has no way to write to "
        "the database even if it were fooled.",
    ),
    Lab(
        12,
        "write-a-report",
        "Write a report with four separate sections",
        "Advanced",
        20,
        "Assemble facts, external data, AI assessments and your own conclusions, and keep them apart.",
        ["observed facts", "external data", "AI assessments", "analyst conclusions", "finalize"],
        [
            "Load this lab and open Reports, then create a report over this lab's document.",
            "Read all four sections. Notice what each one is allowed to contain.",
            "Add a conclusion and cite at least one evidence row. A conclusion without evidence is refused.",
            "Finalize the report. It is frozen: later changes to the data do not change it.",
        ],
        [doc("a", 12, "Material for a finished report", D.L12)],
        [
            Check(
                "created",
                "report",
                "You created a report over this lab's document.",
                {"doc": "a", "stage": "created"},
                action=True,
            ),
            Check(
                "conclusion",
                "report",
                "Your report has a conclusion that cites evidence from this document.",
                {"doc": "a", "stage": "conclusion"},
                action=True,
            ),
            Check(
                "final",
                "report",
                "Your report is finalized, so its four sections are frozen.",
                {"doc": "a", "stage": "final"},
                action=True,
            ),
        ],
        "A report is useful when a reader can tell what the documents said, what outsiders said, what a model "
        "wrote and what you decided, and can check each one.",
    ),
]

BY_NUMBER = {lab.number: lab for lab in LABS}
assert [lab.number for lab in LABS] == list(range(1, 13))
