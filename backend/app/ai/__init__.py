"""The AI analyst: answers questions from the evidence stored in this application's own database.

Design rules (see docs/ASSUMPTIONS.md, "Added in Phase 5"):
  * Retrieval is deterministic and uses only this database. Nothing is looked up on the web.
  * The model, when one is configured, only sees retrieved evidence, wrapped as untrusted data.
  * Its output is validated by code: every claim needs a citation to a retrieved evidence ID, and sentences
    that cite nothing, cite unknown IDs, or introduce indicators absent from the evidence are removed.
  * With no model configured (or when the analyst opts out) the answer is the retrieved evidence itself.
  * Every answer says whether an AI model wrote it. The AI never sets a verdict or makes attribution.
"""

PROMPT_VERSION = "1"
