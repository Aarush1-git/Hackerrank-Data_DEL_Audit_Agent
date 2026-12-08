# Evaluation report

Scored on the 32 public samples (`python3 code/evaluate.py`):

| Metric | Value |
|---|---|
| Case-level status accuracy | 100% (32/32) |
| Exact sequence accuracy | 59.4% (19/32 cases identical) |
| Step precision / recall | 95.3% / 93.8% |
| Field-level accuracy | 87.1% |

## Additional cases (written by us)
Intent-classifier checks (rule path, no LLM): (1) "Please delete my account and all my personal data." -> deletion;
(2) Spanish "Quiero que borren mi cuenta definitivamente." -> deletion; (3) "Send me a copy of my data. Do not delete
anything." -> NOT_APPLICABLE; (4) "Unsubscribe me from marketing emails only." -> NOT_APPLICABLE. All pass.
These are intent-level cases only; no full custom evidence scenarios were built.

## Failures found and improvements
- Evidence captured after `audit_at` was being cited -> now excluded.
- A later primary snapshot wrongly cleared an older replica copy -> replicas now keep their own timeline.
- Sampled bundle listings overrode explicit observations -> they now only fill gaps.
- Screenshots/PDFs were ignored -> OCR extraction added.
- Intent: "not a request to erase" was read as deletion -> negation/information-request cues added.

## Known remaining errors
Identifier-less records (anonymized analytics, 404 accounts) are linked by activity-trail timing; when two
cases share identical timing, the assignment can swap them. Sample cases 1-10 use resource ids with no evidence
trail for some accounts. Audit-record ids that appear only in screenshots may be missed. Results on the 518
evaluation cases cannot be scored locally (no labels).
