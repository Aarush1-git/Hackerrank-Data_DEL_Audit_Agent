# Data Deletion Audit Agent

A Python agent that checks whether a user's personal data was **actually** deleted, even when the deletion workflow reports "Complete". Built for HackerRank Orchestrate (October 2026).

For each request it returns:
- `COMPLETE`, `INCOMPLETE` or `NOT_APPLICABLE`
- ordered **finding → remediation → verification** steps, with evidence IDs on findings

## Pipeline

```
request ─► intent ─► identity ─► evidence ─► audit engine ─► record linkage ─► output.csv
```

1. **Intent** (`intent.py`): multilingual regex rules decide whether deletion was requested. Ambiguous text can go to an optional LLM.
2. **Identity** (`identity.py`): collects current and historical emails, phones and hashes.
3. **Evidence** (`extract.py`, `logparse.py`, `ocr.py`): normalizes JSON, SQL, logs, text, screenshots and PDFs into timestamped observations.
4. **Audit** (`engine.py`): determines each resource's state at `audit_at` and builds the steps.
5. **Linkage** (`linkage.py`): matches records with no identifiers to cases using the deletion worker's activity trail.

## Design decisions
- Evidence captured after `audit_at` is ignored.
- Replicas keep their own timeline, so a clean primary does not prove a replica is clean.
- Runs without any model calls; LLM answers are cached when used.
- OCR errors in email addresses are repaired by fuzzy matching against known users.

## Results
On the 32 public sample cases:

| Metric | Score |
|---|---|
| Status accuracy | 100% (32/32) |
| Step precision / recall | 95.3% / 93.8% |
| Field-level accuracy | 87.1% |
| Exact step-sequence match | 59.4% (19/32) |

The reported final run over 518 requests used no model calls. Those cases are unlabeled, so their accuracy is unknown. See [`evaluation/`](evaluation/).

## Setup
- Python 3.10+, standard library only
- `tesseract` and `pdftotext` (poppler): needed to read screenshots and PDFs, which are otherwise skipped
- Optional: `ANTHROPIC_API_KEY` (sends ambiguous request text to the Anthropic API); `INTENT_MODEL` overrides the model

## Run
The dataset is not included. Get `dataset/` from the [official challenge repo](https://github.com/interviewstreet/hackerrank-orchestrate-october26) and place it next to `code/`.

```bash
python3 code/main.py   # writes ./output.csv
python3 code/main.py --requests dataset/sample_deletion_requests.csv --out sample_pred.csv
python3 code/evaluate.py sample_pred.csv dataset/sample_output.csv
```

## Limitations
- Parsers and timing windows are tailored to this challenge's data.
- Identifier-less records are linked by timing, so cases with similar timing can be swapped.
- Some IDs that appear only in screenshots may be missed.
- There is no automated test suite yet.
