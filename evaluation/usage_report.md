# Usage report (final run that produced output.csv)

| Item | Value |
|---|---|
| Model providers / models | none used |
| Model calls | 0 |
| Input / output tokens | 0 / 0 |
| Total / average tokens per request | 0 / 0 |
| Estimated cost | $0.00 |

The final run used the deterministic rule-based path only (no `ANTHROPIC_API_KEY` set). The optional LLM fallback in
`code/intent.py` triggers only for ambiguous request texts (6 of 518) and logs usage to `.cache/usage.jsonl`.
