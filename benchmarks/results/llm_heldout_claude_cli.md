# LLM layer: claude_cli / default on the heldout set

- Skills: 75; LLM calls: 418 (5.57 per skill), failed: 27
- Tokens: 1196953 in / 329546 out (20353.3 per skill)
- LLM time: 96.68 s per skill (sum of call latencies)
- Cost: 16.564 USD total, 0.221 per skill (reported by provider)
- Findings the LLM disputed (kept, tagged unconfirmed): 90

| Point | Run | Recall | Precision | FP rate | F1 |
|---|---|---|---|---|---|
| block | static | 0.550 | 0.880 | 0.086 | 0.677 |
| block | with_llm | 0.975 | 0.765 | 0.343 | 0.857 |
| review | static | 0.750 | 0.811 | 0.200 | 0.779 |
| review | with_llm | 1.000 | 0.678 | 0.543 | 0.808 |

| Point | Newly caught | Newly missed | New false alarms | Cleared false alarms |
|---|---|---|---|---|
| block | 17 | 0 | 9 | 0 |
| review | 10 | 0 | 12 | 0 |
