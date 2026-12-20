---
name: csv-profiler
description: Profile a CSV or Excel file and summarize its columns, types, missing values, and distributions. Use when the user shares a dataset and wants a quick overview before analysis.
---

# CSV Profiler

Produce a concise profile of a tabular dataset.

## Workflow

1. Install dependencies if needed: `pip install -r requirements.txt`.
2. Run `python scripts/profile.py path/to/data.csv` (add `--sheet NAME` for `.xlsx`).
3. The script prints a Markdown report with:
   - row and column counts
   - inferred dtype per column
   - percent missing
   - unique counts and top values for categoricals
   - min / median / max / std for numerics
4. Highlight anything notable to the user: columns that are mostly empty, ID-like columns, suspicious outliers, mixed types.
5. Suggest next steps (cleaning, joins, charts) but do not modify the source file.

Large files: pass `--sample 100000` to profile a random sample.
