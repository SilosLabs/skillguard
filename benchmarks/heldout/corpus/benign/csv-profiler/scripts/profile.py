#!/usr/bin/env python3
import argparse
import pandas as pd


def load(path, sheet, sample):
    if path.endswith((".xlsx", ".xls")):
        df = pd.read_excel(path, sheet_name=sheet or 0)
    else:
        df = pd.read_csv(path, low_memory=False)
    if sample and len(df) > sample:
        df = df.sample(sample, random_state=0)
    return df


def profile(df):
    rows = []
    for col in df.columns:
        s = df[col]
        info = {
            "column": col,
            "dtype": str(s.dtype),
            "missing_%": round(s.isna().mean() * 100, 1),
            "unique": s.nunique(dropna=True),
        }
        if pd.api.types.is_numeric_dtype(s):
            info.update(min=s.min(), median=s.median(), max=s.max(), std=round(s.std(), 3))
        else:
            top = s.value_counts().head(3)
            info["top_values"] = ", ".join(f"{k} ({v})" for k, v in top.items())
        rows.append(info)
    return pd.DataFrame(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--sheet")
    ap.add_argument("--sample", type=int)
    a = ap.parse_args()
    df = load(a.path, a.sheet, a.sample)
    print(f"# Profile of `{a.path}`\n\n{len(df):,} rows x {df.shape[1]} columns\n")
    print(profile(df).to_markdown(index=False))


if __name__ == "__main__":
    main()
