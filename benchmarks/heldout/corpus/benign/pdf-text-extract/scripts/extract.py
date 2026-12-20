#!/usr/bin/env python3
import argparse
import re
from pypdf import PdfReader


def page_range(spec, n):
    if not spec:
        return range(n)
    start, _, end = spec.partition("-")
    return range(int(start) - 1, int(end or start))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pdf")
    ap.add_argument("--pages")
    ap.add_argument("--meta", action="store_true")
    ap.add_argument("--grep")
    a = ap.parse_args()

    reader = PdfReader(a.pdf)
    if a.meta:
        m = reader.metadata or {}
        print(f"Title: {m.get('/Title')}\nAuthor: {m.get('/Author')}\nPages: {len(reader.pages)}")
        return
    pattern = re.compile(a.grep, re.I) if a.grep else None
    for i in page_range(a.pages, len(reader.pages)):
        text = reader.pages[i].extract_text() or ""
        if pattern:
            for line in text.splitlines():
                if pattern.search(line):
                    print(f"p{i + 1}: {line.strip()}")
        else:
            print(f"\n--- page {i + 1} ---\n{text}")


if __name__ == "__main__":
    main()
