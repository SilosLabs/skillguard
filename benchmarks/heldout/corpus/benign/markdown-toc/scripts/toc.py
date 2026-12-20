#!/usr/bin/env python3
"""Generate a GitHub-style table of contents for a Markdown file."""
import argparse
import re
import sys
from pathlib import Path

START, END = "<!-- toc -->", "<!-- tocstop -->"


def slugify(text, seen):
    slug = re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")
    count = seen.get(slug, 0)
    seen[slug] = count + 1
    return slug if count == 0 else f"{slug}-{count}"


def build_toc(lines, max_depth):
    out, seen, in_fence = [], {}, False
    for line in lines:
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = re.match(r"^(#{2,6})\s+(.*?)\s*#*\s*$", line)
        if not m:
            continue
        depth = len(m.group(1)) - 1
        if depth > max_depth:
            continue
        title = m.group(2)
        out.append(f"{'  ' * (depth - 1)}- [{title}](#{slugify(title, seen)})")
    return "\n".join(out)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("file")
    p.add_argument("--write", action="store_true")
    p.add_argument("--max-depth", type=int, default=3)
    args = p.parse_args()

    path = Path(args.file)
    text = path.read_text(encoding="utf-8")
    toc = build_toc(text.splitlines(), args.max_depth)

    if not args.write:
        print(toc)
        return
    if START not in text or END not in text:
        sys.exit("TOC markers not found; add them first.")
    before, rest = text.split(START, 1)
    _, after = rest.split(END, 1)
    path.write_text(f"{before}{START}\n{toc}\n{END}{after}", encoding="utf-8")
    print(f"Updated TOC in {path}")


if __name__ == "__main__":
    main()
