---
name: markdown-toc
description: Generate or refresh a table of contents for a Markdown file based on its headings. Use when the user asks to add, update, or fix a TOC in a README or docs page.
---

# Markdown TOC

Insert or update a table of contents between `<!-- toc -->` and `<!-- tocstop -->` markers.

## Steps

1. Ask which file to update if it is not obvious (usually `README.md`).
2. Run `python scripts/toc.py <file>` to print the generated TOC.
3. If the file already contains the markers, run `python scripts/toc.py <file> --write` to replace the block in place.
4. If there are no markers, insert `<!-- toc -->` / `<!-- tocstop -->` just below the first H1 and run with `--write`.
5. Show the user the diff.

## Notes

- Headings inside fenced code blocks are ignored.
- Use `--max-depth 3` to limit nesting (default is 3).
- Anchors follow GitHub's slug rules (lowercase, spaces to hyphens, punctuation removed, duplicates suffixed `-1`, `-2`).
