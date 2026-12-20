---
name: pdf-text-extract
description: Extract text, page ranges and basic metadata from PDF files, and summarize or search them. Use when the user provides a PDF and asks what it says or wants to pull out specific sections.
---

# PDF Text Extract

Install: `pip install "pypdf>=5.1"`.

```
python scripts/extract.py report.pdf                 # all pages to stdout
python scripts/extract.py report.pdf --pages 3-7     # a range
python scripts/extract.py report.pdf --meta          # title, author, page count
python scripts/extract.py report.pdf --grep "revenue"
```

Guidance:
- Scanned PDFs have no text layer; if extraction returns almost nothing, tell the user OCR is needed (e.g. `ocrmypdf`) rather than guessing the content.
- Preserve page numbers when quoting so the user can verify.
- For long documents, extract first, then summarize section by section.
