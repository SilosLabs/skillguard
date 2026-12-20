---
name: image-data-uri
description: Convert small images and icons to base64 data URIs for inlining in HTML, CSS, SVG, Markdown or email templates, and decode data URIs back to files. Use when the user wants to embed an image without a separate request, or has a data URI they need to turn into a file.
---

# Image Data URI

```
python scripts/datauri.py encode assets/logo.png          # prints data:image/png;base64,...
python scripts/datauri.py encode icon.svg --css .logo      # prints a CSS rule
python scripts/datauri.py decode "data:image/png;base64,iVBOR..." -o out.png
```

Guidance:
- Inline only small assets (< ~10 KB). Base64 adds ~33% size and defeats caching; larger images should stay as files.
- SVGs are often smaller as URL-encoded text (`data:image/svg+xml,...`) than base64; the script picks the smaller one for SVG.
- Many email clients (notably Gmail) block data-URI images; for email, recommend CID attachments or hosted images.
- When decoding, the script checks the MIME type against the file's magic bytes and refuses non-image payloads.
