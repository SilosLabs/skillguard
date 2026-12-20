---
name: image-resizer
description: Batch resize, convert and compress images (JPEG, PNG, WebP) for the web. Use when the user wants thumbnails, smaller file sizes, or format conversion for a folder of images.
---

# Image Resizer

Requires Pillow: `pip install -r requirements.txt`.

```
python scripts/resize.py ./photos --out ./photos-web --max-width 1600 --format webp --quality 80
```

Options:
- `--max-width` / `--max-height`: fit within these bounds, preserving aspect ratio. Images smaller than the bounds are not upscaled.
- `--format`: `jpeg`, `png`, `webp`, or `keep`.
- `--quality`: 1-95 for lossy formats.
- `--strip-metadata`: drop EXIF (recommended before publishing photos, since EXIF can contain GPS location).

Never overwrite originals; always write to a separate output directory. Report the total size before and after.
