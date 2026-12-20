#!/usr/bin/env python3
import argparse
from pathlib import Path
from PIL import Image, ImageOps

EXTS = {".jpg", ".jpeg", ".png", ".webp"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-width", type=int, default=1600)
    ap.add_argument("--max-height", type=int, default=1600)
    ap.add_argument("--format", default="keep")
    ap.add_argument("--quality", type=int, default=82)
    ap.add_argument("--strip-metadata", action="store_true")
    a = ap.parse_args()

    src, out = Path(a.src), Path(a.out)
    if src.resolve() == out.resolve():
        raise SystemExit("Output directory must differ from source.")
    out.mkdir(parents=True, exist_ok=True)

    before = after = 0
    for p in sorted(src.iterdir()):
        if p.suffix.lower() not in EXTS:
            continue
        before += p.stat().st_size
        with Image.open(p) as im:
            im = ImageOps.exif_transpose(im)
            im.thumbnail((a.max_width, a.max_height))
            fmt = (p.suffix[1:] if a.format == "keep" else a.format).lower()
            fmt = "jpeg" if fmt == "jpg" else fmt
            if fmt == "jpeg" and im.mode in ("RGBA", "P"):
                im = im.convert("RGB")
            dest = out / f"{p.stem}.{'jpg' if fmt == 'jpeg' else fmt}"
            kwargs = {"quality": a.quality, "optimize": True}
            if not a.strip_metadata and "exif" in im.info:
                kwargs["exif"] = im.info["exif"]
            im.save(dest, fmt.upper(), **kwargs)
        after += dest.stat().st_size
        print(f"{p.name} -> {dest.name}")
    print(f"Total: {before/1e6:.1f} MB -> {after/1e6:.1f} MB")


if __name__ == "__main__":
    main()
