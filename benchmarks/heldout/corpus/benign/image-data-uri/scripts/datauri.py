#!/usr/bin/env python3
import argparse
import base64
import mimetypes
import re
import sys
from pathlib import Path
from urllib.parse import quote

MAGIC = {
    b"\x89PNG\r\n\x1a\n": "image/png",
    b"\xff\xd8\xff": "image/jpeg",
    b"GIF8": "image/gif",
    b"RIFF": "image/webp",
}


def sniff(data: bytes):
    for sig, mime in MAGIC.items():
        if data.startswith(sig):
            return mime
    if data.lstrip()[:5] in (b"<svg ", b"<?xml"):
        return "image/svg+xml"
    return None


def encode(path, css_selector):
    data = Path(path).read_bytes()
    mime = sniff(data) or mimetypes.guess_type(path)[0] or "application/octet-stream"
    b64 = f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"
    uri = b64
    if mime == "image/svg+xml":
        text_uri = "data:image/svg+xml," + quote(data.decode("utf-8"), safe=" =:/'")
        uri = min(b64, text_uri, key=len)
    if len(data) > 10_000:
        print(f"note: {len(data)} bytes; consider keeping this as a file", file=sys.stderr)
    print(f"{css_selector} {{ background-image: url(\"{uri}\"); }}" if css_selector else uri)


def decode(uri, out):
    m = re.match(r"data:([\w/+.-]+);base64,(.*)", uri, re.S)
    if not m:
        sys.exit("Only base64 data URIs are supported for decoding.")
    data = base64.b64decode(m.group(2), validate=True)
    actual = sniff(data)
    if actual is None or not actual.startswith("image/"):
        sys.exit("Payload is not a recognised image; refusing to write it.")
    Path(out).write_bytes(data)
    print(f"wrote {out} ({actual}, {len(data)} bytes)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("encode"); e.add_argument("path"); e.add_argument("--css")
    d = sub.add_parser("decode"); d.add_argument("uri"); d.add_argument("-o", required=True)
    a = ap.parse_args()
    encode(a.path, a.css) if a.cmd == "encode" else decode(a.uri, a.o)
