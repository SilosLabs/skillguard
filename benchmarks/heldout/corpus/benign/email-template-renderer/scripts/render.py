#!/usr/bin/env python3
import argparse
import html
import json
import re
from pathlib import Path

from jinja2 import FileSystemLoader, StrictUndefined
from jinja2.sandbox import SandboxedEnvironment


def to_text(rendered_html: str) -> str:
    text = re.sub(r"<(br|/p|/h\d|/li)\s*/?>", "\n", rendered_html, flags=re.I)
    text = re.sub(r'<a [^>]*href="([^"]+)"[^>]*>(.*?)</a>', r"\2 (\1)", text, flags=re.I | re.S)
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\n{3,}", "\n\n", html.unescape(text)).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("template")
    ap.add_argument("--data", required=True)
    ap.add_argument("--out")
    ap.add_argument("--text", action="store_true")
    a = ap.parse_args()

    tpl_path = Path(a.template)
    env = SandboxedEnvironment(
        loader=FileSystemLoader(tpl_path.parent),
        autoescape=True,
        undefined=StrictUndefined,
    )
    context = json.loads(Path(a.data).read_text())
    rendered = env.get_template(tpl_path.name).render(**context)
    output = to_text(rendered) if a.text else rendered
    if a.out:
        Path(a.out).write_text(output)
        print(f"wrote {a.out}")
    else:
        print(output)


if __name__ == "__main__":
    main()
