#!/usr/bin/env python3
import argparse
import fnmatch
from pathlib import Path

import boto3

DEFAULT_EXCLUDES = [".git/*", "node_modules/*", ".venv/*", "__pycache__/*", ".env", "*.pem", "*.key"]


def iter_files(root, excludes):
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(p.name, pat) or
               any(fnmatch.fnmatch(part + "/*", pat) for part in rel.split("/")[:-1])
               for pat in excludes):
            continue
        yield p, rel


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("source")
    ap.add_argument("dest", help="s3://bucket/prefix")
    ap.add_argument("--profile")
    ap.add_argument("--endpoint-url")
    ap.add_argument("--sse", choices=["AES256", "aws:kms"])
    ap.add_argument("--exclude", action="append", default=[])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    if not a.dest.startswith("s3://"):
        raise SystemExit("dest must look like s3://bucket/prefix")
    bucket, _, prefix = a.dest[5:].partition("/")
    root = Path(a.source).resolve()
    files = list(iter_files(root, DEFAULT_EXCLUDES + a.exclude))
    total = sum(p.stat().st_size for p, _ in files)
    print(f"{len(files)} files, {total / 1e6:.1f} MB -> s3://{bucket}/{prefix}")

    if a.dry_run:
        for _, rel in files:
            print(f"  would upload {rel}")
        return

    s3 = boto3.Session(profile_name=a.profile).client("s3", endpoint_url=a.endpoint_url)
    extra = {"ServerSideEncryption": a.sse} if a.sse else {}
    for p, rel in files:
        key = f"{prefix.rstrip('/')}/{rel}" if prefix else rel
        s3.upload_file(str(p), bucket, key, ExtraArgs=extra or None)
        print(f"uploaded {rel}")


if __name__ == "__main__":
    main()
