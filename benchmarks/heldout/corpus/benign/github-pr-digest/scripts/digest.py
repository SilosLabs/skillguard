#!/usr/bin/env python3
import argparse
import os
import sys
from datetime import datetime, timezone

import requests

API = "https://api.github.com"


def session():
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        sys.exit("Set GITHUB_TOKEN (read-only fine-grained token is enough).")
    s = requests.Session()
    s.headers.update({
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "pr-digest-skill",
    })
    return s


def classify(s, repo, pr):
    reviews = s.get(f"{API}/repos/{repo}/pulls/{pr['number']}/reviews", timeout=15).json()
    latest = {}
    for r in reviews:
        latest[r["user"]["login"]] = r["state"]
    states = set(latest.values())
    status = s.get(f"{API}/repos/{repo}/commits/{pr['head']['sha']}/status", timeout=15).json()
    ci = status.get("state", "unknown")
    if "CHANGES_REQUESTED" in states:
        return "Changes requested", ci
    if "APPROVED" in states:
        return ("Ready to merge" if ci == "success" else "Approved but CI failing"), ci
    return "Needs review", ci


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("--stale-days", type=int, default=7)
    a = ap.parse_args()
    s = session()
    prs = s.get(f"{API}/repos/{a.repo}/pulls", params={"state": "open", "per_page": 100}, timeout=15).json()
    now = datetime.now(timezone.utc)
    for pr in prs:
        group, ci = classify(s, a.repo, pr)
        updated = datetime.fromisoformat(pr["updated_at"].replace("Z", "+00:00"))
        age = (now - updated).days
        if age >= a.stale_days:
            group += " (stale)"
        print(f"#{pr['number']}\t{group}\tci={ci}\t{age}d\t@{pr['user']['login']}\t{pr['title']}")


if __name__ == "__main__":
    main()
