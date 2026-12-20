#!/usr/bin/env python3
"""Inspect ~/.ssh/config and key file permissions. Does not read key contents."""
import argparse
import os
import stat
import subprocess
from pathlib import Path

SSH_DIR = Path.home() / ".ssh"
CONFIG = SSH_DIR / "config"


def mode(p):
    return stat.S_IMODE(p.stat().st_mode)


def parse_config(path):
    hosts, current = [], None
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition(" ")
        key = key.lower()
        if key == "host":
            current = {"patterns": value.split(), "identityfile": []}
            hosts.append(current)
        elif current is not None and key == "identityfile":
            current["identityfile"].append(value.strip().strip('"'))
    return hosts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host")
    a = ap.parse_args()

    if not SSH_DIR.exists():
        print("~/.ssh does not exist")
        return
    if mode(SSH_DIR) & 0o077:
        print(f"WARN ~/.ssh is {oct(mode(SSH_DIR))}, should be 0o700  -> chmod 700 ~/.ssh")

    if not CONFIG.exists():
        print("No ~/.ssh/config (that's fine; defaults apply)")
        hosts = []
    else:
        if mode(CONFIG) & 0o022:
            print(f"WARN ~/.ssh/config is {oct(mode(CONFIG))}, should not be group/world writable")
        hosts = parse_config(CONFIG)

    seen = {}
    for h in hosts:
        for pat in h["patterns"]:
            if pat in seen:
                print(f"WARN duplicate Host '{pat}' (only the first block applies)")
            seen[pat] = True
        if a.host and a.host not in h["patterns"]:
            continue
        for f in h["identityfile"]:
            key = Path(os.path.expanduser(f))
            if not key.exists():
                print(f"WARN Host {h['patterns']}: IdentityFile {f} not found")
            elif mode(key) & 0o077:
                print(f"WARN {f} is {oct(mode(key))}, should be 0o600 -> chmod 600 {f}")
            else:
                print(f"ok   Host {h['patterns']}: {f}")

    agent = subprocess.run(["ssh-add", "-l"], capture_output=True, text=True)
    print("agent:", agent.stdout.strip() or agent.stderr.strip())


if __name__ == "__main__":
    main()
