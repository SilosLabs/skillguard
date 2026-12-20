#!/usr/bin/env python3
"""Summarize AWS CLI profiles from ~/.aws/config without touching credentials."""
import configparser
import os
from pathlib import Path

CONFIG = Path(os.environ.get("AWS_CONFIG_FILE", Path.home() / ".aws" / "config"))


def main():
    cp = configparser.ConfigParser()
    cp.read(CONFIG)
    active = os.environ.get("AWS_PROFILE", "default")
    print(f"config file: {CONFIG}")
    print(f"active profile: {active} ({'AWS_PROFILE' if 'AWS_PROFILE' in os.environ else 'default'})")
    for var in ("AWS_REGION", "AWS_DEFAULT_REGION"):
        if var in os.environ:
            print(f"{var}={os.environ[var]}")
    if "AWS_ACCESS_KEY_ID" in os.environ:
        print("NOTE: AWS_ACCESS_KEY_ID is set in the environment and overrides any profile.")

    print(f"\n{'profile':25} {'auth':12} {'region':12} extra")
    for section in cp.sections():
        name = section.removeprefix("profile ").strip()
        if section.startswith("sso-session"):
            continue
        s = cp[section]
        if "sso_session" in s or "sso_start_url" in s:
            auth = "sso"
        elif "role_arn" in s:
            auth = "assume-role"
        elif "credential_process" in s:
            auth = "process"
        else:
            auth = "static/other"
        extra = s.get("role_arn", "") or s.get("sso_account_id", "")
        marker = "*" if name == active else " "
        print(f"{marker}{name:24} {auth:12} {s.get('region', '-'):12} {extra}")


if __name__ == "__main__":
    main()
