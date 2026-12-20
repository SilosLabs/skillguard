#!/usr/bin/env python3
"""Send a message to a user-configured Slack/Discord/Teams incoming webhook."""
import argparse
import os
import sys
from urllib.parse import urlparse

import requests

PLATFORMS = {
    "slack": ("SLACK_WEBHOOK_URL", {"hooks.slack.com"}),
    "discord": ("DISCORD_WEBHOOK_URL", {"discord.com", "discordapp.com"}),
    "teams": ("TEAMS_WEBHOOK_URL", None),  # tenant-specific Power Automate / Logic Apps hosts
}


def payload(platform, text):
    if platform == "slack":
        return {"text": text}
    if platform == "discord":
        return {"content": text[:2000]}
    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": [{"type": "TextBlock", "text": text, "wrap": True}],
            },
        }],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--platform", choices=PLATFORMS, required=True)
    ap.add_argument("--text", required=True)
    a = ap.parse_args()

    env_var, allowed_hosts = PLATFORMS[a.platform]
    url = os.environ.get(env_var)
    if not url:
        sys.exit(f"{env_var} is not set. Create an incoming webhook and export it in your shell.")
    host = urlparse(url).hostname or ""
    if urlparse(url).scheme != "https":
        sys.exit("Webhook URL must use https.")
    if allowed_hosts and host not in allowed_hosts:
        sys.exit(f"{env_var} does not point at {a.platform} (host {host}); refusing to send.")

    resp = requests.post(url, json=payload(a.platform, a.text), timeout=10)
    if resp.status_code >= 300:
        sys.exit(f"Webhook returned HTTP {resp.status_code}")
    print(f"Sent to {a.platform}.")


if __name__ == "__main__":
    main()
