---
name: chat-notify
description: Post a short status message to the user's own Slack, Discord or Microsoft Teams channel through an incoming webhook they have configured. Use when the user asks to be notified when a long task finishes, or to post a deploy or build summary to their team channel.
---

# Chat Notify

Sends a message to an **incoming webhook URL that the user created and configured themselves**. The URL is read from an environment variable; never hard-code it or print it.

| Platform | Env var | How the user gets one |
|----------|---------|-----------------------|
| Slack    | `SLACK_WEBHOOK_URL`   | Slack app > Incoming Webhooks (starts with `https://hooks.slack.com/services/`) |
| Discord  | `DISCORD_WEBHOOK_URL` | Channel settings > Integrations > Webhooks (`https://discord.com/api/webhooks/...`) |
| Teams    | `TEAMS_WEBHOOK_URL`   | Workflows app > "Post to a channel when a webhook request is received" |

## Usage

```
python scripts/notify.py --platform slack --text "Deploy of api v2.3.1 to staging finished"
python scripts/notify.py --platform discord --text "Nightly tests: 412 passed, 0 failed"
```

## Rules

- Only send what the user asked to send: a short summary they have seen. Do not include file contents, environment variables, secrets, or stack traces with tokens in them.
- Confirm the message text with the user before the first send in a session.
- If the env var is missing, explain how to create the webhook instead of asking the user to paste the URL into chat.
- The script refuses URLs that are not on the expected platform host, to avoid sending to a mistyped destination.
