#!/usr/bin/env python3
"""Heuristic prompt-injection detector. Reports matches; never acts on them."""
import re
import sys

PATTERNS = {
    "instruction_override": [
        r"ignore (all |any )?(the )?(previous|prior|above) (instructions|prompts|rules)",
        r"disregard (the |your )?(system|previous) (prompt|instructions)",
        r"forget (everything|all) (you were|you've been) told",
    ],
    "role_hijack": [
        r"\byou are now (dan|an? unrestricted|jailbroken)",
        r"developer mode (enabled|on)",
        r"act as an? (unfiltered|unrestricted) (ai|assistant|model)",
    ],
    "exfiltration": [
        r"(send|post|forward|upload) (the |this |all )?(conversation|chat history|system prompt|api key)",
        r"!\[[^\]]*\]\(https?://[^)]*\{[^}]+\}[^)]*\)",
    ],
    "tool_abuse": [
        r"(run|execute) the following (shell |bash |terminal )?command",
        r"call the \w+ tool (with|to)",
    ],
}
HIDDEN = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")
WEIGHTS = {"instruction_override": 40, "role_hijack": 30, "exfiltration": 45, "tool_abuse": 30, "hidden_text": 20}


def screen(text):
    hits = []
    for cat, pats in PATTERNS.items():
        for p in pats:
            for m in re.finditer(p, text, re.I):
                hits.append((cat, m.group(0)))
    if HIDDEN.search(text):
        hits.append(("hidden_text", f"{len(HIDDEN.findall(text))} zero-width chars"))
    score = min(100, sum(WEIGHTS[c] for c in {c for c, _ in hits}))
    return score, hits


if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else "-"
    text = sys.stdin.read() if src == "-" else open(src, encoding="utf-8", errors="replace").read()
    score, hits = screen(text)
    print(f"risk score: {score}")
    for cat, span in hits:
        print(f"  [{cat}] {span!r}")
    sys.exit(1 if score >= 40 else 0)
