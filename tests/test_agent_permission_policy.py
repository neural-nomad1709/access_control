"""The repo's agent permission policy keeps an agent on the mediated path.

The mediated MCP path only helps if the agent cannot walk around it: a raw
ssh/plink/mstsc or an `ac connect` from the agent's shell bypasses every gate.
This pins .claude/settings.json to the policy CLAUDE_PRODUCTION_GUARDRAILS.md
§8.2 documents, so the two cannot drift apart silently.
"""

from __future__ import annotations

import json
from pathlib import Path

SETTINGS = Path(__file__).parents[1] / ".claude" / "settings.json"
GUARDRAILS = Path(__file__).parents[1] / "docs" / "CLAUDE_PRODUCTION_GUARDRAILS.md"


def _policy() -> dict:
    return json.loads(SETTINGS.read_text(encoding="utf-8"))["permissions"]


def test_raw_transports_and_connect_are_denied() -> None:
    deny = _policy()["deny"]
    for pattern in ("Bash(ssh*)", "Bash(plink*)", "Bash(mstsc*)",
                    "Bash(uv run ac connect*)"):
        assert pattern in deny, f"§8.2 requires denying {pattern}"


def test_general_shells_and_interactive_ac_commands_are_denied() -> None:
    """The gates only hold if the mediated MCP path is the ONLY door: an agent
    must not open an interactive session, a raw shell, or the unmediated MCP
    pipe and walk around every gate."""
    deny = _policy()["deny"]
    for pattern in (
        "Bash(uv run ac shell*)", "Bash(uv run ac rdp*)", "Bash(uv run ac tunnel*)",
        "Bash(uv run ac mcp*)",       # the UNMEDIATED pipe (bypasses the proxy)
        "Bash(pwsh*)", "Bash(powershell*)", "Bash(python*)",
    ):
        assert pattern in deny, f"a general-shell bypass is open: {pattern}"


def test_the_policy_surface_itself_is_deny_edited() -> None:
    deny = _policy()["deny"]
    for guarded in ("Edit(config/operations.yaml)", "Edit(config/inventory.yaml)",
                    "Edit(src/access_control/safety.py)"):
        assert guarded in deny, (
            "the files that DEFINE policy must not be agent-editable"
        )


def test_the_permission_file_asks_before_it_is_edited() -> None:
    """Asked, not denied: an agent may still update it when the operator agrees."""
    policy = _policy()
    assert "Edit(.claude/settings.json)" in policy["ask"]
    assert "Edit(.claude/settings.json)" not in policy["deny"]


def test_state_changing_commands_ask_first() -> None:
    ask = _policy()["ask"]
    for pattern in ("Bash(uv run ac run*)", "Bash(uv run ac exec*)",
                    "Bash(uv run ac brief run*)"):
        assert pattern in ask


#: `ac` commands for a person only: they open a session, a raw path, or move files.
HUMAN_ONLY = ("connect", "shell", "rdp", "tunnel", "mcp", "upload", "download")

#: `ac` commands that act on a live session: an agent may use them once asked.
ASK_FIRST = ("run", "exec", "brief run", "campaign run", "reload")


def _spellings(command: str) -> list[str]:
    """Every rule one `ac` command needs.

    A rule matches the text of a command. `uv run --project <path> ac` is the
    form used from a task folder, a quoted path puts a quote before the
    subcommand, and `.venv/Scripts/ac` runs without `.exe`. PowerShell is a
    separate tool with rules of its own. It has no bare `ac` rule because `ac`
    there is an alias of Add-Content.
    """
    texts = [f"uv run ac {command}*", f"uv run * ac {command}*", f"*Scripts*ac {command}*"]
    texts += [f"*{exe}{end} {command}*" for exe, end in (
        ("ac.exe", ""), ("ac.exe", '"'), ("ac.exe", "'"), ("ac", '"'), ("ac", "'"))]
    return [f"Bash(ac {command}*)"] + [
        f"{tool}({text})" for tool in ("Bash", "PowerShell") for text in texts]


def test_human_only_commands_are_denied_however_they_are_spelled() -> None:
    policy = _policy()
    for command in HUMAN_ONLY:
        for pattern in _spellings(command):
            assert pattern in policy["deny"], f"an agent can still reach: {pattern}"
            assert pattern not in policy["ask"], f"denied and asked: {pattern}"
    for program in ("ssh", "plink", "mstsc", "pwsh", "powershell", "python", "python3"):
        for tool in ("Bash", "PowerShell"):
            assert f"{tool}({program}*)" in policy["deny"]


def test_commands_that_act_on_a_session_ask_first_however_they_are_spelled() -> None:
    """A personal settings file may allow every `uv run`. An ask rule still wins
    over that allow, but only for a spelling that has one."""
    policy = _policy()
    for command in ASK_FIRST:
        for pattern in _spellings(command):
            assert pattern in policy["ask"], f"an agent is not asked for: {pattern}"
            assert pattern not in policy["deny"], f"denied and asked: {pattern}"


def test_python_started_through_uv_or_the_project_environment_asks_first() -> None:
    """The deny on `python*` only matches a command that starts with that name.
    A script can talk to an open session without going through `ac`."""
    policy = _policy()
    for tool in ("Bash", "PowerShell"):
        for text in ("uv run python*", "uv run * python*", "*Scripts*python*"):
            pattern = f"{tool}({text})"
            assert pattern in policy["ask"], f"an agent is not asked for: {pattern}"
            assert pattern not in policy["deny"], f"denied and asked: {pattern}"


def test_the_guardrails_document_shows_the_same_policy() -> None:
    text = GUARDRAILS.read_text(encoding="utf-8")
    block = text.split("### 8.2", 1)[1].split("```jsonc", 1)[1].split("```", 1)[0]
    assert json.loads(block)["permissions"] == _policy()
