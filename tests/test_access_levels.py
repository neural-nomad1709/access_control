"""docs/ACCESS_LEVELS.md says what an agent cannot do. These tests try to do it.

An operator sets production access from that page, so a promise the code does not
keep is a defect. The ordinary routes are covered elsewhere (test_exec_scope,
test_local_approvals, test_file_copy, test_agent_permission_policy). This file
attacks the edges, and checks the page's lists against the real commands.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import typer

from access_control import safety
from access_control.cli import app
from access_control.config import load_inventory, load_operations
from access_control.daemon import SessionServer
from access_control.engine import Engine
from access_control.errors import CommandBlocked, PermissionRequired, SessionError
from access_control.gatekeeper import LocalGatekeeper
from access_control.preflight import run_preflight
from access_control.session import Session
from access_control.template import placeholders
from access_control.transport.base import ExecResult

from conftest import FakeSession

ROOT = Path(__file__).parents[1]
PAGE = (ROOT / "docs" / "ACCESS_LEVELS.md").read_text(encoding="utf-8")
POLICY = json.loads((ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))["permissions"]
CATALOG = load_operations(ROOT / "config" / "operations.yaml")

WRITE = r"Set-Content C:\temp\planted.txt y"


@pytest.fixture
def agent_session(tmp_path: Path):
    """An agent's session on a Windows host, with the shipped operations."""
    inventory = tmp_path / "inventory.yaml"
    inventory.write_text(
        "hosts:\n"
        "  win-app01:\n"
        "    kind: windows\n"
        "    host: win-app01.example.net\n"
        "    user: opuser\n"
        "    automation: winrm\n"
        "    tags: [windows]\n"
        "    via: {from: local, hostname: win-app01.example.net, port: 5985, protocol: winrm}\n",
        encoding="utf-8",
    )

    def factory(*operations: str, allow_exec: bool = False) -> FakeSession:
        session = FakeSession(
            load_inventory(inventory), CATALOG, "win-app01", allowed_operations=operations
        )
        session.agent_attached = True
        session.exec_permitted = not operations or allow_exec
        return session

    return factory


def _level_one_example() -> list[str]:
    """The operations the page tells an operator to use for a read-only session."""
    line = PAGE.split("# Level 1", 1)[1].splitlines()[1]
    return re.search(r"--ops (\S+)", line).group(1).split(",")


class TestLevelOneIsReadOnly:
    @pytest.mark.parametrize("operation_id", _level_one_example())
    def test_the_operations_the_page_recommends_have_nothing_to_inject_into(
        self, operation_id: str
    ) -> None:
        """A parameter is put into the script as plain text, so an operation is
        only as read-only as the values an agent may give it."""
        op = CATALOG.get(operation_id)
        assert not op.params and not op.is_gated
        for step in op.steps:
            assert not placeholders(step.run), f"{step.id} takes a value from the caller"
            assert safety.classify(step.run).level == safety.ALLOWED

    @pytest.mark.parametrize("name", ["host", "user", "kind", "newest", "anything"])
    def test_a_made_up_parameter_reaches_nothing(self, agent_session, name: str) -> None:
        session = agent_session("windows-health")
        Engine(session).run_operation("windows-health", {name: f"x; {WRITE}"})
        assert session.commands and not any("Set-Content" in c for c in session.commands)

    @pytest.mark.parametrize("confirmed", [False, True])
    def test_no_other_command_or_operation_runs(self, agent_session, confirmed: bool) -> None:
        session = agent_session("windows-health")
        engine = Engine(session, gatekeeper=LocalGatekeeper())
        with pytest.raises(PermissionRequired):
            engine.run_command("hostname", confirmed=confirmed)
        with pytest.raises(PermissionRequired):
            engine.run_operation("collect-diagnostics", confirmed=confirmed)
        assert session.commands == []

    def test_the_name_given_to_verify_is_never_sent(self, agent_session) -> None:
        """`ac verify` runs without a question, so its one value must be inert."""
        session = agent_session("windows-health")
        run_preflight(session, {"expect_hostname": f"x; {WRITE}"})
        assert session.commands and not any("Set-Content" in c for c in session.commands)

    @pytest.mark.parametrize("path", [
        f"C:\\x.log'; {WRITE}; '", f"C:\\x.log; {WRITE}", f"C:\\x$({WRITE}).log",
        *(f"C:\\x.log{q}; {WRITE}; {q}" for q in "\u2018\u2019\u201a\u201b"),
    ])
    def test_a_log_path_stays_inside_its_quotes(self, agent_session, path: str) -> None:
        session = agent_session("windows-health")
        Engine(session).fetch_log(path)
        for command in session.commands:
            assert "Set-Content" not in _outside_single_quotes(command), command


def _outside_single_quotes(command: str) -> str:
    """What PowerShell would run: it treats curly single quotes as quotes too,
    and a doubled quote inside a string is a literal one."""
    quotes = "'\u2018\u2019\u201a\u201b"
    outside, inside, i = [], False, 0
    while i < len(command):
        if command[i] in quotes:
            if inside and command[i + 1:i + 2] and command[i + 1] in quotes:
                i += 2
                continue
            inside = not inside
        elif not inside:
            outside.append(command[i])
        i += 1
    return "".join(outside)


class TestBlockedAndHeldCommands:
    BLOCKED = "Format-Volume -DriveLetter D"

    @pytest.mark.parametrize("operations", [(), ("windows-health",)])
    def test_an_approval_does_not_unlock_a_blocked_command(
        self, agent_session, operations: tuple[str, ...]
    ) -> None:
        session = agent_session(*operations, allow_exec=True)
        gatekeeper = LocalGatekeeper()
        session.tainted = True  # every command now asks, so this one can be approved
        engine = Engine(session, gatekeeper=gatekeeper)
        with pytest.raises((CommandBlocked, PermissionRequired)):
            engine.run_command(self.BLOCKED)
        for row in gatekeeper.pending_approvals():
            gatekeeper.resolve_approval(row["request_id"], "allow", by="operator")
        with pytest.raises((CommandBlocked, PermissionRequired)):
            engine.run_command(self.BLOCKED, confirmed=True)
        assert session.commands == []

    def test_a_write_that_is_not_on_the_list_runs_unasked_at_level_two(
        self, agent_session
    ) -> None:
        """The page warns that level 2 is not read-only. If this ever starts to
        fail, the warning is out of date."""
        session = agent_session("windows-health", allow_exec=True)
        Engine(session, gatekeeper=LocalGatekeeper()).run_command(WRITE)
        assert session.commands == [WRITE]


class TestTheLevelIsFixed:
    def test_nothing_on_the_session_socket_changes_it_or_approves_work(self) -> None:
        methods = {name[3:] for name in dir(SessionServer) if name.startswith("do_")}
        assert methods == {
            "ping", "status", "preflight", "operations", "reload", "preview",
            "run_operation", "run_command", "fetch_log", "upload", "download",
            "open_tunnel", "close_tunnel", "rdp_launched", "credentials_for", "close",
        }, "a new method: decide what an agent may do with it, then update the page"


class TestHeldAtAHop:
    def test_operations_commands_and_logs_are_refused(self, config_files: Path) -> None:
        session = Session(
            inventory=load_inventory(config_files / "inventory.yaml"),
            catalog=load_operations(config_files / "operations.yaml"),
            host_id="lin01",
            agent_attached=True,
        )
        sent: list[str] = []

        class Hop:
            def exec(self, command: str, **_kwargs: Any) -> ExecResult:
                sent.append(command)
                return ExecResult(node_id="hop", channel="fake", command=command, exit_code=0)

        session.channel = Hop()
        session.require_active = lambda: None
        session.degraded_reason = "the target did not answer"
        engine = Engine(session, gatekeeper=LocalGatekeeper())
        for attempt in (
            lambda: engine.run_command("hostname"),
            lambda: engine.fetch_log("/var/log/syslog"),
            lambda: engine.run_operation("echo-op"),
        ):
            with pytest.raises((SessionError, PermissionRequired)):
                attempt()
        assert sent == []


# -- the page's lists ------------------------------------------------------


def _commands(group: typer.Typer, prefix: str = "") -> set[str]:
    found = {prefix + (c.name or c.callback.__name__) for c in group.registered_commands}
    for sub in group.registered_groups:
        found |= _commands(sub.typer_instance, f"{sub.name} ")
    return found


def _listed(setting: str) -> set[str]:
    """The `ac` commands the page's section 2 table files under one setting."""
    names: set[str] = set()
    for line in PAGE.split("## 2.", 1)[1].split("### ", 1)[0].splitlines():
        if line.startswith(f"| **{setting}** |"):
            names |= set(re.findall(r"`([^`]+)`", line.split("|")[2]))
    return names & _commands(app)


@pytest.mark.parametrize("setting", ["allow", "ask", "deny"])
def test_the_page_lists_what_the_settings_say(setting: str) -> None:
    rules = {c for c in _commands(app) if f"Bash(uv run ac {c}*)" in POLICY[setting]}
    assert _listed(setting.capitalize()) == rules


def test_every_other_command_is_listed_as_having_no_rule() -> None:
    ruled = _listed("Allow") | _listed("Ask") | _listed("Deny")
    assert _listed("No rule") == _commands(app) - ruled
