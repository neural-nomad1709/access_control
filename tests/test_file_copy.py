"""Copying a file: it lands where it was aimed, or it is refused, and the audit
trail names the machine it really touched.

Real SFTP over real SSH to in-process servers. Each server keeps its files in its
own folder, so "which machine has the file" is answered by looking at the disk.
"""

from __future__ import annotations

import inspect
import io
import os
import textwrap
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import pytest
from rich.console import Console
from typer.testing import CliRunner

from access_control import cli, daemon
from access_control.errors import AccessControlError, ChannelUnavailable, SessionError
from access_control.mcp_server import EXPOSED_TOOLS, McpServer
from access_control.operator_shell import OperatorShell
from access_control.session import Session
from access_control.transport import winrm
from sshfake import LOGIN_FOLDER, AuthPolicy, CommandResult, FakeSSHServer
from test_e2e import BASTION_PASSWORD, TARGET_PASSWORD, ScriptedPrompter

CONTENT = os.urandom(100_000)
WINDOWS_PASSWORD = "windows-secret-password"


@pytest.fixture
def bastion(tmp_path: Path) -> Iterator[FakeSSHServer]:
    policy = AuthPolicy(password=BASTION_PASSWORD)
    with FakeSSHServer("bastion1", policy=policy, files=tmp_path / "bastion1") as server:
        (tmp_path / "bastion1" / "tmp").mkdir(parents=True)
        yield server


@pytest.fixture
def target(tmp_path: Path) -> Iterator[FakeSSHServer]:
    policy = AuthPolicy(password=TARGET_PASSWORD)
    with FakeSSHServer("lin-app01", policy=policy, files=tmp_path / "lin-app01") as server:
        (tmp_path / "lin-app01" / "tmp").mkdir(parents=True)
        yield server


@pytest.fixture(autouse=True)
def config_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bastion: FakeSSHServer,
    target: FakeSSHServer,
) -> None:
    directory = tmp_path / "config"
    directory.mkdir()
    (directory / "inventory.yaml").write_text(
        textwrap.dedent(
            f"""
            hops:
              bastion1:
                kind: ssh
                user: opuser
                description: Test bastion
                auth: {{method: password}}
                via: {{from: local, hostname: 127.0.0.1, port: {bastion.port}, protocol: ssh, preestablished: false}}
              win-jump:
                kind: windows
                user: opuser
                description: Windows jump server
                auth: {{method: password}}
                via: {{from: bastion1, hostname: 192.0.2.20, port: 5985, protocol: winrm}}
            hosts:
              lin-app01:
                kind: linux
                user: opuser
                description: Linux application server
                auth: {{method: password}}
                via: {{from: bastion1, hostname: 127.0.0.1, port: {target.port}, protocol: ssh, preestablished: false}}
              win-app02:
                kind: windows
                user: opuser
                description: Windows server behind the jump server
                auth: {{method: password}}
                via: {{from: win-jump, hostname: 192.0.2.21, port: 5985, protocol: winrm}}
            """
        ),
        encoding="utf-8",
    )
    (directory / "operations.yaml").write_text("operations: []\n", encoding="utf-8")
    monkeypatch.setenv("AC_CONFIG_DIR", str(directory))
    monkeypatch.setenv("AC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AC_KNOWN_HOSTS", str(tmp_path / "known_hosts"))
    monkeypatch.setenv("AC_HOST_KEY_POLICY", "accept-new")
    scripted = ScriptedPrompter(
        {"Test bastion": BASTION_PASSWORD, "Linux": TARGET_PASSWORD, "Windows": WINDOWS_PASSWORD}
    )
    monkeypatch.setattr(daemon, "select_prompter", lambda name=None: scripted)


@pytest.fixture
def connected() -> Iterator[Session]:
    session = daemon.build_session("lin-app01").connect()
    assert not session.degraded
    yield session
    session.close()


@pytest.fixture
def held(target: FakeSSHServer) -> Iterator[Session]:
    """The bastion answered and the target refused its login."""
    target.policy.password = "rotated"
    session = daemon.build_session("lin-app01").connect()
    assert session.degraded
    yield session
    session.close()


class JumpServerChannel:
    """Stands in for WinRM to the jump server; there is no WinRM test server."""

    node_id = "win-jump"

    def __init__(self) -> None:
        self.copies: list[tuple[str, str]] = []

    def upload(self, local_path: str, remote_path: str) -> None:
        self.copies.append((local_path, remote_path))

    fetch = upload

    def close(self) -> None:
        pass


@pytest.fixture
def jump_channel(monkeypatch: pytest.MonkeyPatch) -> JumpServerChannel:
    channel = JumpServerChannel()
    monkeypatch.setattr(Session, "_connect_winrm", lambda self, node, role: channel)
    return channel


@pytest.fixture
def held_at_jump(
    jump_channel: JumpServerChannel, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Session]:
    def refuse(self: winrm.NestedWinRMChannel) -> None:
        raise ChannelUnavailable("the last leg did not answer")

    monkeypatch.setattr(winrm.NestedWinRMChannel, "connect", refuse)
    session = daemon.build_session("win-app02").connect()
    assert session.current_node.id == "win-jump"
    yield session
    session.close()


@pytest.fixture
def local_file(tmp_path: Path) -> Path:
    path = tmp_path / "check.sh"
    path.write_bytes(CONTENT)
    return path


def copies(session: Session) -> list[dict[str, Any]]:
    assert session.audit is not None
    return [
        r for r in session.audit.records if r.get("action") in ("FILE_UPLOAD", "FILE_DOWNLOAD")
    ]


class TestSession:
    def test_a_connected_session_copies_to_and_from_the_target(
        self, connected: Session, tmp_path: Path, local_file: Path
    ) -> None:
        back = tmp_path / "back.sh"

        connected.upload(str(local_file), "/tmp/check.sh")
        connected.fetch("/tmp/check.sh", str(back))

        assert (tmp_path / "lin-app01/tmp/check.sh").read_bytes() == CONTENT
        assert back.read_bytes() == CONTENT
        assert not (tmp_path / "bastion1/tmp/check.sh").exists()
        up, down = copies(connected)
        assert (up["source"], up["target"], up["result"]) == ("local", "lin-app01", "SUCCESS")
        assert (down["source"], down["target"], down["result"]) == ("lin-app01", "local", "SUCCESS")
        assert up["detail"] == f"{local_file} -> /tmp/check.sh"
        assert down["detail"] == f"/tmp/check.sh -> {back}"
        assert (up["local"], up["remote"]) == (str(local_file), "/tmp/check.sh")
        assert (down["local"], down["remote"]) == (str(back), "/tmp/check.sh")
        assert up["degraded"] is down["degraded"] is False

    def test_a_held_session_refuses_a_copy_aimed_at_the_target(
        self, held: Session, tmp_path: Path, local_file: Path
    ) -> None:
        (tmp_path / "bastion1/tmp/app.log").write_bytes(b"the bastion's own")
        fetched = tmp_path / "app.log"

        with pytest.raises(SessionError, match="held at 'bastion1'"):
            held.upload(str(local_file), "/tmp/check.sh")
        with pytest.raises(SessionError, match="held at 'bastion1'"):
            held.fetch("/tmp/app.log", str(fetched))

        assert not (tmp_path / "bastion1/tmp/check.sh").exists()
        assert not fetched.exists()
        assert copies(held) == [], "nothing was attempted, so no copy failed"

    def test_a_deliberate_copy_to_the_hop_is_recorded_against_the_hop(
        self, held: Session, tmp_path: Path, local_file: Path
    ) -> None:
        back = tmp_path / "back.sh"

        held.upload(str(local_file), "/tmp/check.sh", allow_degraded=True)
        held.fetch("/tmp/check.sh", str(back), allow_degraded=True)

        assert (tmp_path / "bastion1/tmp/check.sh").read_bytes() == CONTENT
        assert back.read_bytes() == CONTENT
        up, down = copies(held)
        assert (up["source"], up["target"], up["degraded"]) == ("local", "bastion1", True)
        assert (down["source"], down["target"], down["degraded"]) == ("bastion1", "local", True)
        assert up["host_id"] == "lin-app01", "the session's target is still on the record"

    def test_a_session_held_at_a_windows_jump_server_refuses_too(
        self, held_at_jump: Session, jump_channel: JumpServerChannel, local_file: Path
    ) -> None:
        with pytest.raises(SessionError, match="held at 'win-jump'"):
            held_at_jump.upload(str(local_file), r"C:\temp\check.sh")
        with pytest.raises(SessionError, match="held at 'win-jump'"):
            held_at_jump.fetch(r"C:\temp\app.log", str(local_file))
        assert jump_channel.copies == []
        assert copies(held_at_jump) == []

    @pytest.mark.parametrize("allow_degraded", [False, True])
    def test_a_tunnel_only_session_never_copies(
        self, allow_degraded: bool, tmp_path: Path, local_file: Path
    ) -> None:
        with daemon.EphemeralSession("lin-app01", tunnel_only=True) as session:
            for copy in (session.upload, session.fetch):
                with pytest.raises(SessionError) as refusal:
                    copy(str(local_file), "/tmp/check.sh", allow_degraded=allow_degraded)
                message = str(refusal.value)
                assert "'lin-app01' was not contacted" in message
                assert "failed" not in message and ":retry" not in message
            assert copies(session) == []
        assert not (tmp_path / "bastion1/tmp/check.sh").exists()

    def test_a_failed_copy_is_recorded_and_the_next_one_works(
        self, connected: Session, tmp_path: Path, local_file: Path
    ) -> None:
        with pytest.raises(AccessControlError, match="No such file"):
            connected.upload(str(local_file), "/no-such-folder/check.sh")
        with pytest.raises(AccessControlError, match="No such file"):
            connected.fetch("/tmp/missing.log", str(tmp_path / "missing.log"))
        with pytest.raises(AccessControlError, match="missing.sh -> /tmp/check.sh"):
            connected.upload(str(tmp_path / "missing.sh"), "/tmp/check.sh")
        connected.upload(str(local_file), "/tmp/check.sh")

        assert [r["result"] for r in copies(connected)] == ["FAILURE"] * 3 + ["SUCCESS"]
        assert "No such file" in copies(connected)[0]["reason"]
        assert connected.active

    def test_a_target_behind_a_jump_server_still_says_why_it_cannot_copy(
        self,
        jump_channel: JumpServerChannel,
        monkeypatch: pytest.MonkeyPatch,
        local_file: Path,
    ) -> None:
        monkeypatch.setattr(winrm.NestedWinRMChannel, "connect", lambda self: None)
        session = daemon.build_session("win-app02").connect()
        try:
            with pytest.raises(ChannelUnavailable, match="through a Windows jump server is not supported"):
                session.upload(str(local_file), r"C:\temp\check.sh")
            [record] = copies(session)
            assert (record["target"], record["result"]) == ("win-app02", "FAILURE")
        finally:
            session.close()

    def test_a_copy_that_worked_but_could_not_be_recorded_is_not_called_a_failure(
        self, connected: Session, tmp_path: Path, local_file: Path
    ) -> None:
        assert connected.audit is not None
        connected.audit.sink = ledger_is_down

        with pytest.raises(RuntimeError, match="ledger is down"):
            connected.upload(str(local_file), "/tmp/check.sh")

        assert (tmp_path / "lin-app01/tmp/check.sh").read_bytes() == CONTENT
        assert [r["result"] for r in copies(connected)] == ["SUCCESS"]

    @pytest.mark.parametrize("ledger", ["up", "down"])
    def test_ctrl_c_is_recorded_and_passed_on(
        self,
        ledger: str,
        connected: Session,
        local_file: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Whatever happens to the record, the caller has to see the Ctrl-C."""
        assert connected.audit is not None
        if ledger == "down":
            connected.audit.sink = ledger_is_down
        monkeypatch.setattr(connected.channel, "upload", interrupted)

        with pytest.raises(KeyboardInterrupt):
            connected.upload(str(local_file), "/tmp/check.sh")

        [record] = copies(connected)
        assert record["result"] == "FAILURE"
        assert "cancelled" in record["reason"]


@contextmanager
def served(session: Session) -> Iterator[daemon.SessionClient]:
    """The session on its socket, as ``ac connect`` holds it."""
    ready = threading.Event()
    server = daemon.SessionServer(session)
    server.on_ready = lambda _descriptor: ready.set()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    assert ready.wait(timeout=10)
    client = daemon.attach(session.host_id)
    assert client is not None
    try:
        yield client
    finally:
        server.shutdown("closed")
        thread.join(timeout=5)


class TestCommands:
    """``ac upload`` and ``ac download`` against a live session."""

    @pytest.fixture
    def commands(self, tmp_path: Path, local_file: Path) -> list[list[str]]:
        return [
            ["upload", "lin-app01", str(local_file), "/tmp/check.sh"],
            ["download", "lin-app01", "/tmp/app.log", str(tmp_path / "app.log")],
        ]

    @pytest.fixture(autouse=True)
    def remote_logs(self, tmp_path: Path, config_dir: None) -> None:
        for machine in ("bastion1", "lin-app01"):
            (tmp_path / machine / "tmp/app.log").write_text(machine, encoding="utf-8")

    @staticmethod
    def nothing_was_copied(tmp_path: Path) -> bool:
        return not any(
            (tmp_path / path).exists()
            for path in ("app.log", "bastion1/tmp/check.sh", "lin-app01/tmp/check.sh")
        )

    def test_a_person_copies_both_ways_with_one_record_each(
        self, connected: Session, commands: list[list[str]], tmp_path: Path
    ) -> None:
        with served(connected):
            for command in commands:
                result = CliRunner().invoke(cli.app, command)
                assert result.exit_code == 0, result.output

        assert (tmp_path / "lin-app01/tmp/check.sh").read_bytes() == CONTENT
        assert (tmp_path / "app.log").read_text(encoding="utf-8") == "lin-app01"
        assert [r["action"] for r in copies(connected)] == ["FILE_UPLOAD", "FILE_DOWNLOAD"]

    def test_a_held_session_refuses_a_person_as_well(
        self, held: Session, commands: list[list[str]], tmp_path: Path
    ) -> None:
        with served(held):
            for command in commands:
                result = CliRunner().invoke(cli.app, command)
                assert isinstance(result.exception, AccessControlError)
                assert "held at 'bastion1'" in str(result.exception)
        assert self.nothing_was_copied(tmp_path)
        assert copies(held) == []

    @pytest.mark.parametrize("known_by", ["its environment", "the session"])
    @pytest.mark.parametrize("state", ["connected", "held"])
    def test_an_agent_is_refused_connected_or_held(
        self,
        state: str,
        known_by: str,
        commands: list[list[str]],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        request: pytest.FixtureRequest,
    ) -> None:
        session: Session = request.getfixturevalue(state)
        if known_by == "the session":
            session.agent_attached = True
        else:
            monkeypatch.setenv("CLAUDECODE", "1")

        with served(session):
            for command in commands:
                result = CliRunner().invoke(cli.app, command)
                assert isinstance(result.exception, AccessControlError)
                assert "agent" in str(result.exception)

        assert self.nothing_was_copied(tmp_path)
        up, down = copies(session)
        assert (up["source"], up["target"], up["result"]) == ("local", "lin-app01", "BLOCKED")
        assert (down["source"], down["target"], down["result"]) == (
            "lin-app01",
            "local",
            "BLOCKED",
        )
        assert up["remote"] == "/tmp/check.sh" and down["remote"] == "/tmp/app.log"

    def test_the_socket_offers_no_way_to_ask_for_the_held_copy(
        self, held: Session, tmp_path: Path, local_file: Path
    ) -> None:
        methods = [
            method
            for name, method in inspect.getmembers(daemon.SessionServer, inspect.isfunction)
            if name.startswith("do_")
        ]
        assert daemon.SessionServer.do_upload in methods
        for method in methods:
            assert "allow_degraded" not in inspect.signature(method).parameters, method

        with served(held) as client, pytest.raises(AccessControlError):
            client.call(
                "upload",
                local_path=str(local_file),
                remote_path="/tmp/check.sh",
                allow_degraded=True,
            )
        assert self.nothing_was_copied(tmp_path)

    def test_no_mcp_tool_copies_a_file(self, connected: Session) -> None:
        assert {tool.method for tool in EXPOSED_TOOLS.values()}.isdisjoint({"upload", "download"})
        with served(connected) as client:
            for tool in ("ac_upload", "ac_download"):
                reply = McpServer(client).handle(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": tool, "arguments": {}},
                    }
                )
                assert reply["result"]["isError"] is True


class Prompt:
    """The ``ac connect`` prompt, with someone typing ``lines`` and then leaving.

    It runs the real loop, so a line that ends the session early shows up as the
    lines after it never being read.
    """

    def __init__(self, session: Session) -> None:
        self._out, self._err = io.StringIO(), io.StringIO()
        self._console = Console(file=self._out, width=500)
        self._shell = OperatorShell(session, self._console, Console(file=self._err, width=500))

    def type(self, *lines: str) -> str:
        waiting = [*lines, ":exit"]
        self._console.input = lambda _prompt="": waiting.pop(0)  # type: ignore[method-assign]
        assert self._shell.run() == "closed"
        assert waiting == [], "the prompt closed before it was told to"
        return self._out.getvalue()

    @property
    def errors(self) -> str:
        return self._err.getvalue()


class TestPrompt:
    def test_copies_to_and_from_the_hop_the_prompt_is_on(
        self, held: Session, tmp_path: Path, local_file: Path
    ) -> None:
        back = tmp_path / "back.sh"
        prompt = Prompt(held)

        output = prompt.type(
            f':upload "{local_file}" /tmp/check.sh', f':download /tmp/check.sh "{back}"'
        )

        assert "uploaded to bastion1: /tmp/check.sh" in output
        assert f"downloaded from bastion1: {back}" in output
        assert (tmp_path / "bastion1/tmp/check.sh").read_bytes() == CONTENT
        assert back.read_bytes() == CONTENT
        assert prompt.errors == ""
        assert [r["target"] for r in copies(held)] == ["bastion1", "local"]

    def test_copies_to_the_target_once_connected(
        self, connected: Session, tmp_path: Path, local_file: Path
    ) -> None:
        output = Prompt(connected).type(f':upload "{local_file}" /tmp/check.sh')

        assert "uploaded to lin-app01: /tmp/check.sh" in output
        assert (tmp_path / "lin-app01/tmp/check.sh").read_bytes() == CONTENT

    @pytest.mark.parametrize(
        ("typed", "local", "remote"),
        [
            (r"C:\temp\a.txt D:\new\b.txt", r"C:\temp\a.txt", r"D:\new\b.txt"),
            (r'"C:\my files\a.txt" "D:\it is\b.txt"', r"C:\my files\a.txt", r"D:\it is\b.txt"),
            (r'"\server\share\a.txt" D:\b.txt', r"\server\share\a.txt", r"D:\b.txt"),
            (r"C:\temp\a#1.txt D:\b.txt", r"C:\temp\a#1.txt", r"D:\b.txt"),
            (r"C:\temp\ D:\b.txt", "C:\\temp\\", r"D:\b.txt"),
        ],
    )
    def test_windows_paths_arrive_as_typed(
        self,
        typed: str,
        local: str,
        remote: str,
        held_at_jump: Session,
        jump_channel: JumpServerChannel,
    ) -> None:
        Prompt(held_at_jump).type(f":upload {typed}")
        assert jump_channel.copies == [(str(Path(local).resolve()), remote)]

    @pytest.mark.parametrize("line", [':upload "a.txt /tmp/a.txt', ":approve it's", ':timeout "'])
    def test_an_unmatched_quote_is_a_message(self, line: str, connected: Session) -> None:
        prompt = Prompt(connected)
        assert connected.session_id in prompt.type(line, ":status")
        assert "quot" in prompt.errors

    @pytest.mark.parametrize("line", [":upload", ":upload a.txt", ":download a b c"])
    def test_a_missing_or_extra_argument_shows_the_usage(
        self, line: str, connected: Session
    ) -> None:
        prompt = Prompt(connected)
        prompt.type(line)
        assert f"usage: {line.split()[0]} <" in prompt.errors
        assert copies(connected) == []

    def test_a_relative_remote_path_follows_cd(
        self, bastion: FakeSSHServer, held: Session, tmp_path: Path, local_file: Path
    ) -> None:
        """SFTP itself starts in the login folder, whatever the prompt says."""
        bastion.responder = lambda _command: CommandResult(stdout="/tmp\n")
        back = tmp_path / "back.sh"

        output = Prompt(held).type(
            f':upload "{local_file}" before-cd.sh',
            "cd /tmp",
            f':upload "{local_file}" check.sh',
            f':download check.sh "{back}"',
        )

        assert (tmp_path / "bastion1" / LOGIN_FOLDER / "before-cd.sh").read_bytes() == CONTENT
        assert (tmp_path / "bastion1/tmp/check.sh").read_bytes() == CONTENT
        assert back.read_bytes() == CONTENT
        assert "uploaded to bastion1: before-cd.sh" in output
        assert "uploaded to bastion1: /tmp/check.sh" in output

    def test_a_failed_copy_keeps_the_prompt(
        self, held: Session, tmp_path: Path, local_file: Path
    ) -> None:
        prompt = Prompt(held)
        output = prompt.type(
            f':upload "{local_file}" /no-such-folder/check.sh',
            f':download /tmp/missing.log "{tmp_path / "missing.log"}"',
            f':upload "{local_file}" /tmp/check.sh',
        )
        assert prompt.errors.count("No such file") == 2
        assert "uploaded to bastion1: /tmp/check.sh" in output

    def test_ctrl_c_keeps_the_prompt_and_warns_of_a_partial_file(
        self, held: Session, local_file: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(held.channel, "upload", interrupted)
        prompt = Prompt(held)
        assert held.session_id in prompt.type(
            f':upload "{local_file}" /tmp/check.sh', ":status"
        )
        assert "partial file" in prompt.errors and "/tmp/check.sh" in prompt.errors
        assert [r["result"] for r in copies(held)] == ["FAILURE"]

    def test_a_path_in_square_brackets_is_shown_whole(
        self, held: Session, tmp_path: Path, local_file: Path
    ) -> None:
        prompt = Prompt(held)
        output = prompt.type(
            f':upload "{local_file}" /tmp/[build]notes.txt',
            f':upload "{local_file}" /[build]/notes.txt',
        )
        assert "/tmp/[build]notes.txt" in output
        assert "/[build]/notes.txt" in prompt.errors

    def test_a_prompt_an_agent_holds_is_refused(
        self, held: Session, tmp_path: Path, local_file: Path
    ) -> None:
        held.agent_held_prompt = True
        prompt = Prompt(held)
        prompt.type(
            f':upload "{local_file}" /tmp/check.sh', f':download /tmp/a "{tmp_path / "a"}"'
        )
        assert prompt.errors.count("agent harness") == 2
        assert copies(held) == []
        assert not (tmp_path / "bastion1/tmp/check.sh").exists()

    def test_a_person_can_copy_in_a_session_opened_for_an_agent(
        self, connected: Session, tmp_path: Path, local_file: Path
    ) -> None:
        """With ``--agent-id`` the prompt is still the operator's own terminal."""
        connected.agent_attached = True
        output = Prompt(connected).type(f':upload "{local_file}" /tmp/check.sh')
        assert "uploaded to lin-app01: /tmp/check.sh" in output

    def test_help_names_both_commands(self, connected: Session) -> None:
        output = Prompt(connected).type(":help")
        assert ":upload" in output and ":download" in output


def ledger_is_down(**record: Any) -> None:
    if record["action"].startswith("FILE_"):
        raise RuntimeError("the ledger is down")


def interrupted(*_paths: str) -> None:
    raise KeyboardInterrupt
