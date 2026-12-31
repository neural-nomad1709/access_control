"""``ac rdp`` with no live session needs the bastion's password and nothing else.

These drive the real command through the real ``EphemeralSession`` over a real
SSH connection to an in-process bastion. Two things are replaced: ``mstsc``
(by a client that sends bytes through the forward) and the person typing
passwords. The target's WinRM port is closed throughout, which is the situation
``ac rdp`` exists for.
"""

from __future__ import annotations

import os
import socket
import textwrap
import threading
import time
from pathlib import Path
from typing import Any, Iterator

import pytest
from typer.testing import CliRunner

from access_control import cli, credentials, daemon
from access_control.audit import EV_ERROR, load_session
from access_control.errors import (
    ChannelUnavailable,
    ConnectionFailed,
    CredentialError,
    SessionError,
)
from access_control.session import Session
from access_control.transport import interactive
from sshfake import AuthPolicy, FakeSSHServer
from test_e2e import BASTION_PASSWORD, TARGET_PASSWORD, ScriptedPrompter
from test_interactive import Windows, windows  # noqa: F401 - a fixture

WINDOWS_PASSWORD = "windows-secret-password"
GREETING = os.urandom(4096)


class EchoServer:
    """Stands where the RDP service would be, and sends back what it is sent."""

    def __init__(self) -> None:
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                connection, _addr = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._echo, args=(connection,), daemon=True).start()

    @staticmethod
    def _echo(connection: socket.socket) -> None:
        with connection:
            try:
                while data := connection.recv(65536):
                    connection.sendall(data)
            except OSError:
                pass

    def close(self) -> None:
        self._listener.close()


def round_trip(port: int, payload: bytes = GREETING) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
        client.sendall(payload)
        received = b""
        while len(received) < len(payload):
            data = client.recv(65536)
            if not data:
                break
            received += data
    return received


def closed_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as probe:
        return probe.getsockname()[1]


class Mstsc:
    """What ``ac rdp`` launches: a client that uses the forward, then closes."""

    def __init__(self) -> None:
        self.launches: list[dict[str, Any]] = []
        self.received: list[bytes] = []

    def launch(self, endpoint: str, **kwargs: Any) -> "Mstsc":
        self.launches.append({"endpoint": endpoint, **kwargs})
        self.received.append(round_trip(int(endpoint.rpartition(":")[2])))
        return self

    def wait(self) -> None:
        return None

    def cleanup(self) -> list[str]:
        return []


@pytest.fixture
def bastion() -> Iterator[FakeSSHServer]:
    with FakeSSHServer("bastion", policy=AuthPolicy(password=BASTION_PASSWORD)) as server:
        yield server


@pytest.fixture
def linux_target() -> Iterator[FakeSSHServer]:
    with FakeSSHServer("lin-app01", policy=AuthPolicy(password=TARGET_PASSWORD)) as server:
        yield server


@pytest.fixture
def openssh_target() -> Iterator[FakeSSHServer]:
    with FakeSSHServer("win-openssh", policy=AuthPolicy(password=TARGET_PASSWORD)) as server:
        yield server


@pytest.fixture
def rdp_port() -> Iterator[int]:
    server = EchoServer()
    yield server.port
    server.close()


@pytest.fixture
def prompter(monkeypatch: pytest.MonkeyPatch) -> ScriptedPrompter:
    scripted = ScriptedPrompter(
        {
            "Test bastion": BASTION_PASSWORD,
            "Linux": TARGET_PASSWORD,
            "over OpenSSH": TARGET_PASSWORD,
            "Windows": WINDOWS_PASSWORD,
        }
    )
    monkeypatch.setattr(daemon, "select_prompter", lambda name=None: scripted)
    return scripted


@pytest.fixture
def mstsc(monkeypatch: pytest.MonkeyPatch) -> Mstsc:
    client = Mstsc()
    monkeypatch.setattr(cli, "launch_rdp", client.launch)
    return client


@pytest.fixture(autouse=True)
def config_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bastion: FakeSSHServer,
    linux_target: FakeSSHServer,
    openssh_target: FakeSSHServer,
    rdp_port: int,
) -> Path:
    """Both target endpoints say ``preestablished: false``; without it a loopback
    address means "a forward on this machine" and the bastion is bypassed."""
    winrm = f"{{hostname: 127.0.0.1, port: {closed_port()}, protocol: winrm, preestablished: false}}"
    rdp = f"{{hostname: 127.0.0.1, port: {rdp_port}, protocol: rdp, preestablished: false}}"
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
                domain: CORP
                description: Windows jump server
                auth: {{method: password}}
                via:
                  from: bastion1
                  automation:  {winrm}
                  interactive: {rdp}
              win-jump-rdp-only:
                kind: windows
                user: opuser
                domain: CORP
                description: Windows jump server with no automation endpoint
                auth: {{method: password}}
                via:
                  from: bastion1
                  interactive: {rdp}

            hosts:
              win-app01:
                kind: windows
                user: opuser
                domain: CORP
                description: Windows application server
                auth: {{method: password}}
                via:
                  from: bastion1
                  automation:  {winrm}
                  interactive: {rdp}
              win-behind-jump:
                kind: windows
                user: opuser
                domain: CORP
                description: Windows server behind the jump server
                auth: {{method: password}}
                via:
                  from: win-jump
                  automation:  {winrm}
                  interactive: {rdp}
              lin-app01:
                kind: linux
                user: opuser
                description: Linux application server
                auth: {{method: password}}
                via: {{from: bastion1, hostname: 127.0.0.1, port: {linux_target.port}, protocol: ssh, preestablished: false}}
              win-openssh:
                kind: windows
                user: opuser
                description: Windows server commanded over OpenSSH
                auth: {{method: password}}
                via:
                  from: bastion1
                  automation:  {{hostname: 127.0.0.1, port: {openssh_target.port}, protocol: ssh, preestablished: false}}
                  interactive: {rdp}
              win-direct:
                kind: windows
                user: opuser
                description: Windows server with no bastion in front of it
                auth: {{method: password}}
                via:
                  from: local
                  automation:  {winrm}
                  interactive: {rdp}
            """
        ),
        encoding="utf-8",
    )
    (directory / "operations.yaml").write_text("operations: []\n", encoding="utf-8")
    monkeypatch.setenv("AC_CONFIG_DIR", str(directory))
    monkeypatch.setenv("AC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AC_KNOWN_HOSTS", str(tmp_path / "known_hosts"))
    monkeypatch.setenv("AC_HOST_KEY_POLICY", "accept-new")
    return directory


def audit_trail(tmp_path: Path) -> list[dict[str, Any]]:
    """The one trail the command left on disk."""
    [path] = (tmp_path / "data" / "logs").glob("*.jsonl")
    return load_session(path.stem, path.parent)


class TestRdpCommand:
    @pytest.mark.parametrize(
        "node", ["win-app01", "win-jump", "win-jump-rdp-only", "win-behind-jump"]
    )
    def test_reaches_the_desktop_on_the_bastion_password_alone(
        self,
        node: str,
        bastion: FakeSSHServer,
        rdp_port: int,
        prompter: ScriptedPrompter,
        mstsc: Mstsc,
    ) -> None:
        """For a host, a hop, a hop that declares nothing but RDP, and a host behind
        a Windows jump server."""
        result = CliRunner().invoke(cli.app, ["rdp", node])

        assert result.exception is None, result.exception
        assert mstsc.received == [GREETING]
        assert len(prompter.prompts) == 1 and "Test bastion" in prompter.prompts[0]
        # One forward, to RDP: the WinRM port was never dialled.
        assert bastion.forwards == [("127.0.0.1", rdp_port)]

    def test_a_windows_host_over_ssh_is_logged_in_to_and_forwards_to_itself(
        self,
        tmp_path: Path,
        bastion: FakeSSHServer,
        openssh_target: FakeSSHServer,
        rdp_port: int,
        prompter: ScriptedPrompter,
        mstsc: Mstsc,
    ) -> None:
        """Its bastion may be able to reach nothing but the SSH port, so the
        forward to RDP has to start on the host, as it does for ``ac tunnel``."""
        bastion.unreachable_ports = frozenset({rdp_port})

        result = CliRunner().invoke(cli.app, ["rdp", "win-openssh"])

        assert result.exception is None, result.exception
        assert mstsc.received == [GREETING]
        assert len(prompter.prompts) == 2
        assert bastion.forwards == [("127.0.0.1", openssh_target.port)]
        assert openssh_target.forwards == [("127.0.0.1", rdp_port)]
        [start] = [r for r in audit_trail(tmp_path) if r.get("action") == "SESSION_START"]
        assert start["tunnel_only"] is False

    def test_mstsc_is_given_the_domain_account(
        self, prompter: ScriptedPrompter, mstsc: Mstsc
    ) -> None:
        result = CliRunner().invoke(cli.app, ["rdp", "win-app01"])

        assert result.exception is None, result.exception
        assert mstsc.launches[0]["username"] == "CORP\\opuser"

    def test_says_when_the_address_was_declared_from_somewhere_else(
        self, rdp_port: int, prompter: ScriptedPrompter, mstsc: Mstsc
    ) -> None:
        """A forward starts at an SSH hop. An address declared as the jump server
        sees it may mean something else, or nothing, from the bastion."""
        behind_jump = CliRunner().invoke(cli.app, ["rdp", "win-behind-jump"])
        behind_bastion = CliRunner().invoke(cli.app, ["rdp", "win-app01"])

        note = "as seen from 'win-jump'"
        output = " ".join(behind_jump.output.split())
        assert note in output
        assert f"127.0.0.1:{rdp_port} is opened from 'bastion1'" in output
        assert "as seen from" not in " ".join(behind_bastion.output.split())

    def test_leaves_a_clean_audit_trail(
        self, tmp_path: Path, rdp_port: int, prompter: ScriptedPrompter, mstsc: Mstsc
    ) -> None:
        """Stopping at the bastion is what was asked for, so it is not a failure."""
        result = CliRunner().invoke(cli.app, ["rdp", "win-app01"])

        assert result.exception is None, result.exception
        records = audit_trail(tmp_path)
        assert [r for r in records if r["event"] in (EV_ERROR, "session.degraded")] == []
        [start] = [r for r in records if r.get("action") == "SESSION_START"]
        [opened] = [r for r in records if r.get("action") == "TUNNEL_OPEN"]
        [launched] = [r for r in records if r.get("action") == "RDP_LAUNCH"]
        [end] = [r for r in records if r.get("action") == "SESSION_END"]
        assert start["tunnel_only"] is True
        assert (opened["source"], opened["target"]) == ("bastion1", f"127.0.0.1:{rdp_port}")
        assert launched["username"] == "CORP\\opuser"
        assert (end["status"], end["errors"]) == ("closed", 0)


class TestTunnelCommand:
    """The same rule for ``ac tunnel``, with real logins and real bytes."""

    @pytest.fixture
    def carried(self, monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
        """Use the forward instead of waiting for Ctrl-C."""
        received: list[bytes] = []

        def use(endpoint: str, *_args: Any) -> None:
            received.append(round_trip(int(endpoint.rpartition(":")[2])))

        monkeypatch.setattr(cli, "_hold_tunnel", use)
        return received

    @pytest.mark.parametrize("node", ["win-app01", "win-jump-rdp-only", "win-behind-jump"])
    def test_a_windows_target_needs_only_the_bastion(
        self,
        node: str,
        bastion: FakeSSHServer,
        rdp_port: int,
        prompter: ScriptedPrompter,
        carried: list[bytes],
    ) -> None:
        result = CliRunner().invoke(cli.app, ["tunnel", node, "--remote-port", str(rdp_port)])

        assert result.exception is None, result.exception
        assert carried == [GREETING]
        assert len(prompter.prompts) == 1 and "Test bastion" in prompter.prompts[0]
        assert bastion.forwards == [("127.0.0.1", rdp_port)]

    def test_an_ssh_target_still_opens_the_tunnel_from_itself(
        self,
        bastion: FakeSSHServer,
        linux_target: FakeSSHServer,
        rdp_port: int,
        prompter: ScriptedPrompter,
        carried: list[bytes],
    ) -> None:
        result = CliRunner().invoke(
            cli.app, ["tunnel", "lin-app01", "--remote-port", str(rdp_port)]
        )

        assert result.exception is None, result.exception
        assert carried == [GREETING]
        assert len(prompter.prompts) == 2
        assert bastion.forwards == [("127.0.0.1", linux_target.port)]
        assert linux_target.forwards == [("127.0.0.1", rdp_port)]


class TestTunnelOnlySession:
    def test_holds_at_the_bastion_and_refuses_every_command(
        self, prompter: ScriptedPrompter
    ) -> None:
        with daemon.EphemeralSession("win-app01", tunnel_only=True) as session:
            assert session.active
            assert session.current_node.id == "bastion1"
            assert session.established_at is not None
            assert session.operations() == []
            for allow_degraded in (False, True):
                with pytest.raises(SessionError) as refusal:
                    session.exec("hostname", allow_degraded=allow_degraded)
                message = str(refusal.value)
                assert "'bastion1'" in message
                assert "'win-app01' was not contacted" in message
                # Nothing failed, and there is no prompt to retry from.
                assert "failed" not in message and ":retry" not in message

    def test_the_target_is_not_contacted_even_where_falling_back_is_allowed(
        self, bastion: FakeSSHServer, prompter: ScriptedPrompter
    ) -> None:
        with daemon.EphemeralSession(
            "win-app01", tunnel_only=True, fallback_to_hop=True
        ) as session:
            assert session.current_node.id == "bastion1"
        assert bastion.forwards == []
        assert len(prompter.prompts) == 1

    def test_there_is_nothing_for_an_agent_to_attach_to(
        self, prompter: ScriptedPrompter
    ) -> None:
        with daemon.EphemeralSession("win-app01", tunnel_only=True) as session:
            session.open_tunnel("127.0.0.1", 3389)
            assert daemon.list_descriptors() == []
            assert daemon.attach("win-app01") is None

    def test_no_ssh_hop_is_refused_before_anyone_is_asked_for_a_password(
        self, prompter: ScriptedPrompter, tmp_path: Path
    ) -> None:
        with pytest.raises(SessionError, match="no SSH hop"):
            with daemon.EphemeralSession("win-direct", tunnel_only=True):
                pass  # pragma: no cover
        assert prompter.prompts == []
        [end] = [r for r in audit_trail(tmp_path) if r.get("action") == "SESSION_END"]
        assert end["status"] == "connect-failed"

    def test_an_ordinary_session_still_fails_when_winrm_is_dead(
        self, prompter: ScriptedPrompter
    ) -> None:
        session: Session = daemon.build_session("win-app01", fallback_to_hop=False)
        with pytest.raises(ConnectionFailed):
            session.connect()
        assert len(prompter.prompts) == 2, "the target's password is still needed"
        assert session.closed


class TestRdpFailures:
    def test_a_wrong_bastion_password_stops_before_mstsc(
        self, tmp_path: Path, prompter: ScriptedPrompter, mstsc: Mstsc
    ) -> None:
        prompter.answers["Test bastion"] = "not-the-password"

        result = CliRunner().invoke(cli.app, ["rdp", "win-app01"])

        assert isinstance(result.exception, ConnectionFailed)
        assert "password authentication failed" in str(result.exception)
        assert mstsc.launches == []
        [end] = [r for r in audit_trail(tmp_path) if r.get("action") == "SESSION_END"]
        assert end["status"] == "connect-failed"

    def test_a_blank_bastion_password_is_never_sent(
        self, bastion: FakeSSHServer, mstsc: Mstsc, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The real terminal prompt, answered with a bare Enter."""
        monkeypatch.setattr(
            daemon, "select_prompter", lambda name=None: credentials.TerminalPrompter()
        )
        monkeypatch.setattr(credentials.getpass, "getpass", lambda prompt: "")

        result = CliRunner().invoke(cli.app, ["rdp", "win-app01"])

        assert isinstance(result.exception, CredentialError)
        assert "empty value entered" in str(result.exception)
        assert bastion.policy.attempts == []
        assert mstsc.launches == []

    def test_no_ssh_hop_on_the_route_is_a_clear_error(
        self, prompter: ScriptedPrompter, mstsc: Mstsc
    ) -> None:
        result = CliRunner().invoke(cli.app, ["rdp", "win-direct"])

        assert isinstance(result.exception, SessionError)
        assert "win-direct: no SSH hop to anchor a tunnel at" in str(result.exception)
        assert prompter.prompts == []
        assert mstsc.launches == []

    @pytest.mark.parametrize(
        ("refusal", "reason"),
        [("forwarding-forbidden", "prohibited"), ("rdp-port-closed", "Connect failed")],
    )
    def test_a_refused_forward_keeps_the_reason_and_the_session(
        self,
        bastion: FakeSSHServer,
        rdp_port: int,
        prompter: ScriptedPrompter,
        refusal: str,
        reason: str,
    ) -> None:
        if refusal == "forwarding-forbidden":
            bastion.allow_forward = False
        else:
            bastion.unreachable_ports = frozenset({rdp_port})

        with daemon.EphemeralSession("win-app01", tunnel_only=True) as session:
            tunnel = session.open_tunnel("127.0.0.1", rdp_port)
            try:
                assert round_trip(int(tunnel.local_port or 0)) == b""
            except OSError:
                pass  # a reset is the other way a client sees this
            deadline = time.monotonic() + 5
            while not tunnel.errors and time.monotonic() < deadline:
                time.sleep(0.02)
            assert len(tunnel.errors) == 1 and reason in tunnel.errors[0], tunnel.errors
            assert tunnel.active and session.active, "one refusal must not end the rest"

    def test_losing_the_bastion_mid_session_ends_the_connection(
        self, bastion: FakeSSHServer, rdp_port: int, prompter: ScriptedPrompter
    ) -> None:
        with daemon.EphemeralSession("win-app01", tunnel_only=True) as session:
            tunnel = session.open_tunnel("127.0.0.1", rdp_port)
            with socket.create_connection(
                ("127.0.0.1", int(tunnel.local_port or 0)), timeout=10
            ) as client:
                client.sendall(b"ping")
                assert client.recv(4) == b"ping"

                bastion.stop()

                try:
                    assert client.recv(1) == b""
                except ConnectionError:
                    pass  # a reset says the same thing
            assert not session.active
            with pytest.raises(SessionError, match="'bastion1' dropped"):
                session.open_tunnel("127.0.0.1", rdp_port)


class TestRdpLeavesNothingBehind:
    """The whole command, down to the two Windows programs it starts."""

    @pytest.fixture(autouse=True)
    def staged_password(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            cli, "select_prompter", lambda: ScriptedPrompter({"RDP": WINDOWS_PASSWORD})
        )

    @staticmethod
    def _tunnel_threads() -> set[threading.Thread]:
        return {t for t in threading.enumerate() if t.name.startswith("ac-tunnel-")}

    def _assert_clean(
        self, before: set[threading.Thread], windows: Windows, tmp_path: Path
    ) -> None:
        assert self._tunnel_threads() <= before
        assert list(tmp_path.glob("ac-rdp-*")) == []
        staged = [c[1].partition(":")[2] for c in windows.cmdkey_calls if "/generic" in c[1]]
        deleted = [c[1].partition(":")[2] for c in windows.cmdkey_calls if "/delete" in c[1]]
        assert staged == deleted

    @pytest.mark.parametrize("ending", ["window-closed", "ctrl-c"])
    def test_when_the_operator_finishes(
        self,
        ending: str,
        tmp_path: Path,
        prompter: ScriptedPrompter,
        windows: Windows,  # noqa: F811
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        if ending == "ctrl-c":

            def interrupted(timeout: float | None = None) -> int:
                raise KeyboardInterrupt

            monkeypatch.setattr(windows, "wait", interrupted)
        before = self._tunnel_threads()

        result = CliRunner().invoke(cli.app, ["rdp", "win-app01", "--stage-credentials"])

        assert result.exception is None, result.exception
        assert len(windows.cmdkey_calls) == 2
        self._assert_clean(before, windows, tmp_path)
        trail = audit_trail(tmp_path)
        [end] = [r for r in trail if r.get("action") == "SESSION_END"]
        assert end["status"] == "closed"
        assert WINDOWS_PASSWORD not in str(trail) and BASTION_PASSWORD not in str(trail)

    def test_when_mstsc_is_missing(
        self,
        tmp_path: Path,
        prompter: ScriptedPrompter,
        windows: Windows,  # noqa: F811
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(interactive.shutil, "which", lambda name: None)
        before = self._tunnel_threads()

        result = CliRunner().invoke(cli.app, ["rdp", "win-app01", "--stage-credentials"])

        assert isinstance(result.exception, ChannelUnavailable)
        self._assert_clean(before, windows, tmp_path)
        [end] = [r for r in audit_trail(tmp_path) if r.get("action") == "SESSION_END"]
        assert end["status"] == "error"
