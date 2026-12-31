"""A real SSH server, in-process, for end-to-end tests.

Mocking Paramiko would prove nothing about the part most likely to break: the
multi-hop chain itself.  This is an actual SSH server built on Paramiko's server
API, so the tests exercise a genuine handshake, genuine ``publickey``-then-
``password`` multi-factor authentication, genuine ``exec`` with exit statuses,
genuine SFTP over a folder on disk, and genuine ``direct-tcpip`` forwarding --
which is how one hop reaches the next.

Two of these chained together reproduce the bastion → target shape over real
sockets on localhost.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import paramiko

#: Generating a host key costs about a second, so every server shares one.
_HOST_KEY: paramiko.RSAKey | None = None


def host_key() -> paramiko.RSAKey:
    global _HOST_KEY
    if _HOST_KEY is None:
        _HOST_KEY = paramiko.RSAKey.generate(2048)
    return _HOST_KEY


@dataclass
class CommandResult:
    stdout: str = ""
    stderr: str = ""
    exit_status: int = 0


Responder = Callable[[str], CommandResult]


@dataclass
class AuthPolicy:
    """What this server demands.  Mirrors ``AuthenticationMethods`` on a real host."""

    username: str = "opuser"
    password: str | None = "bastion-password"
    #: Require a key *and then* a password, the usual shape for a
    #: bastion ("key + password").
    require_key_then_password: bool = False
    accept_any_key: bool = True
    attempts: list[str] = field(default_factory=list)


class _Interface(paramiko.ServerInterface):
    def __init__(
        self, policy: AuthPolicy, allow_forward: bool, unreachable_ports: frozenset[int]
    ) -> None:
        self.policy = policy
        self.allow_forward = allow_forward
        self.unreachable_ports = unreachable_ports
        self.exec_commands: dict[int, str] = {}
        self.forward_targets: dict[int, tuple[str, int]] = {}
        self.exec_ready = threading.Event()
        #: Channels Paramiko's own SFTP thread is serving, and will close.
        self.sftp_channels: set[int] = set()

    # -- auth -------------------------------------------------------------

    def get_allowed_auths(self, username: str) -> str:
        return "publickey,password,keyboard-interactive"

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        self.policy.attempts.append("publickey")
        if username != self.policy.username or not self.policy.accept_any_key:
            return paramiko.common.AUTH_FAILED
        if self.policy.require_key_then_password:
            # Exactly what OpenSSH sends for `AuthenticationMethods
            # publickey,password`: the key was fine, keep going.
            return paramiko.common.AUTH_PARTIALLY_SUCCESSFUL
        return paramiko.common.AUTH_SUCCESSFUL

    def check_auth_password(self, username: str, password: str) -> int:
        self.policy.attempts.append("password")
        if username == self.policy.username and password == self.policy.password:
            return paramiko.common.AUTH_SUCCESSFUL
        return paramiko.common.AUTH_FAILED

    # -- channels ---------------------------------------------------------

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.common.OPEN_SUCCEEDED
        return paramiko.common.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel: paramiko.Channel, command: bytes) -> bool:
        self.exec_commands[channel.get_id()] = command.decode("utf-8", errors="replace")
        self.exec_ready.set()
        return True

    def check_channel_subsystem_request(self, channel: paramiko.Channel, name: str) -> bool:
        # Claimed before the base class starts the thread and answers the client.
        self.sftp_channels.add(channel.get_id())
        if super().check_channel_subsystem_request(channel, name):
            return True
        self.sftp_channels.discard(channel.get_id())
        return False

    def check_channel_direct_tcpip_request(
        self, chanid: int, origin: tuple[str, int], destination: tuple[str, int]
    ) -> int:
        if not self.allow_forward:
            return paramiko.common.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
        if destination[1] in self.unreachable_ports:
            return paramiko.common.OPEN_FAILED_CONNECT_FAILED
        self.forward_targets[chanid] = destination
        return paramiko.common.OPEN_SUCCEEDED


#: Where a login starts, so where SFTP resolves a relative path.
LOGIN_FOLDER = "home/opuser"


class _OpenFile(paramiko.SFTPHandle):
    on_transfer: Callable[[int], None]

    def read(self, offset: int, length: int) -> bytes | int:
        self.on_transfer(offset)
        return super().read(offset, length)

    def write(self, offset: int, data: bytes) -> int:
        self.on_transfer(offset)
        return super().write(offset, data)

    def stat(self) -> paramiko.SFTPAttributes:
        return paramiko.SFTPAttributes.from_stat(os.fstat(self.readfile.fileno()))


class _Files(paramiko.SFTPServerInterface):
    """The part of SFTP that a put and a get need, over a folder on this machine."""

    def __init__(self, interface: _Interface, server: FakeSSHServer, root: Path) -> None:
        super().__init__(interface)
        self._server = server
        self._root = root

    def _local(self, path: str) -> Path:
        return self._root / (path.lstrip("/") if path.startswith("/") else f"{LOGIN_FOLDER}/{path}")

    def stat(self, path: str) -> paramiko.SFTPAttributes | int:
        try:
            return paramiko.SFTPAttributes.from_stat(self._local(path).stat())
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)

    def open(
        self, path: str, flags: int, attr: paramiko.SFTPAttributes
    ) -> paramiko.SFTPHandle | int:
        handle = _OpenFile(flags)
        # Kept from the opening on: after a copy is cut off the server still works through
        # what it was asked for, and that must not reach the hook of the next copy.
        handle.on_transfer = self._server.on_transfer
        try:
            handle.readfile = handle.writefile = os.fdopen(
                os.open(self._local(path), flags | getattr(os, "O_BINARY", 0)),
                "wb" if flags & os.O_WRONLY else "rb",
            )
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        return handle


class FakeSSHServer:
    """A listening SSH server that runs scripted commands and forwards TCP."""

    def __init__(
        self,
        name: str = "fake",
        *,
        responder: Responder | None = None,
        policy: AuthPolicy | None = None,
        allow_forward: bool = True,
        unreachable_ports: frozenset[int] = frozenset(),
        files: Path | None = None,
    ) -> None:
        self.name = name
        self.responder = responder or (lambda cmd: CommandResult(stdout=f"ran: {cmd}"))
        self.policy = policy or AuthPolicy()
        self.allow_forward = allow_forward
        #: Forwarding to these is refused the way a real sshd refuses when the
        #: destination does not answer.
        self.unreachable_ports = unreachable_ports
        #: The folder SFTP serves as ``/``. None offers no SFTP at all.
        self.files = files
        #: Called on the serving thread before each block of a copy moves, with the
        #: block's offset. The copy waits for it, so a test can step in at a known
        #: point and be sure that the copy is not over yet.
        self.on_transfer: Callable[[int], None] = lambda _offset: None
        self.port = 0
        self.commands: list[str] = []
        self.forwards: list[tuple[str, int]] = []
        self.forward_errors: list[str] = []
        self._socket: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()

    # -- lifecycle --------------------------------------------------------

    def start(self) -> int:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        server.settimeout(0.5)
        self._socket = server
        self.port = server.getsockname()[1]
        thread = threading.Thread(target=self._accept_loop, name=f"sshfake-{self.name}", daemon=True)
        thread.start()
        self._threads.append(thread)
        return self.port

    def stop(self) -> None:
        self._stop.set()
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None
        for thread in self._threads:
            thread.join(timeout=3)
        self._threads.clear()

    def __enter__(self) -> "FakeSSHServer":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    # -- internals --------------------------------------------------------

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            server = self._socket
            if server is None:
                return
            try:
                client, _addr = server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            thread = threading.Thread(
                target=self._serve_connection, args=(client,), daemon=True
            )
            thread.start()
            self._threads.append(thread)

    def _serve_connection(self, client: socket.socket) -> None:
        transport = paramiko.Transport(client)
        transport.add_server_key(host_key())
        if self.files is not None:
            (self.files / LOGIN_FOLDER).mkdir(parents=True, exist_ok=True)
            transport.set_subsystem_handler("sftp", paramiko.SFTPServer, _Files, self, self.files)
        interface = _Interface(self.policy, self.allow_forward, self.unreachable_ports)
        try:
            transport.start_server(server=interface)
        except paramiko.SSHException:
            transport.close()
            return

        try:
            while not self._stop.is_set() and transport.is_active():
                channel = transport.accept(timeout=0.5)
                if channel is None:
                    continue
                threading.Thread(
                    target=self._serve_channel, args=(channel, interface), daemon=True
                ).start()
        finally:
            try:
                transport.close()
            except Exception:  # noqa: BLE001
                pass

    def _serve_channel(self, channel: paramiko.Channel, interface: _Interface) -> None:
        chanid = channel.get_id()
        destination = interface.forward_targets.get(chanid)
        if destination is not None:
            self.forwards.append(destination)
            self._pump_forward(channel, destination)
            return

        # A session channel: wait briefly to be told what it is for.
        deadline = time.monotonic() + 5
        while chanid not in interface.exec_commands and time.monotonic() < deadline:
            if chanid in interface.sftp_channels:
                return
            time.sleep(0.01)

        command = interface.exec_commands.pop(chanid, None)
        if command is None:
            channel.close()
            return

        self.commands.append(command)
        result = self.responder(command)
        try:
            if result.stdout:
                channel.sendall(result.stdout.encode())
            if result.stderr:
                channel.sendall_stderr(result.stderr.encode())
            channel.send_exit_status(result.exit_status)
        except (OSError, paramiko.SSHException):
            pass
        finally:
            try:
                channel.close()
            except Exception:  # noqa: BLE001
                pass

    def _pump_forward(self, channel: paramiko.Channel, destination: tuple[str, int]) -> None:
        """Connect onward and shuttle bytes -- this is what makes hop chaining real.

        One thread per direction, because a real sshd forwards both ways at once:
        a transfer stalled one way must not stop the other. Both ends block, so a
        slow reader slows the sender down instead of losing bytes, and anything
        that does break is kept in ``forward_errors`` where a test can see it.
        """
        try:
            upstream = socket.create_connection(destination, timeout=10)
        except OSError:
            channel.close()
            return
        upstream.settimeout(None)

        def shuttle(source: Any, sink: Any) -> None:
            try:
                while data := source.recv(32768):
                    sink.sendall(data)
            except (OSError, EOFError, paramiko.SSHException) as exc:
                self.forward_errors.append(f"{type(exc).__name__}: {exc}")
            finally:
                # Either side ending ends both, and shutdown() is what wakes the
                # other thread if it is waiting in recv().
                try:
                    upstream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    channel.close()
                except EOFError:  # the client hung up first
                    pass

        inbound = threading.Thread(target=shuttle, args=(upstream, channel), daemon=True)
        inbound.start()
        shuttle(channel, upstream)
        inbound.join()
        upstream.close()
