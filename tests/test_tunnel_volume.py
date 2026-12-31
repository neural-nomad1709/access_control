"""A forward must carry RDP-sized traffic without losing a byte.

RDP screen updates arrive in bursts far larger than a socket buffer, and the
client drains them at its own pace. These push 16 MiB through a real
``LocalTunnel`` over a real SSH channel to a deliberately slow reader.

``tunnel.errors`` is asserted before anything is closed: only ``LocalTunnel``
writes to it, so an entry there is the tunnel's own fault and not the test's. The
fake bastion's own ``forward_errors`` is asserted beside it, so a fault in the fake
cannot pass for one either.
"""

from __future__ import annotations

import hashlib
import os
import socket
import textwrap
import threading
import time
from pathlib import Path
from typing import Callable, Iterator

import pytest

from access_control.config import load_inventory
from access_control.credentials import CredentialStore
from access_control.transport.ssh import SSHHop, connect_chain
from access_control.transport.tunnel import LocalTunnel
from sshfake import AuthPolicy, FakeSSHServer
from test_e2e import BASTION_PASSWORD, ScriptedPrompter

PAYLOAD = os.urandom(16 * 1024 * 1024)
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()
SMALL_BUFFER = 8192
#: Long enough for the sender to fill every buffer on the way to a reader that
#: has not started reading.
STALL_S = 1.0


@pytest.fixture
def bastion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeSSHServer]:
    monkeypatch.setenv("AC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AC_KNOWN_HOSTS", str(tmp_path / "known_hosts"))
    monkeypatch.setenv("AC_HOST_KEY_POLICY", "accept-new")
    with FakeSSHServer(policy=AuthPolicy(password=BASTION_PASSWORD)) as server:
        yield server


@pytest.fixture
def hop(bastion: FakeSSHServer, tmp_path: Path) -> Iterator[SSHHop]:
    path = tmp_path / "inventory.yaml"
    path.write_text(
        textwrap.dedent(
            f"""
            hops:
              bastion1:
                kind: ssh
                user: opuser
                description: Test bastion
                auth: {{method: password}}
                via: {{from: local, hostname: 127.0.0.1, port: {bastion.port}, protocol: ssh, preestablished: false}}
            hosts:
              app01:
                kind: linux
                user: opuser
                auth: {{method: password}}
                via: {{from: bastion1, hostname: 192.0.2.10, port: 22, protocol: ssh}}
            """
        ),
        encoding="utf-8",
    )
    creds = CredentialStore(prompter=ScriptedPrompter({"Test bastion": BASTION_PASSWORD}))
    [connected] = connect_chain([load_inventory(path).hop("bastion1")], creds)
    yield connected
    connected.close()


class Destination:
    """The machine behind the bastion: one connection, handled by ``serve``."""

    def __init__(self, serve: Callable[[socket.socket], None]) -> None:
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # Set before listen(), so the accepted connection inherits it.
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SMALL_BUFFER)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self.port = self._listener.getsockname()[1]
        #: Held open after ``serve`` returns, so a finished sender does not end
        #: the connection while bytes are still on their way.
        self.done = threading.Event()
        self._thread = threading.Thread(target=self._run, args=(serve,), daemon=True)

    def _run(self, serve: Callable[[socket.socket], None]) -> None:
        connection, _addr = self._listener.accept()
        with connection:
            try:
                serve(connection)
            except OSError:
                pass  # the forward died; the test reports why from tunnel.errors
            self.done.wait(timeout=60)

    def __enter__(self) -> "Destination":
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.done.set()
        self._listener.close()
        self._thread.join(timeout=10)


def slow_client(port: int) -> socket.socket:
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SMALL_BUFFER)
    client.settimeout(60)
    client.connect(("127.0.0.1", port))
    return client


def send_in_pieces(sock: socket.socket) -> None:
    """One huge send proves nothing about blocking: Windows takes it whole and
    returns at once."""
    try:
        for start in range(0, len(PAYLOAD), SMALL_BUFFER):
            sock.sendall(PAYLOAD[start : start + SMALL_BUFFER])
    except OSError:
        pass  # expected: the connection goes away underneath it


def read_slowly(sock: socket.socket, into: list[str]) -> None:
    """Pause, then read the whole payload; leaves its digest in ``into``."""
    time.sleep(STALL_S)
    digest, received = hashlib.sha256(), 0
    try:
        while received < len(PAYLOAD):
            data = sock.recv(65536)
            if not data:
                break
            digest.update(data)
            received += len(data)
    except OSError:
        pass
    into.append(digest.hexdigest())


def test_a_burst_to_a_slow_client_arrives_whole(hop: SSHHop, bastion: FakeSSHServer) -> None:
    """Screen updates: the server sends faster than the client reads."""
    got: list[str] = []
    with (
        Destination(lambda conn: conn.sendall(PAYLOAD)) as server,
        LocalTunnel(hop, "127.0.0.1", server.port) as tunnel,
        slow_client(tunnel.local_port) as client,
    ):
        read_slowly(client, got)
        assert (tunnel.errors, bastion.forward_errors) == ([], [])
    assert got == [DIGEST]


def test_a_burst_to_a_slow_server_arrives_whole(hop: SSHHop, bastion: FakeSSHServer) -> None:
    """Clipboard and drive traffic: the client sends faster than the server reads."""
    got: list[str] = []
    finished = threading.Event()

    def serve(conn: socket.socket) -> None:
        read_slowly(conn, got)
        finished.set()

    with (
        Destination(serve) as server,
        LocalTunnel(hop, "127.0.0.1", server.port) as tunnel,
        slow_client(tunnel.local_port) as client,
    ):
        try:
            client.sendall(PAYLOAD)
        except OSError:
            pass  # reported below, with the reason
        finished.wait(timeout=60)
        assert (tunnel.errors, bastion.forward_errors) == ([], [])
    assert got == [DIGEST]


def test_bursts_both_ways_at_once_arrive_whole(hop: SSHHop, bastion: FakeSSHServer) -> None:
    """Each end reads and writes independently, as an RDP client and server do."""
    at_server: list[str] = []
    at_client: list[str] = []
    finished = threading.Event()

    def exchange(sock: socket.socket, into: list[str]) -> None:
        reader = threading.Thread(target=read_slowly, args=(sock, into), daemon=True)
        reader.start()
        try:
            sock.sendall(PAYLOAD)
        except OSError:
            pass  # reported below, with the reason
        reader.join(timeout=60)

    def serve(conn: socket.socket) -> None:
        exchange(conn, at_server)
        finished.set()

    with (
        Destination(serve) as server,
        LocalTunnel(hop, "127.0.0.1", server.port) as tunnel,
        slow_client(tunnel.local_port) as client,
    ):
        exchange(client, at_client)
        finished.wait(timeout=60)
        assert (tunnel.errors, bastion.forward_errors) == ([], [])
    assert (at_client, at_server) == ([DIGEST], [DIGEST])


class TestStoppingWhileBlocked:
    """Blocking sends wait for the reader, so a reader that never comes must not
    hold up whoever is closing the tunnel."""

    def test_stop_returns_while_a_send_is_waiting_for_the_client(self, hop: SSHHop) -> None:
        sent = threading.Event()

        def serve(conn: socket.socket) -> None:
            send_in_pieces(conn)
            sent.set()

        with (
            Destination(serve) as server,
            LocalTunnel(hop, "127.0.0.1", server.port) as tunnel,
            slow_client(tunnel.local_port),
        ):
            time.sleep(STALL_S)
            # An idle worker is alive too; the server being held up is what shows
            # that this one is stuck in its send.
            [worker] = tunnel._workers
            assert worker.is_alive() and not sent.is_set(), "the send never blocked"
            started = time.monotonic()
            tunnel.stop()
            assert time.monotonic() - started < 5
            assert not tunnel.active

    def test_a_send_waiting_for_the_server_ends_with_the_hop(self, hop: SSHHop) -> None:
        with (
            Destination(lambda conn: None) as server,  # accepts, never reads
            LocalTunnel(hop, "127.0.0.1", server.port) as tunnel,
            slow_client(tunnel.local_port) as client,
        ):
            sender = threading.Thread(target=send_in_pieces, args=(client,), daemon=True)
            sender.start()
            time.sleep(STALL_S)
            [worker] = tunnel._workers
            assert worker.is_alive() and sender.is_alive(), "the send never blocked"

            hop.close()

            worker.join(timeout=5)
            sender.join(timeout=5)
            assert not worker.is_alive() and not sender.is_alive()
