"""Copies and tunnels that overlap, get interrupted, and come and go.

The session is the thing to protect: it holds every password the operator typed,
so nothing done with it may hang it, drop it, or leave threads, sockets and files
behind.
"""

from __future__ import annotations

import _thread
import gc
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator

import paramiko
import pytest
from paramiko.sftp import CMD_READ

from access_control.errors import AccessControlError
from access_control.session import Session
from sshfake import FakeSSHServer
from test_file_copy import (  # noqa: F401 - fixtures
    CONTENT,
    bastion,
    config_dir,
    connected,
    copies,
    local_file,
    target,
)
from test_rdp_through_bastion import EchoServer, round_trip
from test_tunnel_volume import DIGEST, PAYLOAD, Destination, read_slowly, slow_client

BIG = os.urandom(24 * 1024 * 1024)
#: Longer than any of these copies takes, so a hang fails instead of hanging.
PATIENCE_S = 30
#: How long an operator should have to wait for a Ctrl-C to be noticed, with room
#: for a busy machine.
REACTION_S = 5


def run_together(jobs: list[threading.Thread]) -> None:
    for job in jobs:
        job.start()
    deadline = time.monotonic() + PATIENCE_S
    for job in jobs:
        job.join(timeout=max(0.0, deadline - time.monotonic()))
    assert [job.name for job in jobs if job.is_alive()] == [], "still running"


def open_sockets() -> int:
    return sum(
        1 for thing in gc.get_objects() if type(thing) is socket.socket and thing.fileno() != -1
    )


def wait_for_quiet(threads: set[threading.Thread], sockets: int) -> None:
    """Both back to what they were, once the far ends have noticed."""
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        left_over, still_open = set(threading.enumerate()) - threads, open_sockets() - sockets
        if not left_over and still_open <= 0:
            return
        time.sleep(0.05)
    raise AssertionError(f"left behind: threads {left_over}, sockets {still_open}")


def interrupt(
    server: FakeSSHServer, copy: Callable[[], None], after: int
) -> BaseException | None:
    """Run ``copy`` on this thread, with a real Ctrl-C once ``after`` bytes have moved.

    The server sends the Ctrl-C and then keeps the rest of the file back until this
    thread has reacted, so the copy cannot be over first: on Windows a waiting
    thread may take a moment to notice. Returns how the copy ended; a Ctrl-C that
    nothing reacts to counts as a ``TimeoutError``.

    Should the copy end for another reason, the Ctrl-C is called off, or caught here
    if it is already on its way. Anywhere else it would stop the whole test run.
    """
    lock, over = threading.Lock(), threading.Event()
    due = [_thread.interrupt_main]
    ignored: list[BaseException] = []

    def send_once(offset: int) -> None:
        if offset < after:
            return
        with lock:
            if due:
                due.pop()()
        if not over.wait(timeout=REACTION_S):
            ignored.append(TimeoutError("nothing reacted to the Ctrl-C"))

    ended: BaseException | None = None
    server.on_transfer = send_once
    try:
        try:
            copy()
        except BaseException as exc:  # noqa: BLE001 - handed to the test
            ended = exc
        with lock:
            due.clear()
        time.sleep(0.05)
    except KeyboardInterrupt:
        pass
    finally:
        over.set()
        server.on_transfer = lambda _offset: None
    return ignored[0] if ignored else ended


@pytest.fixture
def echo() -> Iterator[EchoServer]:
    server = EchoServer()
    yield server
    server.close()


def test_copies_at_the_same_time_do_not_disturb_each_other(
    connected: Session, tmp_path: Path, local_file: Path  # noqa: F811
) -> None:
    """Two windows can each run ``ac upload`` while the prompt runs ``:upload``."""
    intact: list[bool] = []

    def there_and_back(worker: int) -> None:
        for turn in range(5):
            name = f"{worker}-{turn}"
            connected.upload(str(local_file), f"/tmp/{name}")
            connected.fetch(f"/tmp/{name}", str(tmp_path / name))
            intact.append((tmp_path / name).read_bytes() == CONTENT)

    run_together(
        [threading.Thread(target=there_and_back, args=(n,), daemon=True) for n in range(4)]
    )

    assert intact == [True] * 20
    assert [r["result"] for r in copies(connected)] == ["SUCCESS"] * 40


@pytest.mark.parametrize("way", ["upload", "download"])
# A thread that dies of the closed channel prints a traceback at the operator.
@pytest.mark.filterwarnings("error::pytest.PytestUnhandledThreadExceptionWarning")
def test_ctrl_c_in_the_middle_of_a_copy_costs_only_that_copy(
    way: str, connected: Session, target: FakeSSHServer, tmp_path: Path  # noqa: F811
) -> None:
    """A real interrupt, delivered to the main thread while bytes are moving."""
    here, there = tmp_path / "big", tmp_path / "lin-app01/tmp/big"
    (here if way == "upload" else there).write_bytes(BIG)
    partial = (there if way == "upload" else here).parent
    before, sockets = set(threading.enumerate()), open_sockets()

    for part in range(1, 6):
        name = f"part{part}"

        def copy(name: str = name) -> None:
            if way == "upload":
                connected.upload(str(here), f"/tmp/{name}")
            else:
                connected.fetch("/tmp/big", str(partial / name))

        ended = interrupt(target, copy, after=part * 1024 * 1024)
        assert isinstance(ended, KeyboardInterrupt), ended
        assert connected.active, f"the session was lost at interrupt {part}"

    if way == "upload":
        connected.upload(str(here), "/tmp/whole")
    else:
        connected.fetch("/tmp/big", str(partial / "whole"))
    assert (partial / "whole").read_bytes() == BIG
    assert [r["result"] for r in copies(connected)] == ["FAILURE"] * 5 + ["SUCCESS"]
    wait_for_quiet(before, sockets)
    # Open handles would stop Windows deleting these.
    for part in range(1, 6):
        (partial / f"part{part}").unlink()


@pytest.mark.parametrize("way", ["upload", "download"])
@pytest.mark.filterwarnings("error::pytest.PytestUnhandledThreadExceptionWarning")
def test_losing_the_server_in_the_middle_of_a_copy_is_a_recorded_failure(
    way: str, connected: Session, target: FakeSSHServer, tmp_path: Path  # noqa: F811
) -> None:
    here, there = tmp_path / "big", tmp_path / "lin-app01/tmp/big"
    (here if way == "upload" else there).write_bytes(BIG)
    failures: list[AccessControlError] = []

    def copy() -> None:
        try:
            if way == "upload":
                connected.upload(str(here), "/tmp/big")
            else:
                connected.fetch("/tmp/big", str(here))
        except AccessControlError as exc:
            failures.append(exc)

    def pull_the_plug(offset: int) -> None:
        if offset >= 1024 * 1024:
            target.stop()

    target.on_transfer = pull_the_plug
    run_together([threading.Thread(target=copy, daemon=True)])

    assert len(failures) == 1 and "/tmp/big" in str(failures[0])
    assert [r["result"] for r in copies(connected)] == ["FAILURE"]
    assert not connected.active


@pytest.mark.parametrize("broken", [OSError("Socket is closed"), EOFError()], ids=repr)
def test_a_download_whose_connection_dies_prints_no_traceback(
    broken: Exception,
    connected: Session,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Paramiko asks for the blocks on a thread of its own, and depending on the
    moment that thread meets a closed channel or a dead connection. Both are
    raised here on purpose, where it would meet them."""
    (tmp_path / "lin-app01/tmp/big").write_bytes(BIG)
    tracebacks: list[threading.ExceptHookArgs] = []
    monkeypatch.setattr(threading, "excepthook", tracebacks.append)
    before = set(threading.enumerate())
    send = paramiko.SFTPClient._async_request
    met: list[str] = []

    def connection_dies(self: paramiko.SFTPClient, fileobj: Any, t: int, *args: Any) -> int:
        if t == CMD_READ and isinstance(fileobj, paramiko.SFTPFile):
            met.append(threading.current_thread().name)
            self.get_channel().get_transport().close()
            raise broken
        return send(self, fileobj, t, *args)

    monkeypatch.setattr(paramiko.SFTPClient, "_async_request", connection_dies)

    with pytest.raises(AccessControlError, match="/tmp/big"):
        connected.fetch("/tmp/big", str(tmp_path / "big"))

    deadline = time.monotonic() + 5
    while set(threading.enumerate()) - before and time.monotonic() < deadline:
        time.sleep(0.02)
    assert met, "the read-ahead thread never ran"
    assert [args.exc_type for args in tracebacks] == []


def test_many_connections_share_a_tunnel_without_mixing_bytes(
    connected: Session, echo: EchoServer  # noqa: F811
) -> None:
    """A browser or a database client opens several at once, unlike ``mstsc``."""
    tunnel = connected.open_tunnel("127.0.0.1", echo.port)
    before, sockets = set(threading.enumerate()), open_sockets()
    intact: list[bool] = []

    def talk() -> None:
        for _turn in range(8):
            message = os.urandom(32768)
            intact.append(round_trip(int(tunnel.local_port or 0), message) == message)

    run_together([threading.Thread(target=talk, daemon=True) for _ in range(12)])

    assert intact == [True] * 96
    assert tunnel.connections == 96 and tunnel.errors == []
    wait_for_quiet(before, sockets)


def test_tunnels_opened_and_closed_over_and_over_leave_nothing(
    connected: Session, echo: EchoServer  # noqa: F811
) -> None:
    before, sockets = set(threading.enumerate()), open_sockets()

    for _turn in range(30):
        tunnel = connected.open_tunnel("127.0.0.1", echo.port)
        assert round_trip(int(tunnel.local_port or 0)) != b""
        tunnel.stop()
        assert tunnel.errors == []

    wait_for_quiet(before, sockets)
    assert connected.active


def test_copies_run_beside_a_tunnel_carrying_a_burst_each_way(
    connected: Session, tmp_path: Path, local_file: Path  # noqa: F811
) -> None:
    """They share one SSH connection, so either could starve or corrupt the other."""
    at_server: list[str] = []
    at_client: list[str] = []
    copied: list[bool] = []
    finished = threading.Event()

    def serve(connection: socket.socket) -> None:
        reader = threading.Thread(target=read_slowly, args=(connection, at_server), daemon=True)
        reader.start()
        connection.sendall(PAYLOAD)
        reader.join(timeout=PATIENCE_S)
        finished.set()

    def copy_until_the_burst_is_over() -> None:
        while not finished.is_set():
            connected.upload(str(local_file), "/tmp/check.sh")
            connected.fetch("/tmp/check.sh", str(tmp_path / "back.sh"))
            copied.append((tmp_path / "back.sh").read_bytes() == CONTENT)

    with Destination(serve) as server:
        tunnel = connected.open_tunnel("127.0.0.1", server.port)
        with slow_client(int(tunnel.local_port or 0)) as client:
            run_together(
                [
                    threading.Thread(target=read_slowly, args=(client, at_client), daemon=True),
                    threading.Thread(target=client.sendall, args=(PAYLOAD,), daemon=True),
                    threading.Thread(target=copy_until_the_burst_is_over, daemon=True),
                ]
            )
            assert tunnel.errors == []

    assert (at_client, at_server) == ([DIGEST], [DIGEST])
    assert len(copied) > 1 and all(copied)
