"""What ``mstsc`` is told when ``ac rdp`` launches it.

Everything runs for real up to the two Windows programs: ``mstsc`` and
``cmdkey`` are replaced at the process boundary, so these run on any platform.
The .rdp file is read while the stand-in ``mstsc`` starts, because that is the
only moment it matters: ``cleanup()`` deletes it afterwards.
"""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from access_control.transport import interactive

ENDPOINT = "127.0.0.1:53001"
USERNAME = "CORP\\opuser"
PASSWORD = "windows-secret-password"


class Windows:
    """The two programs ``launch_rdp`` starts, and what each was given."""

    def __init__(self) -> None:
        self.rdp_settings: dict[str, str] = {}
        self.rdp_text = ""
        self.mstsc_argv: list[str] = []
        self.cmdkey_calls: list[list[str]] = []

    def popen(self, argv: list[str], **_kwargs: Any) -> "Windows":
        self.mstsc_argv = argv
        self.rdp_text = Path(argv[1]).read_text(encoding="utf-8")
        # "username:s:CORP\\opuser" -> {"username": "CORP\\opuser"}
        for line in self.rdp_text.splitlines():
            name, _type, value = line.split(":", 2)
            self.rdp_settings[name] = value
        return self

    def wait(self, timeout: float | None = None) -> int:
        """The operator closed the RDP window."""
        return 0

    def run(self, argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.cmdkey_calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")


@pytest.fixture
def windows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Windows:
    fake = Windows()
    monkeypatch.setattr(interactive, "_windows_only", lambda tool: None)
    monkeypatch.setattr(interactive.shutil, "which", lambda name: name)
    # The module's own name, not the shared subprocess module: other code starts
    # programs too (platform.platform() runs uname on Linux).
    programs = SimpleNamespace(
        Popen=fake.popen,
        run=fake.run,
        SubprocessError=subprocess.SubprocessError,
        TimeoutExpired=subprocess.TimeoutExpired,
    )
    monkeypatch.setattr(interactive, "subprocess", programs)
    monkeypatch.setattr(interactive, "RDP_READY_GRACE_S", 0)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    return fake


class TestRdpFile:
    def test_without_staging_the_account_is_named_and_windows_asks_for_the_password(
        self, windows: Windows
    ) -> None:
        """Left unnamed, mstsc offers whichever account it used last, or the
        signed-in user's own PIN, and the sign-in fails."""
        session = interactive.launch_rdp(ENDPOINT, target_label="win-app01", username=USERNAME)
        session.cleanup()

        assert windows.rdp_settings["full address"] == ENDPOINT
        assert windows.rdp_settings["username"] == USERNAME
        assert windows.rdp_settings["prompt for credentials"] == "1"
        assert windows.cmdkey_calls == []

    def test_with_staging_the_stored_password_is_used_without_asking(
        self, windows: Windows
    ) -> None:
        session = interactive.launch_rdp(
            ENDPOINT,
            target_label="win-app01",
            username=USERNAME,
            password=PASSWORD,
            stage_credentials=True,
        )
        session.cleanup()

        assert windows.rdp_settings["username"] == USERNAME
        assert windows.rdp_settings["prompt for credentials"] == "0"

    @pytest.mark.parametrize("stage", [False, True])
    def test_the_password_is_never_in_the_file_or_on_the_mstsc_command_line(
        self, windows: Windows, stage: bool
    ) -> None:
        session = interactive.launch_rdp(
            ENDPOINT,
            target_label="win-app01",
            username=USERNAME,
            password=PASSWORD,
            stage_credentials=stage,
        )
        session.cleanup()

        assert PASSWORD not in windows.rdp_text
        assert "password" not in windows.rdp_text.lower()
        assert PASSWORD not in " ".join(windows.mstsc_argv)

    def test_a_node_with_no_username_leaves_the_account_to_windows(
        self, windows: Windows
    ) -> None:
        session = interactive.launch_rdp(ENDPOINT, target_label="win-app01", username=None)
        session.cleanup()

        assert "username" not in windows.rdp_settings
        assert windows.rdp_settings["prompt for credentials"] == "1"


class TestCleanup:
    def _launch_staged(self) -> interactive.RdpSession:
        return interactive.launch_rdp(
            ENDPOINT,
            target_label="win-app01",
            username=USERNAME,
            password=PASSWORD,
            stage_credentials=True,
        )

    def _assert_nothing_left(self, windows: Windows, tmp_path: Path) -> None:
        assert [call[1] for call in windows.cmdkey_calls] == [
            f"/generic:TERMSRV/{ENDPOINT}",
            f"/delete:TERMSRV/{ENDPOINT}",
        ]
        assert list(tmp_path.glob("ac-rdp-*")) == []

    def test_closing_the_window_removes_the_file_and_the_staged_credential(
        self, windows: Windows, tmp_path: Path
    ) -> None:
        self._launch_staged().cleanup()
        self._assert_nothing_left(windows, tmp_path)

    @pytest.mark.parametrize("interruption", [KeyboardInterrupt, OSError])
    def test_an_interrupted_launch_removes_them_too(
        self,
        windows: Windows,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        interruption: type[BaseException],
    ) -> None:
        """Ctrl-C lands in the pause after mstsc starts. The caller never gets the
        session back, so nobody else can remove a password left in cmdkey."""

        def interrupt(_seconds: float) -> None:
            raise interruption

        monkeypatch.setattr(interactive, "time", SimpleNamespace(sleep=interrupt))
        with pytest.raises(interruption):
            self._launch_staged()
        self._assert_nothing_left(windows, tmp_path)
