"""The prompt an operator drives a live session from.

``ac connect`` used to open the path and then block on a socket, printing
"Connected. Leave this window open."  That window was authenticated, held every
password, and did nothing -- so an operator who wanted to look at the machine
opened a *second* connection and typed the passwords again.

This module gives that window a prompt.  It always names the machine the next
command will reach, because the whole point of a bastion chain is that "where am
I?" is not obvious, and a session that has fallen back to a hop looks exactly
like one that has not::

    appuser@192.0.2.29 [bastion1] $
    operator@bastion-staging.example.net [bastion-staging · FALLBACK] $

Commands run through the same audited channel everything else uses, with the
same catastrophic-command deny-list applied.  This is not a replacement for
``ac shell``: that hands you the system ``ssh`` client and a real TTY, so it is
what you want for anything full-screen.  This is for the checks you run *while*
holding a session -- and, when the target leg failed, for diagnosing the hop.
"""

from __future__ import annotations

import os
import posixpath
import shlex
from pathlib import Path
from typing import Any, Callable

from rich.console import Console

from .errors import AccessControlError, CommandBlocked, PermissionRequired
from .redact import redact
from .safety import check as safety_check
from .session import Session

DEFAULT_TIMEOUT_S = 300

HELP = """\
Type a command and it runs on the machine named in the prompt.

  :help / ?        this text
  :status          session id, route, idle timer, audit file
  :where           which machine the prompt is on, and why
  :route           the full hop chain, verbatim from inventory.yaml
  :retry           re-attempt the target leg (only when held at a hop)
  :timeout <secs>  per-command timeout (default 300)
  :upload <local> <remote>
                   copy a file to the machine named in the prompt
  :download <remote> <local>
                   copy a file from it
  :approve         list approvals an agent is waiting on
  :approve <id>    grant one (:deny <id> refuses it) -- receipted, named
  :exit / :quit    close the session and wipe credentials

Ctrl-C abandons the line you are typing. Ctrl-D closes the session.
`cd` is remembered between commands on POSIX hosts; nothing else is -- each
command is its own channel, so shell variables and background jobs do not
survive. A relative remote path in a copy starts from that folder too. Put
quotes round a path that contains spaces.\
"""


def _prompt_markup(session: Session) -> str:
    """``user@address [node] $`` -- coloured, and loud when it is a fallback."""
    node = session.current_node
    where = f"[bold cyan]{session.prompt_label}[/bold cyan]"
    if session.degraded:
        tag = f"[bold yellow]\\[{node.id} · FALLBACK][/bold yellow]"
    else:
        tag = f"[dim]\\[{node.id}][/dim]"
    sigil = ">" if node.is_windows else "$"
    return f"{where} {tag} {sigil} "


class OperatorShell:
    """A read-eval-print loop over one live :class:`~.session.Session`."""

    def __init__(self, session: Session, console: Console, err: Console) -> None:
        self.session = session
        self.console = console
        self.err = err
        self.timeout_s = DEFAULT_TIMEOUT_S
        #: Working directory, carried between commands on POSIX hosts.  Each
        #: exec opens its own channel, so a bare `cd` would otherwise vanish.
        self.cwd: str | None = None

    # -- loop -------------------------------------------------------------

    def run(self) -> str:
        """Drive the session until the operator leaves.  Returns a close status."""
        self.console.print(
            "[dim]Type :help for the prompt's own commands, :exit to close the "
            "session.[/dim]"
        )
        while True:
            if not self.session.active:
                self.err.print(
                    "[yellow]the session is no longer active "
                    "(dropped, or idle past its timeout)[/yellow]"
                )
                return "disconnected"
            try:
                line = self.console.input(_prompt_markup(self.session))
            except KeyboardInterrupt:
                self.console.print("[dim]^C  (:exit closes the session)[/dim]")
                continue
            except EOFError:
                self.console.print()
                return "closed"

            line = line.strip()
            if not line:
                continue
            if line.startswith(":") or line in ("?", "help", "exit", "quit"):
                if self._meta(line.lstrip(":")):
                    return "closed"
                continue
            self._execute(line)

    # -- meta commands ----------------------------------------------------

    def _meta(self, line: str) -> bool:
        """Handle a ``:`` command.  Returns True when the session should close."""
        # No escape character: a backslash here is part of a Windows path.
        lexer = shlex.shlex(line, posix=True)
        lexer.whitespace_split, lexer.escape, lexer.commenters = True, "", ""
        try:
            parts = list(lexer) or [""]
        except ValueError:
            self.err.print("[yellow]unmatched quote in that line; nothing was done[/yellow]")
            return False
        name, args = parts[0].lower(), parts[1:]

        if name in ("exit", "quit", "q"):
            return True
        if name in ("help", "?", "h"):
            self.console.print(HELP)
        elif name == "status":
            self._show_status()
        elif name == "where":
            self._show_where()
        elif name == "route":
            self.console.print(self.session.route.describe_verbose())
        elif name == "retry":
            self._retry()
        elif name == "timeout":
            self._set_timeout(args)
        elif name == "approve":
            self._resolve_approval(args, "allow")
        elif name == "deny":
            self._resolve_approval(args, "deny")
        elif name == "upload":
            self._upload(args)
        elif name == "download":
            self._download(args)
        else:
            self.err.print(f"[yellow]unknown prompt command ':{name}' -- try :help[/yellow]")
        return False

    def _show_status(self) -> None:
        status: dict[str, Any] = self.session.status()
        for field in (
            "session_id",
            "host_id",
            "current_node",
            "route",
            "connected",
            "idle_s",
            "expires_in_s",
            "log_file",
        ):
            if status.get(field) is not None:
                self.console.print(f"  {field:<14} {status[field]}")

    def _show_where(self) -> None:
        node = self.session.current_node
        self.console.print(f"  machine   {node.id}  ({self.session.prompt_label})")
        if node.description:
            self.console.print(f"  described {node.description}")
        if self.session.degraded:
            self.console.print(
                f"  [yellow]This is a FALLBACK.[/yellow] The leg to "
                f"'{self.session.host_id}' failed:\n"
                f"    {redact(self.session.degraded_reason or '')}\n"
                f"  Fix the far end, then :retry -- the hops below stay authenticated, "
                f"so it costs no password."
            )
        else:
            self.console.print(f"  target    yes -- this is {self.session.host_id}")

    def _retry(self) -> None:
        if not self.session.degraded:
            self.console.print(
                f"[dim]already on {self.session.host_id}; nothing to retry[/dim]"
            )
            return
        self.console.print(f"Re-attempting the leg to {self.session.host_id} ...")
        if self.session.retry_target():
            self.console.print(f"[green]connected[/green] -- now on {self.session.host_id}")
            self.cwd = None
        else:
            self.err.print(
                f"[red]still unreachable:[/red] "
                f"{redact(self.session.degraded_reason or '')}"
            )

    def _set_timeout(self, args: list[str]) -> None:
        if not args:
            self.console.print(f"  timeout   {self.timeout_s}s")
            return
        try:
            value = int(args[0])
        except ValueError:
            self.err.print("[yellow]:timeout takes a number of seconds[/yellow]")
            return
        if value <= 0:
            self.err.print("[yellow]:timeout must be positive[/yellow]")
            return
        self.timeout_s = value
        self.console.print(f"  timeout   {self.timeout_s}s")

    # -- what only a person may do ----------------------------------------

    def _human_only(self, refused: str) -> bool:
        """Is a person holding this prompt?  Says what is refused when not.

        An approval by the wrong hand: `ac connect` was started inside an agent
        harness, so whatever types here may be the agent, resolving the request
        its own gated run filed.
        """
        if not getattr(self.session, "agent_held_prompt", False):
            return True
        self.err.print(
            f"[red]this prompt was started inside an agent harness; {refused} from "
            f"it. Open the session from your own terminal.[/red]"
        )
        return False

    # -- approvals (D3: the human at this prompt is usually the approver) ---

    def _resolve_approval(self, args: list[str], decision: str) -> None:
        if not self._human_only("approvals cannot be resolved"):
            return
        gatekeeper = getattr(self.session, "gatekeeper", None)
        if gatekeeper is None or not hasattr(gatekeeper, "pending_approvals"):
            self.err.print(
                "[yellow]no governance plane is attached to this session; "
                "there is nothing to approve here[/yellow]"
            )
            return
        if not args:
            pending = gatekeeper.pending_approvals()
            if not pending:
                self.console.print("[dim]no approvals waiting[/dim]")
                return
            for row in pending:
                remaining = row.get("remaining_s")
                lapse = f", lapses in {int(remaining)}s" if remaining is not None else ""
                # markup=False: the commands are full of square brackets, and
                # the approver must see them verbatim.
                self.console.print(
                    f"  {row['request_id']}  {row['tool']}  ({row['actor']}{lapse})",
                    markup=False,
                )
                if row.get("detail"):
                    self.console.print(str(row["detail"]), markup=False)
                self.console.print(
                    f"    :approve {row['request_id']}   or   :deny {row['request_id']}",
                    markup=False,
                )
            return
        request_id = args[0]
        resolver = f"user:{os.environ.get('USERNAME') or os.environ.get('USER') or 'operator'}"
        if gatekeeper.resolve_approval(request_id, decision, by=resolver):
            verb = "approved" if decision == "allow" else "denied"
            self.console.print(f"[green]{verb}[/green] {request_id} as {resolver}")
            audit = getattr(self.session, "audit", None)
            if audit is not None:
                # emit(), not action(): the trail records who resolved it
                # without a second receipt going to an external ledger.
                audit.emit(
                    "approval.resolved",
                    request_id=request_id,
                    decision=decision,
                    resolved_by=resolver,
                )
        else:
            self.err.print(
                f"[red]could not resolve {request_id}[/red] -- unknown, already "
                f"resolved, or lapsed (a lapsed request is a denial and stays one)"
            )

    # -- copying a file ---------------------------------------------------

    def _upload(self, args: list[str]) -> None:
        if not self._human_only("files cannot be copied"):
            return
        if len(args) != 2:
            self.err.print("[yellow]usage: :upload <local file> <remote path>[/yellow]")
            return
        local, remote = str(Path(args[0]).resolve()), self._remote_path(args[1])
        done = f"uploaded to {self.session.current_node.id}: {remote}"
        self._copy(self.session.upload, local, remote, done)

    def _download(self, args: list[str]) -> None:
        if not self._human_only("files cannot be copied"):
            return
        if len(args) != 2:
            self.err.print("[yellow]usage: :download <remote file> <local path>[/yellow]")
            return
        remote, local = self._remote_path(args[0]), str(Path(args[1]).resolve())
        done = f"downloaded from {self.session.current_node.id}: {local}"
        self._copy(self.session.fetch, remote, local, done)

    def _copy(self, copy: Callable[..., None], source: str, destination: str, done: str) -> None:
        """Run one copy.  Nothing that stops it may take the session down too."""
        # markup=False throughout: a path may contain square brackets.
        try:
            copy(source, destination, allow_degraded=True)
        except AccessControlError as exc:
            self.err.print(str(exc), style="red", markup=False)
        except KeyboardInterrupt:
            self.err.print(
                f"^C -- copy stopped. A partial file may remain at {destination}",
                style="yellow",
                markup=False,
            )
        else:
            self.console.print(done, markup=False, highlight=False)

    def _remote_path(self, path: str) -> str:
        """SFTP starts in the login folder; a relative path means the prompt's."""
        if self.cwd is None or self.session.current_node.is_windows:
            return path
        return posixpath.join(self.cwd, path)

    # -- running a command ------------------------------------------------

    def _execute(self, line: str) -> None:
        try:
            # The prompt is a human at a keyboard, so a CONFIRM-level command is
            # theirs to make -- but the never-run list still holds.  It exists
            # for the commands nobody means to type.
            safety_check(line, confirmed=True)
        except CommandBlocked as exc:
            self.err.print(f"[bold red]blocked:[/bold red] {exc}")
            if self.session.audit:
                self.session.audit.action(
                    "COMMAND_BLOCKED",
                    source="operator-prompt",
                    target=self.session.current_node.id,
                    result="BLOCKED",
                    command=line,
                )
            return
        except PermissionRequired:  # pragma: no cover - confirmed=True precludes it
            pass

        if self._absorb_cd(line):
            return

        try:
            result = self.session.exec(
                self._with_cwd(line), timeout_s=self.timeout_s, allow_degraded=True
            )
        except AccessControlError as exc:
            self.err.print(f"[red]{exc}[/red]")
            return
        except KeyboardInterrupt:
            # The remote command keeps running; the channel is torn down when
            # the session closes.  Say so rather than implying it was killed.
            self.err.print(
                "[yellow]^C -- stopped waiting. The command may still be running "
                "on the remote host.[/yellow]"
            )
            return

        self._report(line, result)

    def _report(self, line: str, result: Any) -> None:
        if result.stdout:
            self.console.print(redact(result.stdout).rstrip("\n"), markup=False, highlight=False)
        if result.stderr:
            self.err.print(redact(result.stderr).rstrip("\n"), markup=False, highlight=False)
        if result.timed_out:
            self.err.print(
                f"[yellow]timed out after {self.timeout_s}s "
                f"(raise it with :timeout <secs>)[/yellow]"
            )
        elif result.exit_code:
            self.err.print(f"[yellow]exit {result.exit_code}[/yellow]")

        if self.session.audit:
            self.session.audit.action(
                "COMMAND",
                source="operator-prompt",
                target=self.session.current_node.id,
                result="SUCCESS" if result.exit_code == 0 else "FAILURE",
                command=line,
                exit_code=result.exit_code,
                degraded=self.session.degraded,
            )

    # -- working directory ------------------------------------------------

    def _with_cwd(self, line: str) -> str:
        if self.cwd is None or self.session.current_node.is_windows:
            return line
        return f"cd {shlex.quote(self.cwd)} && {line}"

    def _absorb_cd(self, line: str) -> bool:
        """Handle a bare ``cd``, remembering where it landed.

        Returns True when the line was a ``cd`` and has been dealt with.  Only
        POSIX hosts get this: a Windows target runs each command through PSRP,
        where the runspace already carries its own location.
        """
        if self.session.current_node.is_windows:
            return False
        stripped = line.strip()
        if stripped != "cd" and not stripped.startswith("cd "):
            return False
        # Ask the remote shell where that landed rather than resolving the path
        # here: `cd -`, `cd ~user` and symlinks are the shell's business.
        probe = f"{self._with_cwd(stripped)} && pwd"
        try:
            result = self.session.exec(probe, timeout_s=30, allow_degraded=True)
        except AccessControlError as exc:
            self.err.print(f"[red]{exc}[/red]")
            return True
        landed = redact(result.stdout).strip().splitlines()
        if result.exit_code == 0 and landed:
            self.cwd = landed[-1]
        else:
            self.err.print(redact(result.stderr).strip() or f"cd failed ({stripped})")
        return True


def run_operator_shell(session: Session, console: Console, err: Console) -> str:
    return OperatorShell(session, console, err).run()
