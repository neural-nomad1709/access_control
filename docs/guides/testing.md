# Testing

## Running

```powershell
uv run pytest                    # everything
uv run pytest -q tests/test_e2e.py   # just the end-to-end loops
uv run pytest --cov=access_control --cov-report=term-missing
```

Every test runs **fully offline** — no bastion, no target, no corporate network.
The SSH layer is exercised against a real SSH server started in-process, not
against a mock.

## What is covered

| File | Tests | Covers |
|---|---:|---|
| `test_config.py` | 47 | Inventory and catalog parsing, `via:` compilation, validation, host_id/tag binding, variable resolution |
| `test_route.py` | 14 | Every route shape and every rejected topology |
| `test_routegraph.py` | 71 | Declared edges, resolution, mandatory ports, pre-established tunnels, environment boundaries, domain qualifying, agent identity, logging config |
| `test_security.py` | 65 | Redaction, the command deny-list, credential handling |
| `test_engine.py` | 72 | Templating, exit-code parsing, expectations, gating, dry run, failure diagnosis, the operation report, canonical actions, timeline, reading a trail back by either id and from the configured folder |
| `test_daemon.py` | 22 | Session descriptors and the loopback protocol, over real sockets |
| `test_exec_scope.py` | 16 | `--ops` refuses `ac exec` unless `--allow-exec`, at the session, engine, daemon and CLI; `ac logs` paths cannot inject a command |
| `test_audit_actions.py` | 2 | Every action name the code emits is listed in `audit.ACTIONS` |
| `test_session_lifetime.py` | 10 | The absolute session lifetime (`--max-lifetime`) alongside the idle timeout |
| `test_brief.py` | 51 | Task brief parsing and validation, preflight checks, host-identity matching, check ordering |
| `test_cli_brief_postcheck.py` | 4 | A brief's `postcheck:` block actually runs |
| `test_campaign.py` | 11 | Campaign parsing, offline planning and retargeting, concurrent dispatch with a fake client, skip-on-no-session, per-target isolation |
| `test_cli_tunnel.py` | 7 | `ac tunnel --port` reaches the transport, attached and ephemeral; only an SSH target is logged in to |
| `test_cli_interactive_leg.py` | 16 | `ac shell` / `ac rdp` dial the route leg's address and use a pre-established forward as it is; `ac rdp` records `RDP_LAUNCH` and names the domain account |
| `test_rdp_through_bastion.py` | 26 | `ac rdp` and `ac tunnel` with no live session and WinRM dead: one bastion login, bytes through the forward; a host commanded over SSH logged in to and forwarding from itself; a clean trail, every command refused, nothing for an agent to attach to; every way it can fail, and nothing left behind |
| `test_interactive.py` | 8 | What `mstsc` and `cmdkey` are given: the account always, the password never in the file; cleanup, including Ctrl-C during launch |
| `test_tunnel_volume.py` | 5 | 16 MiB each way through a forward to a slow reader, separately and at once; closing a tunnel while a send is blocked |
| `test_file_copy.py` | 39 | Copies over real SFTP: refused while held at a hop, on a tunnel-only session and for an agent; the trail names the machine the file touched; `:upload` and `:download` at the prompt, with Windows paths, `cd`, failures and Ctrl-C |
| `test_stress.py` | 10 | Copies that overlap, are interrupted by a real Ctrl-C or lose their server; many connections through one tunnel; tunnels opened and closed over and over; copies beside a busy tunnel. Checks for leaked threads and sockets |
| `test_cli_brief_duration.py` | 4 | `rules.max_duration_minutes` stops a brief from starting further operations |
| `test_logging_setup.py` | 9 | `logging.level` sets `transport.log` verbosity; `transport.log` and `errors.log` roll over by size |
| `test_cli_output_encoding.py` | 2 | Remote output cannot abort the CLI on a cp1252 console |
| `test_cli_closed_pipe.py` | 7 | A reader that stops early (`ac ops \| head`) ends `ac` quietly, with no traceback in `errors.log`; the last test runs the real CLI in a subprocess |
| `test_mcp_server.py` | 22 | `ac mcp`: the tool surface is a 1:1 wrapper, operator-only methods absent, `confirmed` stripped, every run declared an agent's |
| `test_agent_permission_policy.py` | 9 | `.claude/settings.json` matches the agent permission policy in CLAUDE_PRODUCTION_GUARDRAILS.md §8.2 |
| `test_access_levels.py` | 25 | What [ACCESS_LEVELS.md](../ACCESS_LEVELS.md) promises: attacks on a level 1 session, blocked commands after an approval, a session held at a hop; the page lists every `ac` command as the settings do |
| `test_gatekeeper.py` | 14 | The `Gatekeeper` seam: `NullGatekeeper` changes nothing, the session owns the gatekeeper |
| `test_engine_governed.py` | 20 | The engine's authorization, approval and output-scan call sites, driven by a scripted gatekeeper |
| `test_operator_shell_approve.py` | 7 | The `:approve` verb at the operator prompt |
| `test_local_approvals.py` | 32 | An agent's gated request is held until the operator approves: the local approval store, the engine, the session socket, the prompt, and clients declaring an agent caller |
| `test_packaging_independence.py` | 9 | The standalone install names no AgentLighthouse package and no source outside the repo |
| `test_public_tree.py` | 3 | What the repository publishes: example addresses only, no file the ignore rules keep private, no broken link in a document |
| `test_e2e.py` | 22 | Two full cycles, the agent path (including gated work over MCP waiting for `:approve`, and a session held at the bastion until the target comes up), chain failure modes, hop fallback, forwarding detection, probe reporting — over real SSH |
| **Total (standalone)** | **681** | Plus 3 files skipped: the AgentLighthouse integration tests, listed in [../INTEGRATION.md](../INTEGRATION.md#4-tests-that-need-the-integration) |

Counts move as tests are added; `uv run pytest` is the authority. On a machine
that has had the integrated install, run `uv sync --extra dev` first, or the
integration tests run too.

## Why the SSH server is real

`tests/sshfake.py` is an actual SSH server built on Paramiko's server API, not a
mock. Mocking would prove nothing about the part most likely to break: the
multi-hop chain itself. What the tests therefore exercise for real:

- a genuine SSH handshake and host-key verification,
- `publickey`-then-`password` multi-factor — the server returns
  `AUTH_PARTIALLY_SUCCESSFUL` exactly as OpenSSH does with
  `AuthenticationMethods publickey,password`,
- `exec` with real exit statuses on both stdout and stderr,
- `direct-tcpip` forwarding, so the second hop genuinely travels through the
  first,
- SFTP, over a folder of its own for each server, so a test can look at which
  machine a file landed on.

## The two end-to-end loops

Two complete cycles through the whole stack.

### Loop 1 — happy path

`TestLoopOneHappyPath::test_full_cycle`

1. **Connect** through the bastion to the target. Asserts a distinct password
   prompt appeared for *each* hop, that the two prompt labels differ, and that
   the bastion actually forwarded a connection onward to the target's port.
2. **Multi-factor** — asserts the bastion recorded `["publickey", "password"]`,
   and the target `["password"]`.
3. **List operations** — the agent discovers what the catalog permits.
4. **The gate holds** — a gated operation is refused, the refusal contains the
   fully-rendered command (`apt-get install -y myapp`, not `{{package}}`), and
   nothing ran.
5. **Approved, it runs** — and the fake server records the install.
6. **Verify** — a second operation confirms the state.
7. **Report and close** — status before teardown, then credentials wiped.
8. **Audit** — the trail reconstructs the hops in order, every step in order,
   with matching agent and session ids; it exists on disk with a markdown
   summary; and **neither password appears anywhere in it**.

### Loop 2 — failure and recovery

`TestLoopTwoFailureAndRecovery::test_full_cycle`

This is the loop the whole design exists for.

1. The application service is stopped before the run — a fault the agent must
   find.
2. **The operation fails** at `service-state` with exit 3, and stops there;
   subsequent steps do not run.
3. **It returns a diagnosis, not just a failure** — the nominated log was
   collected and contains the real cause (`config file /etc/myapp.conf not
   found`), the exit-code-specific hint is attached, and `next_action` tells the
   agent to investigate.
4. **The agent remediates** — investigates with a read-only command (no
   confirmation needed), then repairs with a state-changing one (confirmation
   required, and an unconfirmed variant is still refused).
5. **Re-runs only the failed step** via `start_at`, and succeeds.
6. **Closes cleanly** — the failure remains in the record; the report does not
   pretend the run was clean.

### Also covered end-to-end

- `TestAgentPath` — the production shape: the operator connects, then an agent
  drives the session over the loopback socket with only a host id and a token,
  never seeing a credential. Preview → refusal → approval → run → fetch a log →
  close.
- `TestChainFailures` — a wrong bastion password (and that the rejected
  credential is *not* retained), an unreachable bastion, a bastion refusing
  forwards, and a changed host key being fatal.

## What the suite cannot cover

**Anything over WinRM.** There is no in-process equivalent of a WinRM server, so
direct WinRM, WinRM through a bastion and the nested Windows-to-Windows leg are
tested only at unit level. Check them against your own test servers:

```powershell
# 1. What actually answers, per hop
uv run ac probe target1 --deep

# 2. Proves the full Local -> Bastion -> Jump -> Target chain executes
uv run ac connect target1
uv run ac exec target1 -- '$env:COMPUTERNAME; (Get-CimInstance Win32_OperatingSystem).Caption'

# 3. A read-only operation
uv run ac run target1 windows-health

# 4. The failure path: install a package that does not exist and confirm the
#    collected MSI log and hint come back
uv run ac run target1 install-package -p package=does-not-exist.msi --confirm

# 5. Interactive handoff with no session open: the bastion logins, then a Windows
#    prompt naming the account from inventory.yaml, then the desktop
uv run ac rdp target1

# 6. That a staged credential is removed afterwards
uv run ac rdp target1 --stage-credentials
cmdkey /list        # must not list TERMSRV/127.0.0.1:<port>
```

## Security assertions

These are the ones a regression would be most costly:

- A registered secret never appears in an `ExecResult`, an audit record, or an
  exception message (`test_security.py::TestRedaction`).
- The end-to-end audit trail on disk contains neither the bastion nor the target
  password (`test_e2e.py`).
- A rejected password is discarded rather than retried
  (`test_e2e.py::test_wrong_bastion_password_does_not_retain_the_credential`).
- Every hop is prompted separately; a credential is not shared between them
  (`test_security.py::test_each_node_is_prompted_separately`).
- An MFA challenge reaches the operator instead of being answered from cache
  (`test_security.py::test_challenge_asks_the_operator_for_an_otp`).
- Blocked commands cannot be run even with confirmation, over the wire
  (`test_daemon.py::test_blocked_command_is_refused_even_with_confirmation`).
- A wrong session token is rejected (`test_daemon.py::test_a_wrong_token_is_rejected`).

## Writing new tests

- **Offline by default.** If a test needs a network, it belongs in the
  list of checks above, not in `pytest`.
- **Assert on behaviour the operator depends on**, not on internals. "The
  refusal names the command that would run" is worth a test; "the method returns
  a dict" is not.
- **Use `FakeSession`** (in `conftest.py`) for engine-level tests, and
  `FakeSSHServer` (in `sshfake.py`) when the chain itself is what is under test.
- **Never put a real credential in a fixture**, even a fake-looking one. The
  end-to-end tests use obviously-synthetic values and then assert they are absent
  from the audit trail.

## Known gaps in the suite

Honest about what is *not* asserted, so nobody mistakes a green run for full
coverage:

| Gap | Consequence |
|---|---|
| No WinRM/PSRP server double | `transport/winrm.py`, the nested leg, NTLM provider selection and wedge recovery are exercised only at unit level |
| No coverage threshold enforced | `--cov` is available but nothing fails on a drop |
| No linter or type checker configured | No ruff/mypy config, despite the code being fully annotated |
| No test launches `mstsc` | It opens a GUI. The `.rdp` file and the command line are checked, but how `mstsc` acts on them is not |
| One test can fail by chance | `test_same_second_runs_get_distinct_trace_ids`: 50 ids with a 6-hex suffix collide about once in 14 000 runs |

CI (`.github/workflows/ci.yml`) runs the suite on Ubuntu and Windows, in both
the standalone and the integrated mode, on every push to `main` and every pull
request.
