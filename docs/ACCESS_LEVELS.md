# Access levels: technical specification

**Covers:** what an AI agent (Claude) may do through `ac`, and how to turn each level on
and off
**Status:** Current
**Who decides:** the operator. An agent never changes its own access

The reasons behind these controls are in
[CLAUDE_PRODUCTION_GUARDRAILS.md](CLAUDE_PRODUCTION_GUARDRAILS.md). This page says what is
switched on, and how to change it.

## 1. The short version

Two separate controls decide what an agent can do. Both must say yes.

| Control | Decides | Set in | Changed by |
|---|---|---|---|
| **A. Claude Code permissions** | Which `ac` commands the agent may start | `.claude/settings.json` | Editing the file |
| **B. The session** | What those commands may do on the server | The options on `ac connect` | Closing the session and opening a new one |

- To give an agent **less**, open the session at a lower level (section 3).
- To **stop** an agent now, type `:exit` in the `ac connect` window.
- With **no session open**, an agent cannot run anything on a server through `ac`. (`ac probe`
  tests ports along a route, but only after someone types the bastion password.)

## 2. Control A: which commands the agent may start

| Setting | Commands | What happens |
|---|---|---|
| **Allow** | `doctor`, `hosts`, `routes`, `ops`, `status`, `verify`, `preview`, `timeline`, `audit`, `brief validate`, `brief show`, `campaign validate` | Runs without a question |
| **Ask** | `run`, `exec`, `brief run`, `campaign run`, `reload` | Claude Code asks you each time, `--dry-run` included |
| **Deny** | `connect`, `shell`, `rdp`, `tunnel`, `mcp`, `upload`, `download` | Refused. These are for a person only |
| **Deny** | `ssh`, `plink`, `mstsc`, `pwsh`, `powershell`, `python`, `python3` | Refused in both the Bash and PowerShell tools when the command starts with that name. They reach a server, or run code, outside `ac` |
| **Ask** | `uv run python`, and `python` from a `Scripts` folder such as `.venv/Scripts/python.exe` | Claude Code asks you each time. A script can talk to an open session without going through `ac`. A command that only mentions such a path may ask too |
| **Ask** | Editing `.claude/settings.json` | Claude Code asks you each time. This file holds these rules |
| **Deny** | Editing `inventory.yaml`, `operations.yaml`, `safety.py` | Refused. These files define the policy |
| **No rule** | `logs`, `probe`, `disconnect`, `campaign show`, `version` | Your permission mode and personal settings decide |

The Allow rules cover `uv run ac ...` in Bash. Any other spelling of those commands falls
under "No rule".

### Which rule wins

1. **Deny beats Ask, and Ask beats Allow.** A more specific rule does not change that.
2. Rules from all settings files are added together. An Allow in your personal
   `.claude/settings.local.json` **cannot** switch off a Deny or an Ask in the project file.
3. An Ask rule still asks in auto mode.
4. Most edits apply to the running session without a restart.

### Why each command has 17 rules

A rule matches the text of a command, so each way of typing it needs its own rule.

| Spelling | Example | Tools |
|---|---|---|
| Normal | `uv run ac connect` | Bash, PowerShell |
| From a task folder | `uv run --project <path> ac connect` | Bash, PowerShell |
| Program with `.exe` | `.venv/Scripts/ac.exe connect` | Bash, PowerShell |
| Program without `.exe` | `.venv/Scripts/ac connect` | Bash, PowerShell |
| Quoted path, `"` or `'`, with or without `.exe` (4 rules) | `& "C:\path\ac.exe" connect` | Bash, PowerShell |
| Bare | `ac connect` | Bash only. In PowerShell, `ac` means `Add-Content` |

`tests/test_agent_permission_policy.py` fails if a spelling is missing, or if this policy
and the copy in guardrails section 8.2 differ.

## 3. Control B: what the session allows

Always open an agent's session with `--agent-id`. It marks the session as an agent's, so
the agent cannot approve its own work.

| Level | Open it with | The agent can | The agent cannot |
|---|---|---|---|
| **0. No session** | Nothing open | Plan and preview | Run anything on a server |
| **1. Read-only** | `--agent-id <id> --ops <operations that change nothing and take no parameters>` | Run the named operations, read logs, verify | Run another operation, or `ac exec`. A brief is the exception: see below |
| **2. Investigate** | Level 1 plus `--allow-exec` | Also run ad-hoc commands with `ac exec` | Run commands on the `CONFIRM` list without your approval |
| **3. Approved change** | `--agent-id <id> --ops <includes a gated operation>` | Ask to run the gated operation | Run it until you type `:approve <id>` |
| **4. Unrestricted** | `--agent-id <id>` with no `--ops` | Run any catalogue operation for that host, and ad-hoc commands | Skip approval for gated work |

**For production, use level 1. Use level 3 for an approved change.**

**Two things can turn level 1 into more than read-only:**

- **An operation that takes parameters.** A value becomes part of the script, so `--ops` does
  not make such an operation read-only. For level 1, name only operations that list no
  parameters (`uv run ac ops` shows them) and whose script contains no `{{...}}`.
  `windows-health` qualifies. `collect-diagnostics` does not.
- **A brief.** The checks in its `preflight:` and `postcheck:` sections are commands too, and
  `--ops` does not limit them. Read the whole brief before you allow `ac brief run` or
  `ac campaign run`: Claude Code's question shows only the file name. With the
  [AgentLighthouse proxy](INTEGRATION.md#6-an-agent-behind-the-mcp-proxy), deny the
  `ac_preflight` tool to an agent that should stay read-only: it accepts the same checks.

> **Levels 2 and 4 are not read-only.** Ad-hoc commands are checked against a list of
> known risky patterns in `safety.py`. A command that writes but is not on the list, such as
> `Set-Content`, runs without your `:approve`.

What happens to a command at any level:

| Class | Examples | Result for an agent |
|---|---|---|
| `BLOCKED` | Format a disk, wipe data | Refused, even with approval. This does not cover everything in a brief's checks: read them first |
| `CONFIRM` | Restart a service, reboot | Held until you type `:approve <id>`. Lapses after 15 minutes. |
| `ALLOWED` | Everything not on the list | Runs, if the session permits it |

`--confirm` from an agent has no effect. One approval covers one run.

### File copies are never an agent's

`ac upload` and `ac download` are refused twice: by the Deny rules, and by the session
itself when an agent asks. No option allows them. The operator copies files with `:upload`
and `:download` in the `ac connect` window.

### A session held at a hop

When the prompt shows `FALLBACK`, the target was not reached. An agent's operations,
commands and log reads are refused, whatever the level. `ac status` and `ac verify` still
answer, and report the problem.

## 4. How to turn access on and off

### Open a session for an agent

Run these in your own terminal. An agent cannot.

```powershell
# Level 1: read-only
uv run ac connect win-app01 --agent-id claude/INC0001234 --ops windows-health --max-lifetime 7200

# Level 2: add ad-hoc commands
uv run ac connect win-app01 --agent-id claude/INC0001234 --ops windows-health --allow-exec --max-lifetime 7200

# Level 3: one approved change
uv run ac connect win-app01 --agent-id claude/CHG0001234 --ops install-package,windows-health --max-lifetime 3600
```

`--max-lifetime` closes the session after that many seconds, even if it is in use.

### Change the level

The level is fixed when the session opens. Close the session, then open it again with
other options:

```powershell
uv run ac disconnect win-app01
```

### Turn it off

| To stop | Do this |
|---|---|
| One waiting request | `:deny <id>` in the `ac connect` window |
| The whole session | `:exit` in that window, or `uv run ac disconnect <host>` |

### Change a Claude Code rule

Do this yourself, or approve the exact change first.

| You want | Change in `.claude/settings.json` |
|---|---|
| Stop an Ask command from asking | Remove all 17 of its rules from `ask`. Adding an Allow is not enough |
| Let the agent use a Deny command, but ask first | Move all 17 rules from `deny` to `ask` |
| Block one more command | Add all 17 rules to `deny`, and remove any from `ask` |
| Block something on your PC only | Add the rule to `deny` in `.claude/settings.local.json` |

For a change to the project file, finish these steps:

1. Update the same block in
   [guardrails section 8.2](CLAUDE_PRODUCTION_GUARDRAILS.md#82-tool-permission-policy-claude-code-settingsjson).
2. Update `HUMAN_ONLY` or `ASK_FIRST` in `tests/test_agent_permission_policy.py`.
3. Update section 2 of this page.
4. Run `uv run pytest tests/test_agent_permission_policy.py`.
5. Commit them together, so the history shows who changed access and when.

To undo a change, revert that commit.

**`upload` and `download` need more than a rule change.** The session refuses agents in
code (`_refuse_agent_copy` in `daemon.py`), so allowing them means changing that
design, not a setting.

## 5. How to check what is in force

| Question | How to check |
|---|---|
| Which rules apply, and from which file? | `/permissions` in Claude Code |
| Is a command denied? | Ask Claude to run it with `--help`. It must be refused |
| Does a command ask? | Ask Claude to run `uv run ac reload --help`. You must see a prompt |
| What level is this session? | `uv run ac status <host> --json`: see `allowed_operations` (empty means unrestricted) and `exec_permitted` |
| What did the agent do? | `uv run ac audit <session-id>` |
| What was it refused? | The same trail. A refused command or copy shows `BLOCKED`, and work waiting for you shows `PENDING`. An operation outside `--ops`, and commands or log reads refused at a hop, are not recorded |

A command that Claude Code refuses never reaches `ac`, so it is not in the audit trail.

## 6. Limits

These controls stop mistakes and habits. They do not stop an agent that sets out to get
around them.

| Limit | What to do about it |
|---|---|
| Claude Code's documentation says its rules are not a security boundary. A spelling nobody listed is not matched | Rely on the session level for production |
| Without `--agent-id`, `ac` may learn that a caller is an agent only from that caller's environment | Always use `--agent-id`. The session then treats every caller as an agent |
| The rule that asks before `.claude/settings.json` is edited may not catch every way of writing to a file, and `.claude/settings.local.json` has no such rule | Review every change to both files |
| The project rules apply when Claude Code is started in this project | Start it here, or copy the rules to the other project |
| An agent with `ac exec` can read, and often write, a file on the server with an ordinary command | Use level 1 or 3 |
| `ac logs` reads the end of any text file the login account can read, at every level | Use an account that cannot read secrets |
| Code can still run in ways that match no rule. `uv run pytest` runs whatever the test files contain, and `uv run <script>.py` names no `python` | Do not allow every `uv run` in your personal settings. Review new test files and scripts before you open a production session |
| The account you log in with sets the real limit on the server | Use a low-privilege account for agent sessions where you can |
