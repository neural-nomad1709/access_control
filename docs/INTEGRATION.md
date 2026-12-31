# access_control with AgentLighthouse

This part of the documentation covers running access_control **integrated with
[AgentLighthouse](https://github.com/neural-nomad1709/agentlighthouse)**, the
governance plane. Every other document describes the
standalone product, which needs none of this.

| If you want… | Read |
|---|---|
| The standalone product (no AgentLighthouse) | [../../README.md](../README.md), [../INSTALLATION.md](INSTALLATION.md) |
| The integrated install and its commands | [§2](#2-commands) below |
| An agent reaching `ac` through the AgentLighthouse MCP proxy | [mcp-proxy-config.md](#6-an-agent-behind-the-mcp-proxy) |
| One SIEM stream for both audit trails | [siem-combined-stream.md](#7-one-siem-stream-for-both-audit-trails) |
| What it does not do yet | [§9](#9-current-limits) below |

---

## 1. What the integration is

There are two ways AgentLighthouse attaches to access_control:

| Integration point | What it does | Usable today from the command line |
|---|---|---|
| **MCP proxy** (`al mcp proxy -- uv run ac mcp <host>`) | The agent reaches `ac` only through AgentLighthouse, which pins the tool surface, applies per-identity policy, scans results and signs a receipt per call | **Yes**, see [mcp-proxy-config.md](#6-an-agent-behind-the-mcp-proxy) |
| **Embedded gatekeeper** (`LighthouseGatekeeper` behind the `Gatekeeper` seam) | Inside `ac`: default-deny tool policy, out-of-band human approval, output scanning with taint, every audit action mirrored into a signed ledger | **No.** It is built and tested, but no `ac` command constructs it yet ([§9](#9-current-limits)) |

The seam is one interface, `Gatekeeper` (`src/access_control/gatekeeper.py`).
The standalone product uses `LocalGatekeeper`: no policy, no scanning, no
receipts, and agent approvals held in the session for the operator's `:approve`.
Nothing in it depends on AgentLighthouse.

---

## 2. Commands

The integrated mode has its own commands. None of them is shared with the
standalone ones, so the command you type tells you which mode you are in.

| | Standalone | Integrated with AgentLighthouse |
|---|---|---|
| Install | `uv sync --extra dev` | `uv sync --extra dev --extra lighthouse --group lighthouse-test` |
| Run the tool | `uv run ac …` | `uv run --extra lighthouse ac …` |
| Test suite | `uv run pytest` | `uv run --extra lighthouse --group lighthouse-test pytest` |
| AgentLighthouse CLIs | not installed | `uv run --extra lighthouse al …`, `uv run --extra lighthouse al-verify …` |

Until the embedded gatekeeper is wired into the CLI, `uv run --extra lighthouse
ac …` behaves the same as `uv run ac …`. What the integrated install adds today
is the `al` and `al-verify` commands and the integration tests.

### What the two flags add

| Flag | Installs | Import name | Used for |
|---|---|---|---|
| `--extra lighthouse` | `agentlighthouse-core`, `agentlighthouse-verify` | `al_core`, `al_verify` | `LighthouseGatekeeper`, the `al` MCP proxy, `al-verify` |
| `--group lighthouse-test` | `agentlighthouse-governance` | `al_governance` | Only the posture-attestation test. Never a runtime dependency |

### Switching back to standalone

`uv sync` installs exactly what it is asked for, so this removes the
AgentLighthouse packages:

```powershell
uv sync --extra dev
```

`uv run` on its own does **not** remove them. After an integrated install, a
plain `uv run pytest` still finds AgentLighthouse and runs the integration tests
too. Run the standalone `uv sync` first when you need to prove the standalone
product works.

### Verifying a receipt ledger

```powershell
uv run --extra lighthouse al-verify <data-dir>\ledger.jsonl --pubkey <public-key-file-or-hex>
```

`al-verify` checks the hash chain and every Ed25519 signature. Its only
dependency is `cryptography`, so an auditor can run it without access_control.

---

## 3. Where AgentLighthouse comes from

`pyproject.toml` pins all three packages to one release tag of the
AgentLighthouse repository (`[tool.uv.sources]`, git + `tag`), and `uv.lock`
records the exact commit. Current pin: **`v0.4.0`**.

- The first integrated install needs network access to GitHub.
- A local AgentLighthouse checkout is never used, so work in progress there
  cannot break access_control.
- `tool.uv.sources` is a uv feature. The integrated mode needs uv; the plain
  `pip install -e ".[dev]"` route in [INSTALLATION.md](INSTALLATION.md) is
  standalone only.

### Moving to a newer AgentLighthouse release

Change the `tag` on all three source lines in `pyproject.toml`, then:

```powershell
uv lock
uv run --extra lighthouse --group lighthouse-test pytest
```

`tests/test_packaging_independence.py` fails if the three tags ever differ, or
if a source points at a path outside this repository.

### Package names

AgentLighthouse renamed its packages in 0.4.0. The import names and the `al`,
`al-verify` and `al-gov` commands did not change.

| Package (0.4.0 on) | Before 0.4.0 | Directory | Import name |
|---|---|---|---|
| `agentlighthouse-core` | `al-core` | `core/` | `al_core` |
| `agentlighthouse-verify` | `al-verify` | `verify/` | `al_verify` |
| `agentlighthouse-governance` | `al-governance` | `governance/` | `al_governance` |


---

## 4. Tests that need the integration

These three files skip themselves in the standalone mode and run in the
integrated one:

| File | Tests | Covers |
|---|---:|---|
| `test_lighthouse_gatekeeper.py` | 28 | Audit actions mirrored into the signed, chained ledger; default-deny policy; held approvals across a restart; the engine end to end with the real gatekeeper |
| `test_mcp_acceptance.py` | 6 | The mediated agent path: descriptors pinned, per-identity policy, results scanned, a signed receipt per hop |
| `test_posture_attestation.py` | 4 | A posture attestation built from ac's receipts verifies with `al-verify`; tampering is detected |

Standalone: **681 passed, 3 skipped**. Integrated runs these 38 as well. CI runs both
modes on Ubuntu and Windows (`.github/workflows/ci.yml`).

---

## 5. Configuration files

| File | Read by | Names |
|---|---|---|
| `config/tool-policy.yaml` | The embedded `LighthouseGatekeeper` | Catalogue steps (`<operation>.<step>`) and `ac_exec` |
| `config/mcp-tool-policy.yaml` | The `al mcp proxy` | The MCP tools (`ac_status`, `ac_run_operation`, …) |
| `config/al-mcp-proxy.yaml` | The `al mcp proxy` (`--config`) | Points AgentLighthouse at `mcp-tool-policy.yaml` |

The standalone product reads none of them.

---

## 6. An agent behind the MCP proxy

This is the mediated agent path: the agent reaches `ac` **only**
through AgentLighthouse, which pins the tool surface, applies per-identity
policy, scans results, and signs a receipt per call. Together with
the agent permission policy in
[`CLAUDE_PRODUCTION_GUARDRAILS.md` §8.2](CLAUDE_PRODUCTION_GUARDRAILS.md)
(deny raw `ssh`/`plink`/`mstsc` and `ac connect`), set in
`.claude/settings.json`.

### The pieces

```
agent ──stdio JSON-RPC──▶ al mcp proxy ──stdio──▶ uv run ac mcp <host> ──socket──▶ ac session
                              │                         │
                     pins + policy + scan        thin 1:1 wrapper of the
                     + receipt per call          daemon protocol (no new caps)
```

- **`ac mcp <host>`** — the thin MCP server (`src/access_control/mcp_server.py`).
  It attaches to a live session by host id and exposes the agent-facing daemon
  methods as MCP tools (`ac_status`, `ac_preflight`, `ac_operations`,
  `ac_preview`, `ac_run_operation`, `ac_run_command`, `ac_fetch_log`). Tunnels,
  `credentials_for`, `close` and `reload` are deliberately absent — operator
  only. `confirmed` is stripped from every call.
- **`al mcp proxy`** — AgentLighthouse's mediator. It runs `ac mcp` as its
  upstream subprocess, pins the advertised descriptors on first sight (drift is
  refused thereafter), authorizes each `tools/call` against the identity's tool
  policy, scans results, and records a signed receipt per decision.

### Prerequisites

1. The operator opens the session in their own terminal (this is where
   passwords are typed — the agent never sees one):

   ```
   uv run ac connect prod-app01 --agent-id claude/j.doe/INC0001234 \
       --ops windows-health --idle-timeout 1800
   ```

   `--agent-id` pins the SPIFFE identity the policy names; `--ops` scopes the
   catalogue and refuses `ac_run_command` (add `--allow-exec` to permit it). The session marks itself agent-attached, so gated work resolves
   out of band (P2), never via a flag.

2. A tool policy for that identity, named for the **MCP tools** the proxy sees
   (`ac_status`, `ac_run_operation`, …), in `config/mcp-tool-policy.yaml`. This
   is a different file from `config/tool-policy.yaml`, whose names are catalogue
   steps (`<operation>.<step>`, `ac_exec`) for the embedded gatekeeper inside
   ac. The proxy reads its policy through its AL `--config`'s
   `policy.tool_policy_path`, so `config/al-mcp-proxy.yaml` wires the two
   together.

3. The integrated install, which is what provides the `al` command (see
   [README.md](#2-commands)):

   ```
   uv sync --extra dev --extra lighthouse --group lighthouse-test
   ```

### Launch

```
export AL_ADMIN_API_TOKEN=…    # the proxy's Runtime needs it; never in a file
uv run --extra lighthouse al mcp proxy \
    --actor spiffe://access-control/agent/claude-j-doe-inc0001234 \
    --session prod-app01 \
    --config config/al-mcp-proxy.yaml \
    -- uv run ac mcp prod-app01
```

`config/al-mcp-proxy.yaml` sets `policy.tool_policy_path:
config/mcp-tool-policy.yaml` — edit **that** file to scope which `ac_*` tools
(and which `operation_id` values) the identity may reach. Pointing `--config`
at a plain AL config with no `policy` section falls back to AL's own default
deny-all, and every agent call is blocked.

The agent connects to `al mcp proxy` on stdio. Every hop — the tools/list pin,
each tools/call decision, each result scan — is a receipt in AL's ledger,
verifiable offline with `al-verify`.

### Notes

- **Actor spelling.** The proxy's `--actor` must match the SPIFFE id ac's own
  receipts use: `spiffe://access-control/agent/<agent-id>`, lowercased and
  sanitized to `[a-z0-9._-]` (see `gatekeeper.spiffe_actor`). Keep the policy
  file, the `--actor`, and `--agent-id` consistent, or the identity denies.
- **Two planes, one workload.** `ac mcp` only wraps the socket; the session it
  attaches to keeps its own gatekeeper (`LocalGatekeeper` from `ac connect`,
  which holds gated work for the operator's `:approve`). Policy, scanning and
  receipts are the proxy's job. Running ac *itself* under a
  `LighthouseGatekeeper` as well is the belt-and-braces posture: mediation at
  the door, enforcement at the engine.
- **Read-only first.** Start with a read-only catalogued operation end to end.
  Grant write operations in the policy only once the approval flow is exercised
  for that identity.

---

## 7. One SIEM stream for both audit trails

With the integration in place there are two evidence streams for the same
work, and both are already SIEM-shaped. This is how they land in one SIEM,
correlated, so an analyst sees an agent's whole story — what it was permitted
to do, and what it actually did — in one place.

### The two streams

| Stream | Producer | Shape | Correlation keys |
|---|---|---|---|
| **Execution** | access_control | One `*.jsonl` per session (`<log dir>/<trace_id>.jsonl`), fsynced, one JSON object per action | `agentId`, `sessionId`, `action`, `source`, `target`, `result`, `timestamp` |
| **Governance** | AgentLighthouse | The signed receipt ledger, exported as ECS/MITRE NDJSON (`al export --format siem`) | `user.id` = the SPIFFE actor, `action`, `verdict`, `block_reason`, `record_hash`, `sig` |

The execution stream is the operational record (every command, every hop, every
collected log). The governance stream is the **decision** record (every
authorize, approval, scan, and its signed receipt). When ac runs under the
`LighthouseGatekeeper`, every execution action is also mirrored into the
governance ledger as a receipt-v1.1 event (`session_open`, `remote_exec`,
`permission_request`, `session_close`), so the governance stream is a superset
of the decisions and a mirror of the actions.

### The join key

Both streams carry the agent identity, spelled two ways for the same subject:

- execution `agentId` — e.g. `AGT-20260901-3f9a1c`, or a pinned
  `--agent-id claude/j.doe/INC0001234`;
- governance `user.id` — the SPIFFE actor
  `spiffe://access-control/agent/<agent-id>`, lowercased and sanitized to
  `[a-z0-9._-]` (see `gatekeeper.spiffe_actor`).

The governance actor is a deterministic transform of the execution `agentId`:
lowercase, then replace every character outside `[a-z0-9._-]` with `-`. A SIEM
correlation rule derives one from the other, or — cleaner — **pin the agent id
at connect** (`ac connect --agent-id …`) so both streams carry a value you
chose, and join on it directly.

`sessionId` (execution) and the receipt `session` field (governance) both scope
to one authenticated path, giving a second, finer join for a single session's
timeline.

### Shipping both

1. **Execution** — forward `<log dir>/*.jsonl` to the SIEM.
   Records need no transform; the field names are
   canonical.
2. **Governance** — `al export --format siem --ledger <data-dir>/ledger.jsonl`
   emits ECS/MITRE NDJSON; each event carries `record_hash` + `sig`, so an
   analyst can pull the receipt and verify it independently with `al-verify`.
   Run it on a schedule, or stream the ledger's append path.

### What the join buys

- **A denied action explains itself.** The execution stream shows a command that
  did not run; the governance stream shows *why* — a `TOOL_DENIED`,
  `BUDGET_EXCEEDED`, or `HITL_DENIED` receipt against the same actor and session.
- **Tamper evidence on the decisions.** The execution JSONL is written by the
  audited process; the governance receipts are signed and hash-chained.
  A discrepancy between the two streams for the same `(actor, session, action)`
  is itself a signal.
- **One identity, fleet-wide.** Because the governance actor is per-agent, the
  SIEM can budget, alert, and report per agent identity across every host the
  agent touched.

### Not built here

This is a correlation pattern, not a new exporter — both streams already exist
and are SIEM-ready. A single process that merges them into one ordered feed is
possible but unbuilt: the SIEM is the natural place to join two sources on a
shared key, and building a combiner would put a second writer between the
signed ledger and the analyst for no evidence gain.

---

## 8. Rules the integration follows

| Rule | Where it shows today |
|---|---|
| The seam imports nothing from the package and defaults to a gatekeeper that changes nothing about policy, scanning or receipts | `gatekeeper.py`; the standalone product runs `LocalGatekeeper`, which only holds approvals |
| The audit sink receives records **after** redaction, and a sink failure propagates: evidence is synchronous or it is not evidence | `AuditLog.sink` |
| Local logging off does not switch governance evidence off | `AuditLog.enabled` is independent of the sink |
| Every canonical action has an explicit receipt mapping, pinned by a test | `_RECEIPT_ACTIONS` |
| A receipt's verdict is the mediation decision (`SUCCESS`/`FAILURE` → allow); the outcome stays in the JSONL | `LighthouseGatekeeper.receipt` |
| Default-deny policy applies to everyone; approval instead of `--confirm` applies to agents (both the operator prompt and the control plane can resolve) | `Engine._authorize`, `Engine._check_permission` |
| An approval is keyed by session, tool and the hash of the rendered commands, so it can never authorize a different command line; one approval, one run; timeout is a denial | `LighthouseGatekeeper`, `LocalGatekeeper` |
| The signing key lives under the gatekeeper's data directory, never the working directory | `keys.signing_key_path` override |
| The MCP surface strips `confirmed` and does not expose tunnels, credentials or session lifecycle | `mcp_server.EXPOSED_TOOLS` |
| A SIEM joins the two trails; no combiner process sits between the ledger and the analyst | [§7](#7-one-siem-stream-for-both-audit-trails) |

---

## 9. Current limits

| Limit | What it means |
|---|---|
| No `ac` command switches the embedded `LighthouseGatekeeper` on | It is available to code that builds a session, and tested. The MCP proxy is the path to use today |
| The acceptance test wires the proxy's filter in one process | Try your own policy against the real `al mcp proxy` before you rely on it |
| Approvals are receipted under two names | `mcp_tool_call` when made through the AgentLighthouse control plane, `permission_request` at the operator prompt. Search for both |
| Tool-call budgets are kept in memory | Restarting the proxy resets the current one-minute window |
| The scanners match patterns | They raise the bar. They do not guarantee detection |
