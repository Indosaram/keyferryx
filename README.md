# keyferryx

Secrets broker for coding agents: agents ask, you approve, secrets never hit context or disk.

Status: early development. This is not a released binary yet. Build from source or wait for a published artifact.

## What it does

An untrusted coding agent runs under your OS user. It can read your files and connect to your sockets. Today that usually means API keys land in environment variables, dotfiles, tool output, or model context. Keyferryx moves the decision to a broker that holds the vault and the OS keystore identity. The agent sends a request. The broker checks policy, asks you for a decision, and uses the secret only inside its own process. The agent receives a lease token, never the value.

An agent names an item and an operation. One request authorizes and performs it:

- `keyferryx http` sends the value in the item's one header, only to the hosts set on that item.
- `keyferryx exec` runs a hash-pinned program with the value in one environment variable and a cleared child environment.
- `keyferryx fill` fills a login form through a host that drives a browser, such as Ferryx.
- `keyferryx need` asks you to register a secret that is not in the vault yet and prints its item id.

The value itself can live here, in 1Password or in Bitwarden. An item linked to one of those stores only a reference, and the broker reads the value when it is used. For a longer task, approve ahead with `keyferryx grant create`: one item, one agent, an expiry and a number of uses. See [docs/use-layer.md](docs/use-layer.md).

`keyferryx reveal` exists but is not an agent path: it is an owner command that prints a value to you, after a fresh OS presence check in the broker. The agent surface has no reveal method at all.

## Architecture

```text
   agent process (untrusted, same UID)         owner (you, same UID)
             |                                        |
             | agent.sock                            | owner.sock
             v                                        v
     +------------------------------------------------------+
     | keyferryx broker (single writer, broker.lock)         |
     |  agent methods: hello, request_lease, exec,           |
     |  http_request, lease_status, list_items, agent.register |
     |  owner methods: add, approve, policy, revoke, audit    |
     |  policy -> OS presence -> signed lease -> audit        |
     +----------------------+-------------------------------+
                            |
                  age ciphertext in vault.db
                  device key in OS keystore
```

The sockets are separate, and the agent socket has no owner method. Both Unix listeners check peer UID, which only proves the caller is your user, exactly what an agent already is. Owner authorization is therefore the broker-side OS presence check, not the socket. On Windows both surfaces are loopback ports guarded by a 32-byte transport token. See [docs/architecture.md](docs/architecture.md) for the full picture.

## Quickstart

Build and start a broker in one terminal:

```sh
cargo build --release
export KEYFERRYX_HOME="$HOME/.local/share/keyferryx/home"
./target/release/keyferryx daemon --home "$KEYFERRYX_HOME"
```

`keyferryx broker ready` on stderr means the listeners are live. In a second terminal, still in the source checkout, add an item. The secret is read from stdin, never from a CLI flag. Use a fake value for a first run.

```sh
export KEYFERRYX_HOME="$HOME/.local/share/keyferryx/home"
printf '%s\n' 'example-only-value' | ./target/release/keyferryx add api_key --title demo-key --stdin
./target/release/keyferryx list
./target/release/keyferryx audit verify
```

`init` is not usable at this commit: it asks the broker for `status` on the owner socket, and no owner `status` handler exists yet, so it exits 4 against a running daemon. `list` and `audit verify` are the readiness checks that work. The same is true of `devices` and `policy check`: the CLI commands exist, the broker handlers do not. Their table rows below say so.

To use `request`, `exec`, `http`, and `leases`, the agent needs a capability. `keyferryx register` sends `agent.register` on `agent.sock` and creates a pending owner approval. After the owner approves with an OS presence prompt (Touch ID, Windows Hello, or polkit on Linux), pass the returned capability in `KEYFERRYX_SESSION_TOKEN`.

```sh
./target/release/keyferryx register agent-demo       # prints a principal and capability
export KEYFERRYX_SESSION_TOKEN='<printed-capability>'
./target/release/keyferryx whoami
```

Tell the broker where the value may go, then use it. The agent waits while you approve:

```sh
./target/release/keyferryx set <item-id> --host api.example.com --header Authorization --prefix 'Bearer '
./target/release/keyferryx http --item demo-key --method GET --url https://api.example.com/v1/me --reason 'check the account'
./target/release/keyferryx exec --item demo-key --env API_KEY --program /usr/bin/printenv -- API_KEY
```

To keep the value in another manager, connect it once and link the item:

```sh
./target/release/keyferryx provider connect onepassword
./target/release/keyferryx set <item-id> --provider onepassword --ref 'op://Private/Example/credential'
```

The older lease flow stays available: `request --purpose` takes `browser:<origin>` or `ssh:<host>`, and `exec` and `http` accept `--lease`. See [docs/demo.md](docs/demo.md) for the exact command sequence and exit codes.

### CLI surface used above

| Command | Real flags from `cli/model.rs` |
| --- | --- |
| `init` | none (plus global `--json`, `--home`); exits 4, no owner `status` handler at this commit |
| `add <kind>` | `--title`, `--username`, `--origin`, `--tag`, `--stdin` |
| `list` | `--agent` (plus global flags) |
| `request` | `--item`, `--purpose`, `--reason` |
| `exec` | `--item`, `--env`, `--program`, `--cwd`, `--reason`, `--lease`, then trailing argv after `--` |
| `http` | `--item`, `--method`, `--url`, `--header`, `--body`, `--reason`, `--lease` |
| `fill` | `--item`, `--tab`, `--reason` |
| `need <title>` | `--reason`, `--kind`, `--host`, `--header`, `--prefix`, `--origin` |
| `set <id>` | `--host`, `--header`, `--prefix`, `--provider`, `--ref`, `--field` |
| `grant` | `list`, `create --item --principal --ttl --uses`, `revoke <id>` |
| `provider` | `list`, `connect <name> [--path]`, `disconnect <name>`, `unlock [--stdin]`, `lock` |
| `audit verify` | none (plus global flags) |
| `audit stats` | `--since` (`s`/`m`/`h`/`d` suffix or seconds; default `24h`) |
| `audit tail` | `--n` (default 50) |

There is no `--secret` flag. A secret in argv exits with status 2.

## Install

There is no released binary, no tag, and no crates.io publication. `dist-workspace.toml` is a build plan for five targets, not a shipped artifact; it generates no release workflow yet.

Build from source:

```sh
git clone https://github.com/Indosaram/keyferryx
cd keyferryx
cargo build --release
./target/release/keyferryx --version
```

Rust 1.89 is pinned in `rust-toolchain.toml`, so `cargo` selects it automatically. The build needs a C toolchain for bundled SQLite.

## Use it from an MCP client

`keyferryx mcp` serves MCP over stdio and reads the broker home and the agent capability from its environment. Read the capability from `keyferryx register` after an owner approval; it is not a secret value, but anyone holding it acts as that principal.

Claude Code:

```sh
claude mcp add --scope user \
  --env KEYFERRYX_HOME="$HOME/.local/share/keyferryx/home" \
  --env KEYFERRYX_SESSION_TOKEN="$KEYFERRYX_SESSION_TOKEN" \
  --transport stdio keyferryx -- /absolute/path/to/keyferryx mcp
```

Cursor (`~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "keyferryx": {
      "command": "/absolute/path/to/keyferryx",
      "args": ["mcp"],
      "env": {
        "KEYFERRYX_HOME": "/Users/you/.local/share/keyferryx/home",
        "KEYFERRYX_SESSION_TOKEN": "paste-capability-here"
      }
    }
  }
}
```

Codex (`~/.codex/config.toml`, written by its own CLI): `codex mcp add keyferryx -- /absolute/path/to/keyferryx mcp`, with `KEYFERRYX_HOME` and `KEYFERRYX_SESSION_TOKEN` exported in the environment Codex runs under.

The tools are `list_items`, `request_access`, `exec_with_secret`, `http_request`, `need_secret`, `lease_status`, `revoke_my_leases`, and `browser_fill_login`. None returns a secret value. `browser_fill_login` returns `isError` unless the host advertises `browserFill`, which the standalone broker does not. There is no network MCP transport.

For agents that read skills instead of MCP, install [skills/keyferryx/SKILL.md](skills/keyferryx/SKILL.md).

## Standalone keyferryx versus Ferryx

Ferryx is a separate project that hosts the same `keyferryx-core` broker inside its daemon. This repo is the standalone CLI and library.

| Concern | Standalone keyferryx | Ferryx host |
| --- | --- | --- |
| Broker process | `keyferryx daemon` in your terminal or service manager | embedded in the Ferryx daemon, with rolling handover and one writer epoch |
| Agent identity | `keyferryx register` plus a presence-approved capability in `KEYFERRYX_SESSION_TOKEN` | per-session capability minted when a terminal pane spawns |
| Surfaces | `agent.sock` and `owner.sock` under `KEYFERRYX_HOME` | two endpoints in the Ferryx runtime dir, plus optional `vault mcp` |
| Remote machines | `service::holder` lets a host pass requests to the machine that holds the vault; no transport here | requests travel over the paired end-to-end channel, and a phone can approve |
| UI | none here | approval card, Passwords and Secrets panel, audit view |

Both share the same core rules: presence-gated owner actions, policy evaluation before lease issue, signed leases, and hash-chained audit events.

## Security highlights

- Secrets are encrypted with age X25519 recipients before they reach SQLite. Only the broker holds the device identity.
- Device identity keys live in the OS keystore. On macOS new items get a binary-scoped ACL that trusts only the creating executable. Linux and Windows have no equivalent per-binary ACL.
- Every owner mutation requires a fresh OS presence decision enforced in the broker, not a terminal prompt.
- An agent can never call `reveal`, `approvals.decide`, `policy.apply`, or `item.add`. Those names are refused on the agent surface.
- Policy is Ed25519 signed and versioned, with a monotonic revision floor. A damaged envelope becomes an empty policy, so access fails closed. The floor is local state in `vault.db`, so it stops replay of an older envelope on its own but not a same-UID writer that restores the older envelope and the older floor together; see [THREAT_MODEL.md](THREAT_MODEL.md).
- A lease is Ed25519 signed and bound to item, principal, machine, purpose, expiry, and use count. Revocation and a persisted epoch invalidates tokens.
- The audit log is a hash chain of Ed25519 signed entries with a single-writer lock. `keyferryx audit verify` checks the full chain.
- Keyferryx is not "zero knowledge" in the marketing sense, and it does not protect against root or malware with the same UID. Read [THREAT_MODEL.md](THREAT_MODEL.md) for the exact boundary and [SECURITY.md](SECURITY.md) for reporting.

## Comparison and background

| Shape | Who holds the secret at use time | How a use is approved | Where it differs from keyferryx |
| --- | --- | --- | --- |
| **keyferryx** (this repo) | Only the local broker; delivered to one pinned child env or one allowlisted HTTP header | Signed policy, then broker-side OS presence before a lease is issued | Single-owner, local only. No team RBAC, no sandbox, no browser extension here. |
| **1Password CLI / Environments MCP** | 1Password app; MCP sees names only, shell plugins inject env vars `[1P3, 1P4]` | Desktop-app authorization prompts; plugin approval dialog with a session that expires `[1P3, 1P5]` | Account product with service accounts and a public-preview credential broker. Requires an account. `[1P1]`-`[1P6]` |
| **Bitwarden MCP Server** | The MCP client can read vault items and expose them in responses `[B2]` | Native OS unlock keeps the master password out of the model context `[B4]` | Stdio MCP for vault and org administration; local use only. `[B1]`-`[B8]` |
| **OneCLI** | A gateway injects at request time; the agent gets grants `[O2, O6]` | Chat-based human approval in Enterprise and paid Cloud; absent in Community `[O9]` | Sandboxed agent harness; external-vault integrations are beta. `[O1]`-`[O9]` |
| **Infisical Agent Vault** | A proxy attaches credentials; the agent holds only a session token `[I1, I2]` | Orchestrator creates time-bound, bundle-scoped sessions `[I2, I3]` | Proxy-shaped, self-hostable; standalone variant uses a MITM proxy. `[I1]`-`[I8]` |

Every external cell above is a one-line summary of primary sources. The full matrix, the caveats
per tool, and the places competitors are stronger are in [docs/comparison.md](docs/comparison.md).
[docs/sources.md](docs/sources.md) is the URL index: each `[ID]` maps to one entry there. That
index records two dates and does not blur them: `2026-11-29` is when the research artifact
captured the pages and the wording used here, and `2026-11-30` is a live re-fetch in which all 31
URLs returned HTTP `200`. Anything not in that index is deliberately not claimed here.

- [docs/architecture.md](docs/architecture.md) maps the workspace crates, sockets, leases, audit chain, and Ferryx integration points.
- [docs/demo.md](docs/demo.md) is a runnable walkthrough with expected exit codes.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
