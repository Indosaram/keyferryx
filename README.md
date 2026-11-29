# keyferryx

Secrets broker for coding agents: agents ask, you approve, secrets never hit context or disk.

Status: early development. This is not a released binary yet. Build from source or wait for a published artifact.

## What it does

An untrusted coding agent runs under your OS user. It can read your files and connect to your sockets. Today that usually means API keys land in environment variables, dotfiles, tool output, or model context. Keyferryx moves the decision to a broker that holds the vault and the OS keystore identity. The agent sends a request. The broker checks policy, asks you for a decision, and uses the secret only inside its own process. The agent receives a lease token, never the value.

The three delivery paths implemented now are:

- `keyferryx exec` runs a canonical, hash-pinned program with the secret in one environment variable and a cleared child environment.
- `keyferryx http` sends the value in exactly one allowlisted header, to allowlisted hosts, with no automatic redirects.
- `keyferryx reveal` returns a value to the owner only, after a fresh OS presence check.

## Architecture

```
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

The sockets are separate, and the agent socket has no owner method. The agent socket checks peer UID on Unix. On Windows it is a loopback port guarded by a 32-byte transport token. The owner socket relies on 0600 permissions on Unix and the transport token on Windows. See [docs/architecture.md](docs/architecture.md) for the full picture.

## Quickstart

Build and start a broker in one terminal. The `init` command checks the owner socket, though the broker's `status` handler is not implemented at this commit. Use `list` to confirm the sockets are live.

```sh
cargo build --release
export KEYFERRYX_HOME="$HOME/.local/share/keyferryx/home"
./target/release/keyferryx daemon --home "$KEYFERRYX_HOME"
```

In a second terminal, still in the source checkout, add an item. The secret is read from stdin. It is never a CLI flag. Use a fake value for a first run.

```sh
export KEYFERRYX_HOME="$HOME/.local/share/keyferryx/home"
printf '%s\n' 'example-only-value' | ./target/release/keyferryx add api_key --title demo-key --stdin
./target/release/keyferryx init
./target/release/keyferryx list
./target/release/keyferryx audit verify
```

To use `request`, `exec`, `http`, and `leases`, the agent needs a capability. `keyferryx register` sends `agent.register` on `agent.sock` and creates a pending owner approval. After the owner approves with an OS presence prompt (Touch ID, Windows Hello, or polkit on Linux), pass the returned capability in `KEYFERRYX_SESSION_TOKEN`.

```sh
./target/release/keyferryx register agent-demo       # prints a principal and capability
export KEYFERRYX_SESSION_TOKEN='<printed-capability>'
./target/release/keyferryx whoami
```

The CLI exposes request purposes `browser:<origin>` and `ssh:<host>` through `request --purpose`. `exec` and `http` need a lease whose purpose matches the target program or host, issued by a host that constructs those wire purposes. See [docs/demo.md](docs/demo.md) for the exact command sequence and exit codes.

### CLI surface used above

| Command | Real flags from `cli/model.rs` |
| --- | --- |
| `init` | none (plus global `--json`, `--home`); broker `status` handler is not implemented at this commit |
| `add <kind>` | `--title`, `--username`, `--origin`, `--tag`, `--stdin` |
| `list` | `--agent` (plus global flags) |
| `request` | `--item`, `--purpose`, `--reason` |
| `exec` | `--item`, `--env`, `--lease`, `--program`, then trailing argv after `--` |
| `http` | `--item`, `--method`, `--url`, `--lease`, `--header`, `--body` |
| `audit verify` | none (plus global flags) |

There is no `--secret` flag. A secret in argv exits with status 2.

## Standalone keyferryx versus Ferryx

Ferryx is a separate project that hosts the same `keyferryx-core` broker inside its daemon. This repo is the standalone CLI and library.

| Concern | Standalone keyferryx | Ferryx host |
| --- | --- | --- |
| Broker process | `keyferryx daemon` in your terminal or service manager | embedded in the Ferryx daemon, with rolling handover and one writer epoch |
| Agent identity | `keyferryx register` plus a presence-approved capability in `KEYFERRYX_SESSION_TOKEN` | per-session capability minted when a terminal pane spawns |
| Surfaces | `agent.sock` and `owner.sock` under `KEYFERRYX_HOME` | two endpoints in the Ferryx runtime dir, plus optional `vault mcp` |
| Remote machines | not built into this repo | relay-carried sealed leases and SAS device enrollment in the Ferryx branch |
| UI | none here | approval card, Passwords and Secrets panel, audit view |

Both share the same core rules: presence-gated owner actions, policy evaluation before lease issue, signed leases, and hash-chained audit events.

## Security highlights

- Secrets are encrypted with age X25519 recipients before they reach SQLite. Only the broker holds the device identity.
- Device identity keys live in the OS keystore. On macOS new items get a binary-scoped ACL that trusts only the creating executable. Linux and Windows have no equivalent per-binary ACL.
- Every owner mutation requires a fresh OS presence decision enforced in the broker, not a terminal prompt.
- An agent can never call `reveal`, `approvals.decide`, `policy.apply`, or `item.add`. Those names are refused on the agent surface.
- Policy is Ed25519 signed, versioned, and rollback resistant. A damaged envelope becomes an empty policy, so access fails closed.
- A lease is Ed25519 signed and bound to item, principal, machine, purpose, expiry, and use count. Revocation and a persisted epoch invalidates tokens.
- The audit log is a hash chain of Ed25519 signed entries with a single-writer lock. `keyferryx audit verify` checks the full chain.
- Keyferryx is not "zero knowledge" in the marketing sense, and it does not protect against root or malware with the same UID. Read [docs/threat-model.md](docs/threat-model.md) for the exact boundary and [SECURITY.md](SECURITY.md) for reporting.

## Comparison and background

- [docs/comparison.md](docs/comparison.md) compares the agent-secret delivery model with 1Password CLI, Bitwarden MCP, OneCLI, and Infisical Agent Vault, using only verified primary sources.
- [docs/sources.md](docs/sources.md) is the dated URL index behind every external claim.
- [docs/architecture.md](docs/architecture.md) maps the workspace crates, sockets, leases, audit chain, and Ferryx integration points.
- [docs/demo.md](docs/demo.md) is a runnable walkthrough with expected exit codes.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
