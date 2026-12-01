# Self-hosted setup note draft (do not post)

Intended audience: someone who runs agents on their own machines and will not sign up for a hosted vault. Keyferryx has no hosted component, so "self-hosted" here means "build it and run the daemon yourself." There is no server to deploy and no account to create.

> [!WARNING]
> Do not publish this until `launch/CHECKLIST.md` passes. There is no released binary: everything below builds from source at the commit named in `README.md`.

## What you run

One long-lived process on the machine that holds the vault: `keyferryx daemon`. It owns `vault.db`, the audit chain, and the writer lock, and it is the only process that decrypts items. Agents talk to it over `agent.sock`; you talk to it over `owner.sock`. On Windows both are loopback TCP with a 32-byte token file instead of Unix sockets (`crates/keyferryx-core/src/service/transport.rs`, ports 27741 and 27742).

Nothing dials out. The only outbound request keyferryx makes is the `http_request` your lease authorizes, to a host in the lease allowlist. There is no telemetry and no account server.

## Prerequisites

- Rust 1.89 (pinned by `rust-toolchain.toml`); build with `cargo build --release`.
- An OS keystore: macOS Keychain, Windows Credential Manager, or a Secret Service provider on Linux. On Linux without a Secret Service you must opt in explicitly with `KEYFERRYX_ALLOW_FILE_IDENTITY=1`, which stores device keys unencrypted in a `0600` file. That fallback is strictly weaker; see [THREAT_MODEL.md](../THREAT_MODEL.md).
- On Linux, the polkit action `org.keyferryx.approve` from `packaging/linux/org.keyferryx.approve.policy`, installed into your polkit policy directory so presence can be requested. Without the action, presence fails closed and owner operations are refused.

## Run it as a service

Pick a stable home and run the daemon under your OS user, not root:

```sh
export KEYFERRYX_HOME="$HOME/.local/share/keyferryx/home"
mkdir -p "$KEYFERRYX_HOME"
chmod 700 "$KEYFERRYX_HOME"
./target/release/keyferryx daemon --home "$KEYFERRYX_HOME"
```

`keyferryx broker ready` on stderr means the listeners are live. A second daemon on the same home exits 1 with `another broker owns the writer lock`, by design: exactly one process may append to the audit chain.

For a service manager, point it at the same `daemon --home` command and the same user. On macOS the daemon may be started by `launchd` without a GUI session; in that case presence must run through the helper. Set `KEYFERRYX_PRESENCE_HELPER=1` so the broker spawns `keyferryx presence-helper` for each decision instead of calling LocalAuthentication in its own process (`crates/keyferryx/src/daemon.rs`, `choose_presence`). Do not set that variable when the daemon has GUI access and you prefer the in-process prompt.

## Give an agent access

Registration is one-time per agent identity and creates a pending approval. The owner approves with real OS presence; the capability printed then goes into that agent's environment only.

```sh
./target/release/keyferryx register my-agent
export KEYFERRYX_SESSION_TOKEN='<capability printed after approval>'
./target/release/keyferryx whoami
```

The capability is not a secret value and carries no vault data, but treat it as a credential: anyone holding it acts as that principal until it is revoked.

## Wire it into an MCP client

`keyferryx mcp` speaks MCP over stdio and reads both `KEYFERRYX_HOME` and the agent capability from its own environment: `KEYFERRYX_SESSION_TOKEN`, or `KEYFERRYX_AGENT_CAPABILITY` as the standalone fallback (`crates/keyferryx/src/mcp.rs`). The binary's entry point accepts `mcp` only as a bare argument (`crates/keyferryx/src/main.rs`), so configuration goes in the client's environment block, not in flags. Substitute real absolute paths, and keep the capability out of any committed file.

Claude Code:

```sh
claude mcp add --scope user \
  --env KEYFERRYX_HOME="$HOME/.local/share/keyferryx/home" \
  --env KEYFERRYX_SESSION_TOKEN="$KEYFERRYX_SESSION_TOKEN" \
  --transport stdio keyferryx -- /absolute/path/to/keyferryx mcp
```

`--transport stdio` must sit between the last `--env` and the server name; Claude Code otherwise reads the name as another `KEY=value` pair and rejects the command.

Cursor, in `~/.cursor/mcp.json`:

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

Codex writes stdio servers to `~/.codex/config.toml` through its own CLI, whose `add` form is `codex mcp add <NAME> -- <COMMAND>...` (`codex-rs/cli/src/mcp_cmd.rs`). Codex's `add` has no documented `--env` flag in the arguments this note checked, so set `KEYFERRYX_HOME` in the environment Codex runs under before running:

```sh
export KEYFERRYX_HOME="$HOME/.local/share/keyferryx/home"
export KEYFERRYX_SESSION_TOKEN='<capability>'
codex mcp add keyferryx -- /absolute/path/to/keyferryx mcp
```

The tool list is `list_items`, `request_access`, `exec_with_secret`, `http_request`, `lease_status`, `revoke_my_leases`, and `browser_fill_login`. No tool returns a secret value; `browser_fill_login` reports `isError` outside a host that advertises the `browserFill` capability, which the standalone broker does not.

## Back up and keep

Back up `vault.db`, `audit.jsonl` and any `audit-<n>.jsonl`, and `leases.json` together. The device identity lives in the OS keystore, not in the home directory; a restore without that identity cannot decrypt the vault. Copying `vault.db` alone to another machine does not move your secrets and should be treated as moving ciphertext.

Run `keyferryx audit verify` after any restore. A broken chain exits non-zero and names the first bad sequence.

## What this setup does not give you

- No team access control, no org directory, no browser extension.
- No protection against root, same-UID ptrace, or a program you pinned that chooses to exfiltrate its value.
- No multi-device sync or remote sealed leases in this repository. Those are described as Ferryx-host capabilities in [docs/architecture.md](../docs/architecture.md) and are not implemented here.
- No stable vault format yet. `0.1.0` early development; see [SECURITY.md](../SECURITY.md).

DRAFT ONLY. No posting, tags, or release activity. Verify every version and path against the tree before this goes anywhere public.
