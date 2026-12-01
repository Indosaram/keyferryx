# Architecture

This document describes the working tree on top of commit `eeabf635`, including the uncommitted capability-map work in `service/capability.rs`. It names modules so you can check each statement against the tree.

## Workspace crates

- **`keyferryx-core`** owns the vault, identity, policy, leases, presence trait, audit chain, and both broker surfaces. Everything security critical is here.
- **`keyferryx`** is the CLI binary and a small library that dispatches it. It owns argument parsing, owner-side request construction, socket transport, the daemon runtime, and the presence helper entry point. It contains no vault logic.

Core modules:

| Module | Responsibility |
| --- | --- |
| `crypto.rs` | age X25519 encryption and zeroizing decryption buffers |
| `identity.rs`, `identity/macos.rs`, `identity/file.rs` | broker-only device identity, OS keystore, macOS binary-scoped ACL, Linux opt-in file fallback |
| `store/` | SQLite ciphertext rows, item schema, device registry, rekey, Lamport versions |
| `policy/` | strict TOML parse, glob and tag matchers, signed envelope, monotonic revision floor (local, not durable anti-rollback) |
| `lease/` | signed tokens, purpose constructors, exec pinning, HTTP purpose, revocation state and epoch |
| `presence/` | one-decision OS confirmation trait and platform implementations |
| `audit.rs` | signed hash chain, rotation, single-writer lock |
| `service/` | broker state, agent and owner dispatch, exec, HTTP delivery, transport, endpoints |
| `service/capability.rs` | Ed25519 envelope binding agent capability tokens to principals, device-bound, with a local revision floor |

## Broker startup and single writer

`keyferryx daemon --home <dir>` calls `keyferryx::daemon::run`. It resolves an identity store and a persistent device id, builds `BrokerConfig`, then `Broker::start`. Startup acquires `WriterLock::acquire(home)`, which takes an exclusive OS lock on `<home>/broker.lock`, increments `<home>/broker.epoch`, and returns a `WriterGuard`. `Audit::append` requires `&WriterGuard`, so code without ownership cannot compile an append. A second daemon on the same home fails with `BROKER_BUSY` instead of forking the audit chain.

The broker loads policy with `load_policy`, records a `PolicyIntegrity` event if the envelope was damaged, records `BrokerStarted`, and starts its listeners. On shutdown it drains in-flight requests, records `BrokerStopped`, flushes lease state, syncs the epoch anchor, and drops the guard.

## Socket split

On Unix, `default_endpoints` creates two 0600 Unix sockets under the broker home:

- `<home>/agent.sock` for untrusted agent methods.
- `<home>/owner.sock` for owner methods.

The CLI resolves these in `keyferryx/src/cli/transport.rs`: `SocketTransport` chooses the socket by `Surface`. Both Unix listeners check the peer UID: the agent endpoint in `service/agent.rs` and the owner endpoint in `service/owner.rs`, through `verify_unix_peer` in `service/transport.rs`. The UID check restricts a connection to the same user, which every agent already is; it is not an authorization boundary against the agent. Owner authorization is the broker-side presence check, and 0600 permissions on the socket directory.

The split is enforced in dispatch:

- Agent: `hello`, `status`, `list_items`, `agent.register`, `request_lease`, `exec`, `http_request`, `browser_fill`, `lease_status`, `revoke_own`. `browser_fill` is parsed and dispatched, but without a host-installed fill handler it returns `UNSUPPORTED`; the standalone broker never installs one, so it is a Ferryx-host method in practice.
- Owner dispatch today: `approvals.list`, `approvals.decide` (also accepted as `decide`), `item.add`, `item.update`, `item.delete`, `reveal`, `import`, `policy.apply`, `policy.show`, `lease.issue`, `revoke`, `audit.tail`, `audit.verify`, `audit.stats`, and `items.list` / `owner_items_list`. Three owner names the CLI can send have no broker handler in this commit: `status` (so `keyferryx init` exits 4), `devices`, and `policy.check`.
- Owner names are explicitly listed in `is_forbidden_agent_method` and return `METHOD_NOT_AVAILABLE` on the agent surface.

On Windows there are no Unix sockets. The broker binds loopback TCP ports 27741 for agent and 27742 for owner and writes `<home>/agent.port` and `<home>/owner.port` with a fresh 32-byte hex transport token. The client reads the token file, sends `hello` with `transport_token` first, and the broker compares it in constant time. Each new daemon start writes a new token.

## Lease lifecycle and pinning

1. **Request.** `keyferryx request --item <id> --purpose browser:<origin>|ssh:<host> --reason <text>` calls `request_lease` on the agent socket. The CLI parser accepts only those two purpose forms.
2. **Policy.** The broker loads the signed policy and evaluates principal, machine, item tags, and purpose kind. `Deny` is audited and refused. `Ask` creates a pending approval. `Allow` issues directly, except an interpreter exec is always downgraded to `Ask`.
3. **Owner decision.** `keyferryx approvals` lists pending items, `approve <id> [--ttl N] [--interpreter-ok]` or `reject <id>` decides. `owner_decide` calls `Presence::confirm` on the broker before creating the grant. Approval timeouts return `Rejected { timeout: true }`.
4. **Issue.** `Broker::issue_lease` builds a `Lease` with item, principal, machine, purpose, issued time, expiry, max uses, and a random nonce. The signing key never leaves the broker. The token is base64url postcard data plus an Ed25519 signature. It carries metadata only.
5. **Use.** `exec` verifies the signature, expiry, clock skew, principal, machine, revocation state, and use count. It canonicalizes the program again, re-hashes it, renders argv against anchored regexes, consumes one use, loads the secret, and spawns with a cleared environment. `http` verifies the same token and injects the value into one header on allowed hosts, rechecking each redirect hop.
6. **Revoke.** `keyferryx revoke --lease <id> | --principal <name> | --item <id> | --all` writes signed revocation state. The agent may also call `revoke_own` for its own principal. Lease state carries an epoch anchor in store meta so a restored older file is rejected.

TTL is 1 second to 24 hours. Default is 3600 seconds. Policy defaults to 10 uses. Interpreters need `--interpreter-ok` on the owner approval, and even a policy `allow` cannot bypass that.

## Audit chain and writer lock

Each `audit.jsonl` line is a JSON entry with sequence, timestamp, device id, writer epoch, event, optional metadata, `prev_hash`, and an Ed25519 signature over the SHA-256 of the unsigned entry. `Audit::verify` walks all rotated files, checks sequence continuity, previous hash, and signature, and returns `VerifySummary { entries, files }`. The chain records lease issue, use, denial, approval, rejection, revocation, item changes, policy changes, broker start and stop, and no secret values.

`keyferryx audit verify` and `audit tail --n <count>` (default 50) read this chain through the owner socket. `keyferryx audit stats --since <duration> --json` verifies the chain, then aggregates events whose timestamp falls in `[now - duration, now]`. The owner handler accepts `1h`, `24h`, `7d`, `30d`, or a bare integer number of seconds; an invalid value is `BAD_REQUEST`. Stats contain counts and ranked metadata only: no secret values, raw tokens, or lease token strings are included. The agent surface rejects `audit.stats` with `METHOD_NOT_AVAILABLE`.

## Ferryx daemon embedding and rolling handover

Ferryx is a separate project. Its Wave 3 work hosts `keyferryx-core::Broker` inside the Ferryx daemon with `<app data>/vault` as the home. It advertises a `vaultBrokerV1` capability and creates an agent endpoint under the runtime dir plus an owner IPC endpoint. The same `WriterLock` rule applies, so a rolling handover between two daemon processes is safe: the predecessor drops the guard before the successor acquires it, the epoch increments once, and leases survive because lease state uses the anchored epoch.

Ferryx mints a per-session capability at PTY spawn and sets `KEYFERRYX_SOCKET` plus `KEYFERRYX_SESSION_TOKEN` in that session only. An agent cannot self-declare its principal. The same `keyferryx-core` dispatch rules run inside the host, and the UI can enable `vault mcp` registration per agent. Those host pieces are outside this repository.

## Remote sealed leases and SAS multi-device sync

Ferryx Wave 4 adds two capabilities on top of this core:

- `vaultRemoteLeaseV1`: the remote daemon runs in `remote` mode with no `vault.db` and no keystore identity. It forwards `request_lease` over the existing end-to-end attach channel. The vault-owning machine runs policy and presence, then returns a signed lease plus a value sealed to the remote attach key. The remote holds it in memory only. Revocation is broadcast; the remote honors it online, and TTL caps offline use.
- `vaultSyncV1`: new devices create an identity and send public keys. Both screens show a six-digit SAS derived from the joined public keys and a session nonce. The existing device approves only after the codes match and presence succeeds, then the store rekeys items to the new recipient set. Sync batches are at most 1 MB, higher Lamport version wins, and tie breaks deterministically.

The relay sees ciphertext and sealed offers, never a plaintext secret or a lease token on remote disk. The `rekey` primitive lives in `crates/keyferryx-core/src/store/rekey.rs`; the relay and SAS protocol live in the Ferryx host.

See [THREAT_MODEL.md](../THREAT_MODEL.md) for the trust boundaries this creates and [demo.md](demo.md) for the commands you can run today.
