# Threat model

Scope: `keyferryx` at commit `7ebdad7a` and its workspace crates. The Ferryx daemon, relay, and device-sync host are described as trust boundaries because they consume `keyferryx-core`, but their implementation lives in a separate repository. External product claims are cited to [sources.md](sources.md).

## Premise

The coding agent runs under the same OS user as the owner. It can read and write the user's files, connect to the user's sockets, run arbitrary programs, and type into its own PTY. It is not root, and it cannot read memory of processes it did not start. Same-UID ptrace and code injection are out of scope. The agent is untrusted because its inputs come from prompts, repositories, tools, and MCP servers that the owner does not fully control.

This premise is deliberately weaker than "the agent is a normal trusted CLI". It explains why a terminal yes/no prompt is not enough: a prompt-injected agent can answer it.

## Assets

| Asset | Where it lives | Protection |
| --- | --- | --- |
| Secret values | age ciphertext in `vault.db`; plaintext only inside the broker and in the pinned child or one HTTP header | X25519 recipients, broker-only identity, zeroizing buffers, redaction |
| Device identity (X25519 plus Ed25519 signing key) | OS keystore under `org.keyferryx.device`; optional Linux `identity.age` fallback | OS ACL on macOS, default keystore access elsewhere, explicit opt-in for file fallback |
| Session capabilities | store meta, injected into agent env as `KEYFERRYX_SESSION_TOKEN` | broker-side hash lookup, session binding, revocation |
| Lease tokens | held by the agent after issue | Ed25519 signature, item/principal/machine/purpose binding, TTL, max uses, signed revocation state |
| Policy | signed envelope in store meta | Ed25519 signature, revision floor, fail-closed parse |
| Audit chain | `audit.jsonl` and `audit-<n>.jsonl` | hash chain, Ed25519 signatures, single-writer lock |
| Owner approval decision | OS presence prompt, one decision at a time | LocalAuthentication, Windows Hello, or polkit; never a TTY answer |

## Trust boundaries

```text
 coding agent / MCP skill   ── agent.sock ──>  broker process
 (untrusted, same UID)      <── leases ──────  (only vault plaintext writer)
                                                  |
 owner UI / CLI             ── owner.sock ──>     |  OS presence service
 (trusted person)           <── reveal ──────      |  (fresh decision)

 remote machine (Ferryx)    ── relay ────────>  vault-owning machine
 sealed lease, no vault.db     E2E channel      policy, presence, plaintext

 sync storage (Ferryx)      <── ciphertext ──  my devices (SAS enrolled)
```

The agent process and the broker are different trust domains even though they share a UID. The broker is the only process that loads the device identity and decrypts items. On Unix the agent socket is `0600` and the broker verifies the peer UID. On Windows the two loopback TCP endpoints each require a 32-byte token presented in `hello`, and the broker compares it in constant time.

The owner is trusted to make decisions, not to type secrets into an agent. The relay is untrusted transport. In the Ferryx host, remote leases are sealed to the remote attach key and remote machines hold no `vault.db` or keystore identity. Sync stores ciphertext only. Device enrollment uses a displayed SAS plus presence on the existing device.

## Attacker models and mitigations

### 1. Prompt-injected coding agent

The agent tries `reveal`, `approvals.decide`, `policy.apply`, or direct edits to `vault.db`.

- `AgentMethod::parse` maps owner method names to `Forbidden` and returns `METHOD_NOT_AVAILABLE` before owner dispatch (`crates/keyferryx-core/src/service/agent.rs`).
- Only the owner socket reaches `owner_reveal`, `owner_decide`, and `owner_policy_apply` (`crates/keyferryx-core/src/service/owner.rs`).
- Owner mutations call `confirm_owner` on the broker. A script that answers "y" in the agent PTY does not reach this path (`crates/keyferryx-core/src/presence.rs`).
- Policy reload on startup verifies an Ed25519 envelope. Any damage becomes an empty policy, so an unknown request becomes `Ask`, never `Allow` (`crates/keyferryx-core/src/policy/persistence.rs`).

Residual: if the human approves every OS prompt without reading it, the attacker still wins. That is a human decision, not a broker bypass.

### 2. Malicious skill or MCP server

The skill asks for a broad secret and tries to turn a pinned exec into arbitrary code.

- A lease carries item, principal, machine, purpose, expiry, and use count. The agent cannot widen any of them (`crates/keyferryx-core/src/lease/token.rs`).
- `LeasePurpose::exec` canonicalizes the program, hashes its bytes, anchors each parameter regex, and checks the environment variable name. Interpreters such as `sh`, `python`, `node`, and `osascript` require a separate warned owner approval, and an `allow` policy rule is downgraded to `Ask` for interpreters (`crates/keyferryx-core/src/lease.rs`, `crates/keyferryx-core/src/policy.rs`).
- At use time the broker re-hashes the pinned program. A swap after approval returns `PROGRAM_CHANGED` and records `LeaseDenied` (`crates/keyferryx-core/src/service/exec.rs`).
- `http_request` injects one header into allowlisted HTTPS hosts, rejects agent attempts to set that header, refuses insecure schemes and unknown hosts, and rechecks every manual redirect hop. Responses are redacted (`crates/keyferryx-core/src/service/http*.rs`).

Residual: the pinned child holds the secret in its environment and can exfiltrate it. Pinning limits which program receives the value; it does not sandbox the program.

### 3. Leaked environment, stdout, shell history, or dotfiles

The agent searches the filesystem for `ANTHROPIC_API_KEY` or prints the environment.

- Secrets are never CLI arguments, and there is deliberately no `--secret` flag. `add --stdin` or the no-echo prompt is the only input path (`crates/keyferryx/src/cli/model.rs`, `cli/owner.rs`).
- `list` returns metadata summaries, not secret values (`crates/keyferryx-core/src/service/agent.rs`).
- All payload fields except row metadata are age ciphertext in `vault.db` (`crates/keyferryx-core/src/store/mod.rs`).
- Exec children get a cleared environment with only `PATH`, `HOME`, `LANG`, `TERM`, the target variable, and Windows essentials (`crates/keyferryx-core/src/service/exec.rs`).

Residual: old credentials already sitting in `.env` files remain readable to the agent. 1Password's own AI guide calls out the same local `.env` mount problem [1P1]. Keyferryx does not delete or rewrite those files. It gives you a different path for new access.

### 4. MITM or compromised relay

A remote machine or relay tries to substitute a lease, read a value, or keep using a revoked grant. This applies to the Ferryx host, which uses `keyferryx-core` but implements its own transport.

- Leases are signed, so a relay cannot mint or alter one.
- Revocation state is signed and epoch anchored. A stale epoch is refused after restore or fork (`crates/keyferryx-core/src/lease/state.rs`).
- The Ferryx plan requires sealed leases over the existing E2E attach channel and keeps the relay on ciphertext only. There is no plaintext relay path in the design.
- Infisical Agent Vault uses a proxy that attaches credentials outside the agent, but its docs note that sessions are sent to the proxy over plain HTTP and should stay on a private network or use one proxy per agent [I1, I2, I3]. OneCLI's gateway intercepts HTTPS and caches fetched credentials in memory for 60 seconds [O3, O6]. Both are different deployment shapes from a local broker; neither claim is a statement about keyferryx's transport.

Residual: an offline remote machine can keep using an unexpired lease until it reconnects and hears the revocation. The design caps lease TTL at 24 hours.

### 5. Lost or revoked secondary device

A former device keeps local copies and tries to read new items.

- Items are re-encrypted to the current recipient set with `Store::rekey` when devices change (`crates/keyferryx-core/src/store/rekey.rs`).
- Device operations are owner-only and are refused on the agent surface (`crates/keyferryx-core/src/service/broker.rs`).
- The Ferryx host requires matching SAS codes plus presence on the existing device before enrollment and lists items to rotate after removal. SAS enrollment is not implemented in this repository.

Residual: a removed device keeps ciphertext and any plaintext it saw while authorized. Revocation stops new decryptable items; it cannot erase old files.

### 6. Same-UID keystore reader

Another binary under the same UID tries to read the device identity directly.

- On macOS new items use `SecAccess` with a single trusted application, `current_exe()`. Other same-UID binaries get a macOS confirmation dialog rather than a silent read. An explicit user approval of that dialog still works, and root or code injection into the trusted binary defeats the ACL (`crates/keyferryx-core/src/identity/macos.rs`).
- On Linux and Windows the keystore default applies with no per-binary executable restriction. The same-UID premise accepts this as residual. The Linux file fallback is worse: `identity.age` is unencrypted and requires `KEYFERRYX_ALLOW_FILE_IDENTITY=1` (`crates/keyferryx-core/src/identity/file.rs`).

For context, Windows Hello and native OS unlock dialogs are also used by other tools. 1Password shell plugins use fingerprint, Apple Watch, or system auth and an approval dialog with a terminal session [1P4, 1P5]. Bitwarden MCP documents native OS unlock behavior while warning that the AI can read vault items and expose them in responses [B2, B4].

## Explicit non-goals

Keyferryx does **not** claim to protect against root, a same-UID debugger using ptrace, code injection into the pinned broker binary, or a user who deliberately approves a malicious binary. It does not sandbox a compromised pinned program after it receives a secret. It does not erase secrets from a device that has already decrypted them. It is not "unhackable", and any "zero knowledge" wording must be read with the boundary above: the owner machine decrypts to inject into a pinned process or a single header, while agent surfaces, relay paths, and sync storage see only metadata or ciphertext.

## Further reading

- [SECURITY.md](../SECURITY.md) for reporting, primitive inventory, and audit verification.
- [comparison.md](comparison.md) for how other tools position their agent access.
- [sources.md](sources.md) for the dated URLs behind every external claim here.
