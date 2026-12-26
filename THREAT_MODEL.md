# Threat model

Scope: the `keyferryx` workspace crates as of the working tree on top of commit `eeabf635`,
including the uncommitted work listed below, and the standalone broker they build (`keyferryx`
binary, `agent.sock` and `owner.sock`). The uncommitted changes are load-bearing for this
document, so they are named rather than assumed:

- `crates/keyferryx-core/src/service/capability.rs` — new signed agent-capability map.
- `crates/keyferryx-core/src/identity.rs` — the ACL-strength marker is now a signature-checked
  envelope instead of a plain text file.
- `crates/keyferryx-core/src/store/sync.rs` — sync records now carry an Ed25519 signature.
- `crates/keyferryx-core/tests/security_suite/tamper_boundaries.rs` — the tests that exercise
  the three items above.

Those four are the ones this document reasons about directly. The wider uncommitted set in the
same tree also moves surfaces the sections below describe, and it is listed here so the scope
statement is not narrower than the truth: `service/broker.rs`, `service/agent.rs`,
`service/owner.rs`, `service/identity_broker.rs`, `store/devices.rs`, `store/schema.rs`,
`store/mod.rs`, `crates/keyferryx/src/cli/mod.rs`, `crates/keyferryx/src/cli/transport.rs`, and
`crates/keyferryx/src/mcp.rs`.

A reader checking this document against a clean checkout of `eeabf635` will not find
`capability.rs` or the signature checks, and should treat those claims as unverified there.

The Ferryx daemon, relay, and device-sync host are named as trust boundaries because they consume
`keyferryx-core`, but they live in a separate repository and are **not** verified by this
document. External product claims are cited to [docs/sources.md](docs/sources.md).

## Premise

The coding agent runs under the same OS user as the owner. It can read and write the user's files, connect to the user's sockets, run arbitrary programs, and type into its own PTY. It is not root, and it cannot read memory of processes it did not start. Same-UID ptrace and code injection are out of scope. The agent is untrusted because its inputs come from prompts, repositories, tools, and MCP servers that the owner does not fully control.

This premise is deliberately weaker than "the agent is a normal trusted CLI". It explains why a terminal yes/no prompt is not enough: a prompt-injected agent can answer it.

## Assets

| Asset | Where it lives | Protection |
| --- | --- | --- |
| Secret values | age ciphertext in `vault.db`; plaintext only inside the broker and in the pinned child or one HTTP header | X25519 recipients, broker-only identity, zeroizing buffers, redaction |
| Device identity (X25519 plus Ed25519 signing key) | OS keystore under `org.keyferryx.device`; optional Linux `identity.age` fallback | OS ACL on macOS, default keystore access elsewhere, explicit opt-in for file fallback |
| Session capabilities | Ed25519-signed envelope in store meta mapping a SHA-256 digest to a principal name; the token is handed to the agent as `KEYFERRYX_SESSION_TOKEN` | Ed25519 signature bound to the broker device id, broker-side SHA-256 digest lookup, owner-minted and owner-revocable. The token is a **bearer credential**: nothing in this crate binds it to a process, session id, or PID |
| Lease tokens | held by the agent after issue | Ed25519 signature, item/principal/machine/purpose binding, TTL, max uses, signed revocation state |
| Policy | signed envelope in store meta | Ed25519 signature, revision floor, fail-closed parse |
| Audit chain | `audit.jsonl` and `audit-<n>.jsonl` | hash chain, Ed25519 signatures, single-writer lock |
| Owner approval decision | OS presence prompt, one decision at a time | LocalAuthentication, Windows Hello, or polkit; never a TTY yes/no answer |

## Trust boundaries

```text
 coding agent / MCP skill   ── agent.sock ──>  broker process
 (untrusted, same UID)      <── leases ──────  (only vault plaintext writer)
                                                  |
 owner UI / CLI             ── owner.sock ──>     |  OS presence service
 (trusted person)           <── reveal ──────      |  (fresh decision)

 remote machine (Ferryx)    ── relay ────────>  vault-owning machine
 sealed lease, no vault.db     E2E channel      policy, presence, plaintext

sync storage (Ferryx)      <── ciphertext ──  my devices (SAS enrolled by Ferryx)
```

The agent process and the broker are different trust domains even though they share a UID. The broker is the only process that loads the device identity and decrypts items. On Unix the agent socket is `0600` and the broker verifies the peer UID. On Windows the two loopback TCP endpoints each require a 32-byte token presented in `hello`, and the broker compares it in constant time.

The owner is trusted to make decisions, not to type secrets into an agent. The relay is untrusted
transport. In the Ferryx host, remote leases are sealed to the remote attach key and remote
machines hold no `vault.db` or keystore identity. Sync stores ciphertext only.

Device enrollment uses a displayed SAS plus presence on the existing device, and that is **Ferryx
work, not this repository**: there is no SAS implementation and no socket-reachable enrollment
path in `keyferryx` at this revision (see attacker model 5). The sync record signature described
in attacker model 9 is implemented here, but the device registry it verifies against is not
attested, so enrollment trust is the host's problem.

## Attacker models and mitigations

### 1. Prompt-injected coding agent

The agent tries `reveal`, `approvals.decide`, `policy.apply`, or direct edits to `vault.db`.

- `AgentMethod::parse` maps owner method names to `Forbidden` and returns `METHOD_NOT_AVAILABLE` before owner dispatch (`crates/keyferryx-core/src/service/agent.rs`).
- Only the owner socket reaches `owner_reveal`, `owner_decide`, and `owner_policy_apply` (`crates/keyferryx-core/src/service/owner.rs`).
- Owner mutations call `confirm_owner` on the broker. A script that answers "y" in the agent PTY does not reach this path (`crates/keyferryx-core/src/presence.rs`).
- Policy reload on startup verifies an Ed25519 envelope. Any damage becomes an empty policy, so an unknown request becomes `Ask`, never `Allow` (`crates/keyferryx-core/src/policy/persistence.rs`).

Residuals:

- If the human approves every OS prompt without reading it, the attacker still wins. That is a human decision, not a broker bypass.
- A stolen session capability is a full impersonation of the principal it names. There is no
  session or process binding in this crate: a token read out of an agent's environment works from
  any process on the machine until the owner revokes it. See attacker model 8.
- `owner_mint_session_capability` and `owner_revoke_session_capability` are `Broker` methods with
  no `confirm_owner` call and no `dispatch_owner` arm. `session.mint` is in the agent-forbidden
  list, so no socket reaches it; only in-process callers (the Ferryx host) can mint. The check
  that a mint is owner-authorized therefore lives in the embedding host, not here.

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
- Device operations are refused on the agent surface: `device.add` and `device.remove` are in
  `is_forbidden_agent_method` (`crates/keyferryx-core/src/service/broker.rs`). They are also
  absent from `dispatch_owner`, so at this revision there is no socket-reachable enrollment or
  removal path at all. `Store::add_device` / `Store::remove_device` exist as library calls only
  (`crates/keyferryx-core/src/store/devices.rs`).
- The Ferryx host requires matching SAS codes plus presence on the existing device before
  enrollment and lists items to rotate after removal. SAS enrollment is not implemented in this
  repository, and since there is no `devices` handler here, the `devices` CLI command exits with
  `METHOD_NOT_AVAILABLE` against a standalone broker.

Residual: a removed device keeps ciphertext and any plaintext it saw while authorized. Revocation
stops new decryptable items; it cannot erase old files. Because no broker-level removal path
exists at this revision, the rotation guarantee is a property of the embedding host and of direct
library use, not of the standalone broker.

### 6. Same-UID keystore reader

Another binary under the same UID tries to read the device identity directly.

- On macOS new items use `SecAccess` with a single trusted application, `current_exe()`. Other same-UID binaries get a macOS confirmation dialog rather than a silent read. An explicit user approval of that dialog still works, and root or code injection into the trusted binary defeats the ACL (`crates/keyferryx-core/src/identity/macos.rs`).
- On Linux and Windows the keystore default applies with no per-binary executable restriction. The same-UID premise accepts this as residual. The Linux file fallback is worse: `identity.age` is unencrypted and requires `KEYFERRYX_ALLOW_FILE_IDENTITY=1` (`crates/keyferryx-core/src/identity/file.rs`).
- The `identity-acl` marker records what was applied, and it is signed: the broker writes an
  Ed25519 envelope over the device id and strength (`crates/keyferryx-core/src/identity.rs`,
  uncommitted). A marker that fails to verify is reported as degraded, so a same-UID writer
  cannot hide a fallback. An absent marker reads as "nothing recorded", not as binary-scoped.

Residual: signing the marker makes the *report* honest, not the ACL stronger. On Linux and
Windows another binary under the same UID still reaches the keystore item, correctly signed
marker or not. On macOS the ACL is the real control, and it fails open to a user-approvable
dialog rather than closed.

For context, Windows Hello and native OS unlock dialogs are also used by other tools. 1Password shell plugins use fingerprint, Apple Watch, or system auth and an approval dialog with a terminal session [1P4, 1P5]. Bitwarden MCP documents native OS unlock behavior while warning that the AI can read vault items and expose them in responses [B2, B4].

### 7. Rollback of a signed envelope

A same-UID writer restores an older but validly signed policy envelope, or an older capability map, and tries to widen access. This attacker already has the user's files, so it is inside the premise rather than outside it.

- Both envelopes carry a monotonic `revision` and a stored floor in `vault.db` meta. A loaded envelope whose `revision` is below that floor is refused: the policy path returns `PolicyIntegrityEvent::Rollback`, the capability path returns `CapabilityIntegrityEvent::RevisionBehindHint`. The policy loader additionally takes a caller-supplied floor and uses `max(caller_floor, stored_floor)`, though the broker currently passes `0` and relies on the stored floor (`crates/keyferryx-core/src/policy/persistence.rs`, `crates/keyferryx-core/src/service/capability.rs`).
- A capability envelope is also bound to the broker device id and signature-checked, so a hand-written row naming a different device, or one with a bad signature, cannot bind a principal.

Residual: the floor lives in the same `vault.db` a same-UID writer can edit. An attacker who replaces the envelope and lowers the floor in one step defeats the check. Genuine anti-rollback protection needs monotonic state outside attacker-writable files, which this repository does not have yet. Do not read the revision floor as durable rollback protection.

### 8. Stolen session capability

An agent, or anything else under the same UID, reads `KEYFERRYX_SESSION_TOKEN` from a process
environment, a crash dump, a debug log, or a transcript, and presents it to `hello`.

- `hello` resolves the presented token by SHA-256 into the signed capability map and adopts the
  principal it names (`crates/keyferryx-core/src/service/agent.rs`,
  `Broker::principal_for_capability` in `crates/keyferryx-core/src/service/broker.rs`).
- Revocation is a map edit (`owner_revoke_session_capability`), so a revoked token resolves to
  `anonymous` on its next `hello`.
- The capability is not a secret value: holding it grants the principal's policy, not a vault
  item, and every owner operation still needs OS presence.

Residual: the token is a bearer credential with no process, session, or PID binding in this
crate. Whoever holds it acts as that principal until the owner revokes it. Keyferryx mints it,
stores the digest, and checks it; it does not tie it to the process that is supposed to use it.
In the Ferryx host a per-pane token is minted and revoked on session close, but that binding is
the host's bookkeeping, not an enforced property of the token.

### 9. Hostile relay rewriting sync records

A relay or a peer replays, alters, or tombstones a sync record it observed. This is the seam the
Ferryx sync host uses, so the record format is in scope even though the transport is not.

- Each `SyncRecord` carries `writer_device_id` and an Ed25519 `signature` over a domain-separated
  preimage binding the item id, version, timestamp, tombstone flag, a SHA-256 of the blob, and the
  writer id (`crates/keyferryx-core/src/store/sync.rs`).
- A record is accepted only when the signature verifies against the key on file for the named
  writer and that device is enrolled and unrevoked. `writer_device_id` alone authenticates
  nothing, because a relay can copy that string from any record it has seen.
- A relay that holds only ciphertext has no device key, so it cannot mint, alter, or tombstone a
  record that verifies.

Residual: the device registry is not itself attested. A same-UID writer can insert a device row
with its own key and then sign records as that device, so the signature check only raises the bar
against a relay that is not already running as the user. It stops a hostile transport, not a
local writer.

### 10. Agent driving the owner's GUI

A prompt-injected agent does not ask for a lease. It types into the desktop, clicks the approval
card, or moves the mouse to the OS presence dialog, hoping to convert its own automation into an
approval the broker accepts.

- Approval is not a window message. `owner_decide` calls `Presence::confirm` inside the broker
  process, and the value it returns comes from LocalAuthentication, Windows Hello, or polkit
  (`crates/keyferryx-core/src/presence.rs` and its platform modules). Nothing on the agent socket
  can answer that call; the method names are in `is_forbidden_agent_method` and the agent dispatch
  table has no arm for them.
- There is no yes/no terminal fallback. A `y` typed into a PTY is not a presence result. On a Linux
  server without a desktop, an owner command typed in a terminal starts `pkttyagent`, and polkit asks
  there for the login password (`crates/keyferryx-core/src/presence/terminal.rs`). An agent that
  drives that shell still needs the password, which neither the CLI nor the broker sees.

Residual: an agent that can drive the GUI can still click **Approve** on the card, and it can read
whatever the owner leaves on screen, including a value shown by `keyferryx reveal`. On a machine
where the OS presence prompt is satisfied without a fresh human action (an unlocked session with
Touch ID auto-approval, a cached polkit authorization inside its timeout, or a user who approves
every dialog reflexively), the gate degrades to "did the user notice". This is a property of the
OS authentication policy and the owner's habits, not something this broker can enforce. The
control that survives is that a GUI-driving agent still cannot produce a presence result the OS
did not grant, and every approval it provokes is a signed audit entry naming the principal.

## Explicit non-goals

Keyferryx does **not** claim to protect against root, a same-UID debugger using ptrace, code
injection into the pinned broker binary, or a user who deliberately approves a malicious binary.
It does not sandbox a compromised pinned program after it receives a secret. It does not erase
secrets from a device that has already decrypted them. It does not give durable anti-rollback
protection to the signed policy or capability envelopes, because their revision floor is stored
in the same attacker-writable `vault.db`. It does not bind a session capability to a process or
session, so a stolen token is usable until revoked. It does not attest the device registry, so a
same-UID writer that enrolls its own device can sign sync records as that device. It has no
socket-reachable device enrollment, removal, or `status` handler at this revision, so device-lifecycle
guarantees belong to the embedding host or to direct library use. It is not "unhackable", and any
"zero knowledge" wording must be read with the boundary above: the owner machine decrypts to
inject into a pinned process or a single header, while agent surfaces, relay paths, and sync
storage see only metadata or ciphertext.

It also does not stop an agent that drives the GUI from clicking an approval, and it does not
control what the owner leaves visible on screen. That residual is attacker model 10.

## Further reading

- [SECURITY.md](SECURITY.md) for reporting, primitive inventory, and audit verification.
- [docs/comparison.md](docs/comparison.md) for how other tools position their agent access.
- [docs/architecture.md](docs/architecture.md) for where each boundary is enforced in the tree.
- [docs/sources.md](docs/sources.md) for the dated URLs behind every external claim. Bracketed IDs such as `[1P1]`, `[B2]`, `[O3]`, and `[I1]` are keys into that index.

### One-request use, holders and phone approvers

- Where a value may go comes from the item, which only the owner edits. An agent cannot add a host.
- A grant replaces repeated prompts, not the decision: creating one needs presence, or a signature
  from an accepted phone that covers its limits. Every use rechecks expiry, count and revocation.
- A holder authenticates only the asking machine. The name after `machine:<id>/` is that machine's
  own claim, so a grant for one of its agents is really a grant for that machine.
- `use.run` on another machine gives that machine the value for the life of the program.
- An accepted phone can approve anything this broker can ask. Losing it unlocked is like losing
  presence on this machine; remove it from the approver list.
- A linked item is only as protected as the `op` or `bw` session behind it. The broker refuses a
  provider program that changed since the owner connected it.
