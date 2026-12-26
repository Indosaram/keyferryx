# Security policy

## Supported versions

Keyferryx is at `0.1.0` and in early development. Only the latest commit on `main` is supported for security reports. There are no backports to older commits or tags. Once a release line exists, this section will name the supported versions.

Do not use this code to protect production credentials yet. Treat the vault format and wire protocol as subject to change until a stable release.

## Reporting a vulnerability

Use a private GitHub Security Advisory on <https://github.com/Indosaram/keyferryx/security/advisories/new>. That keeps the report away from public issues until a fix is ready. If GitHub advisories are unavailable, contact the repository owner privately through GitHub before opening any issue.

Please include:

- the commit SHA and platform,
- the smallest reproduction you can share,
- the impact you believe is possible,
- whether the issue needs same-UID access, root, or only agent access.

Do not include real secrets in a report. Use a canary value and say what it is. We will acknowledge private reports, work on a fix, and coordinate disclosure. There is no bug bounty.

## Cryptographic primitives and where they are used

| Primitive | Where it is used | Source |
| --- | --- | --- |
| age with X25519 recipients | Item payloads in `vault.db`. Each item is encrypted to the current device recipient set. ChaCha20-Poly1305 is the authenticated symmetric cipher used inside the age format. | `crates/keyferryx-core/src/crypto.rs`, `crates/keyferryx-core/src/store/mod.rs` |
| Ed25519 signatures | Lease tokens, policy envelopes, and every audit entry. | `crates/keyferryx-core/src/identity.rs`, `lease.rs`, `policy/persistence.rs`, `audit.rs` |
| SHA-256 | Audit hash chain, lease capability digests, executable pinning. | `crates/keyferryx-core/src/audit.rs`, `service/broker.rs`, `lease/purpose.rs` |
| OS keystore wrapping | The broker's device identity (age X25519 identity plus Ed25519 signing key) is stored under service `org.keyferryx.device`, account `device:<UUID>`. | `crates/keyferryx-core/src/identity.rs` |
| Binary-scoped macOS Keychain ACL | New macOS items use `SecAccess` with a trusted application list containing only `current_exe()`. Another same-UID binary gets a macOS confirmation dialog. If ACL creation fails, creation falls back to default keychain access and prints a warning. Older items keep their original ACL. | `crates/keyferryx-core/src/identity/macos.rs` |

Argon2id and scrypt are **not** used by keyferryx. There is no passphrase-based vault KDF and no custom KDF. The broker identity is random, not derived from a user password. The only explicit file fallback is `identity.age` on Linux with `KEYFERRYX_ALLOW_FILE_IDENTITY=1`; it stores device keys unencrypted in a `0600` file and prints a warning on creation.

## What the presence check covers

Every owner mutation (add, update, delete, reveal, approve, policy apply, revoke, device operations when available) is gated by `keyferryx_core::presence::Presence` on the broker side. The implementations use LocalAuthentication on macOS, Windows Hello on Windows, and polkit `auth_self` on Linux. A TTY yes/no answer is never an authorization gate; on a Linux server polkit asks for the login password in the owner's terminal. A session capability only proves which agent is asking. It never approves a request by itself.

## Non-goals

Keyferryx does not protect against:

- root, a same-UID process using ptrace or code injection into the broker, or a malicious debugger;
- a compromised program that the owner explicitly pinned in an approved lease. That child receives the secret in its environment and can do anything with it;
- a same-UID process reading the keystore key on Linux or Windows, where there is no per-binary ACL;
- an attacker who steals a session capability. The token impersonates that session until revoked;
- a removed or revoked device retaining copies of ciphertext and secrets it decrypted while it was authorized;
- offline brute force or file access when the Linux file identity fallback is enabled;
- prompt-injected agents driving an OS approval dialog on a system where the user auto-approves every prompt;
- compromised relay infrastructure on remote hosts. Remote sealed leases, revocation, and SAS enrollment live in the Ferryx host, not in this repository.

"Zero knowledge" is not a claim we make. The owner machine decrypts vault items inside the broker to inject a value into a pinned process or a single pinned header. The agent surface, item summaries, and audit records never carry secret values. Relay and sync storage, where used by the Ferryx host, see only ciphertext.

## Audit-chain verification

The audit log is `audit.jsonl` in the broker home, rotating to `audit-<n>.jsonl`. Each line is an Ed25519 signed record with a SHA-256 link to the previous entry. Appends require the live `broker.lock` writer guard.

Start the broker, then run:

```sh
export KEYFERRYX_HOME="$HOME/.local/share/keyferryx/home"
keyferryx audit verify
keyferryx audit tail --n 20
keyferryx audit verify --json
```

A successful `verify` returns an object with `entries` and `files`. Failure exits non-zero and names the first bad sequence and reason, such as `HashMismatch`, `SignatureInvalid`, `SequenceGap`, or `PreviousHashMismatch`. Do not edit the files by hand. Preserve the whole chain if you are collecting evidence. `keyferryx audit stats --since 24h --json` now verifies the chain and reports windowed counts (approvals, denials by reason, revocations, active lease issues, top principals and items) as JSON; it never includes secret values or lease tokens. The `audit.stats` owner method is absent from the agent surface and returns `METHOD_NOT_AVAILABLE` there.

See [THREAT_MODEL.md](THREAT_MODEL.md) for attacker models and residual risks.
