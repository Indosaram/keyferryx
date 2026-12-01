# Reddit drafts (do not post)

## r/rust

**Title:** A local Rust broker that gives coding agents leases instead of secret values

I built `keyferryx` as a small Rust workspace with `keyferryx-core` and a CLI binary. The premise is deliberately weak: a coding agent runs under the same OS user as me, so it can read my files and connect to my sockets. Treating it as a trusted CLI client is not realistic.

The core has two socket surfaces. The agent surface supports hello, status, list_items, register, request_lease, exec, http_request, lease_status, and revoke_own. Owner operations live on a separate socket and each call runs a broker-side OS presence check (LocalAuthentication, Windows Hello, or polkit). Owner method names are explicitly forbidden on the agent surface, including `audit.stats`.

Implementation details that may be interesting to this sub:

- `audit.rs` keeps an Ed25519-signed SHA-256 hash chain under a single-writer `broker.lock`; `verify()` walks rotated files and `stats(window)` aggregates only verified entries in the requested time range.
- `lease.rs` signs leases with postcard + base64url and Ed25519. Exec leases pin canonical program path, binary hash, and an argv template with anchored regexes.
- `exec` re-hashes the binary before every use and spawns with a cleared environment, with the secret in one variable.
- `http_request` injects one header on allowlisted hosts, follows redirects manually, and rechecks the host on each hop.
- Policy is TOML with an Ed25519 envelope. Damaged policy becomes no rules, not allow-all.

I am looking for review of the trust boundaries, not general secret-manager advice. Known non-goals: no root or ptrace defense, no agent sandbox, no hosted team service. The pinned child can still exfiltrate its value.

Repo: <https://github.com/Indosaram/keyferryx>

## r/LocalLLaMA

**Title:** Preventing prompt-injected local agents from reading API keys

Local agents are often given env vars or `.env` files with real API keys. A prompt injection that can call shell or read files can print those values into the transcript. Keyferryx is my attempt to change the interface: the agent can request a use of a key, not the key itself.

The broker runs locally. It holds an age-encrypted vault and device key. Policy decides allow, ask, or deny. Ask requires a fresh OS presence confirmation in the broker (Touch ID, Windows Hello, or polkit). Successful requests produce a signed lease bound to principal, machine, item, purpose, expiry, and use count.

For CLI tools, `exec` runs a hash-pinned program with the secret in one environment variable. For API calls, `http_request` injects one header on an allowlisted host. The agent socket cannot call reveal, approve, policy.write, or audit.stats. Audit is a signed hash chain, and `audit stats` returns counts but no values.

This is not a sandbox: the approved program can still send the key somewhere. It is also not a hosted vault or team RBAC system. It narrows the common case where a prompt injection asks the model to dump the environment.

Repo and threat model: <https://github.com/Indosaram/keyferryx>

DRAFTS ONLY. No posting, tags, or release activity.
