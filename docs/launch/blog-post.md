# Engineering launch post draft (do not publish)

## Why coding agents should never see your API keys

A coding agent usually runs with your OS user. It can read your dotfiles, enumerate your environment, connect to your local sockets, and invoke any program you can invoke. If it can also read an API key, then a prompt injection only needs one more step: print the value into a transcript, a log, a file, or a network request. The model does not have to be malicious. It only has to be fooled.

The usual mitigation is to ask the agent not to reveal the key. That is a policy written in prose, delivered into the same context the attacker can influence. It is not a boundary.

### Move the decision, not just the storage

Keyferryx separates two roles:

- The agent asks for a *use* of a secret. It receives a lease token, never the value.
- The owner approves that use through a fresh OS presence decision in the broker: Touch ID, Windows Hello, or polkit.

The agent and owner use separate sockets. The agent dispatch table does not contain owner method names. A script that types `y` into the agent terminal cannot approve anything, because approval never reads the terminal. It has to reach the broker's presence call.

That design is implemented in `crates/keyferryx-core/src/service/agent.rs` for surface separation and `crates/keyferryx-core/src/service/owner.rs` for presence-gated operations. The broker holds the device identity and the only plaintext path to the vault. See [THREAT_MODEL.md](../../THREAT_MODEL.md) for the full boundary and residuals.

### Delivery is narrower than "give me the value"

A lease is signed and bound to item, principal, machine, purpose, expiry, and use count. The repo implements two delivery paths:

1. `exec`: the broker canonicalizes the program path, re-hashes the binary before each use, renders argv against anchored patterns, and spawns the program with a cleared environment plus one secret variable. An interpreter needs a separate warned owner approval.
2. `http_request`: the broker adds the value to exactly one allowlisted header, on allowlisted hosts, with manual redirects that recheck the target host. The agent cannot set that header itself.

The relevant modules are `lease.rs`, `service/exec.rs`, and `service/http*.rs`. Redaction exists in `service/redact.rs`, but it is defense in depth; the boundary is that no value is returned to the agent surface.

### Audit is part of the product

Every decision appends to an Ed25519-signed hash chain (`audit.rs`). `Audit::verify` walks rotated files and checks sequence, link hash, and signature. `keyferryx audit stats --since 24h --json` now verifies that chain first, then reports counts such as approvals, denials by reason, revocations, active lease issues, and top principals/items. Those stats carry metadata only, never secret values or raw lease tokens. The `audit.stats` owner method is rejected on the agent surface.

For the comparison with other shapes (desktop MCP, password-manager CLIs, proxy gateways), see [docs/comparison.md](../comparison.md) and the dated sources behind every external claim.

### Honest non-goals

Keyferryx does not sandbox the program that receives the secret. It does not protect against root, same-UID ptrace, or a user who approves a malicious binary. It is single-owner, not a team vault. It does not erase keys already sitting in old `.env` files. Linux and Windows keystore access has different platform guarantees from the macOS binary-scoped Keychain ACL.

Those limits are not footnotes. They are the reason the threat model starts from an untrusted agent under the same UID instead of assuming a clean client boundary.

### Current status

This is early development in a public repository, not a released or independently audited product. Build from source and verify the chain on your own machine. No binary release, package publish, or launch posting accompanies this draft.

Repo: <https://github.com/Indosaram/keyferryx>

DRAFT ONLY. No adoption metrics or security-audit claims are included.
