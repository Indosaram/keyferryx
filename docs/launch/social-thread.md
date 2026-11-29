# X/Threads technical thread draft (project account only; do not post)

1/ Coding agents already run with your OS user. If a key sits in `.env`, the agent can read it. Keyferryx moves the decision into a local broker: the agent asks for a use, never a value.

2/ The broker holds the age-encrypted vault and the device key. It evaluates a signed policy, then asks for a fresh OS presence decision when the rule is `ask`. Owner methods are absent from the agent socket.

3/ Delivery is narrow. `exec` runs a canonical program whose hash is rechecked at use time, with the secret in one env var. `http_request` injects one allowlisted header. Responses are redacted as defense in depth.

4/ Leases are signed and bound to item, principal, machine, purpose, expiry, and use count. Revocation is signed and epoch-anchored. TTL is capped at 24 hours.

5/ The audit chain is Ed25519-signed and hash-linked with a single-writer lock. `keyferryx audit stats --since 24h --json` reports approvals, denials by reason, revocations, and ranked metadata, with no secret values.

6/ Non-goals are part of the design: no hosted service, no team RBAC, no agent sandbox. Same-UID ptrace and root are out of scope. A pinned child can still exfiltrate the value it receives.

7/ Early development, source available: https://github.com/Indosaram/keyferryx

DRAFT ONLY. No metrics or adoption claims are included because none were measured.
