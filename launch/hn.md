# Show HN draft (do not post)

**Title:** Show HN: Keyferryx – coding agents use secrets without seeing values

Coding agents run with your OS user, so they can read your `.env` files, keychain entries, and socket APIs. Most "agent secret" setups still hand the agent a value or a tool that returns one. If a prompt injection reaches that surface, it can print the value into a transcript.

Keyferryx is a local broker built around a narrow rule: the agent can ask for a use of a secret, but it never receives a value. The broker holds the device key and encrypted vault. It evaluates a signed policy, asks for an OS presence decision when the policy says `ask`, and then delivers the value only to a pinned program (`exec`) or one allowlisted HTTP header (`http_request`). The agent gets a signed, expiring lease; it cannot reveal, approve, or widen that lease.

The agent and owner use separate sockets. Owner methods are absent from the agent dispatch table, and presence is checked inside the broker, so a scripted "y" in the agent terminal is not an approval. The audit log is an Ed25519-signed hash chain with a single-writer lock. `keyferryx audit stats --since 24h --json` verifies that chain and reports windowed counts, denials broken out by reason, and ranked principals and items, without returning values.

Non-goals: this is not a team vault, a hosted service, an agent sandbox, or protection against root and same-UID ptrace. The pinned child process can still exfiltrate the value it was given. An agent that can drive the GUI can still click an approval; what it cannot do is produce a presence result the OS did not grant. Platform support and those limits are documented in `THREAT_MODEL.md`.

DRAFT ONLY. No posting, no tag, no release. Every claim above was checked against the tree at the time of writing; the launch gate in `launch/CHECKLIST.md` must pass before any of it is published. Link when posting: <https://github.com/Indosaram/keyferryx>
