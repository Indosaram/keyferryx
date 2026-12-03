# Comparison with other secret tools

All external claims below come from primary sources listed in [sources.md](sources.md). Claims that
were not verified are left out. Citations point to source IDs in that file. Keyferryx behavior is
cited to local code paths in this repository.

Two dates matter and the index keeps them apart. **2026-11-29** is when the research artifact
captured the pages, and the wording in this file comes from that artifact. **2026-11-30** is a live
re-fetch of every cited URL, all of which returned HTTP `200`. The re-fetch proves each page still
resolves at that address; it does not re-prove every quoted sentence. Where a claim turns on exact
wording, check the page against the URL before publishing.

## What is actually different

Keyferryx is a local broker for coding agents that share your OS user. It is not a general password manager, not a team secret platform, and not an agent sandbox. Its narrow shape has four consequences:

1. **Pinned-binary exec.** The broker re-hashes the approved executable before each use and refuses a swapped binary (`crates/keyferryx-core/src/service/exec.rs`).
2. **Single-header HTTP injection.** The broker adds the value to one allowlisted header, to allowlisted hosts, and redacts it from responses (`crates/keyferryx-core/src/service/http.rs`).
3. **Fail-closed signed policy.** A broken policy envelope becomes no rules instead of open access (`crates/keyferryx-core/src/policy/persistence.rs`).
4. **Separate agent and owner sockets, plus OS presence.** Owner methods are absent from the agent surface, and approval needs a fresh OS presence decision in the broker (`crates/keyferryx-core/src/service/agent.rs`, `presence.rs`).

The closest external shapes are Infisical Agent Vault and OneCLI, both of which keep credentials away from the agent by injecting them outside the agent process [I1, I2, O2, O5].

## Matrix

| Tool | Where the agent sees a secret | How approval works | Scope and strengths | Caveats from primary sources |
| --- | --- | --- | --- | --- |
| **keyferryx** | Never as a return value. `exec` delivers to a pinned child env, `http` to one header. `reveal` is owner-only. | Signed policy, then OS presence on the owner socket before a lease is issued. | Local single-user broker; pinned binary hash, single-header injection, separate sockets, signed audit chain. | Same-UID malware and root are out of scope. Exec child holds the value. No team RBAC or browser extension here. |
| **1Password CLI, Environments MCP shell plugins** | Environments MCP sees only names and never returns values; local `.env` mounts remain readable. Shell plugins inject values as env vars such as `ANTHROPIC_API_KEY` [1P1, 1P3, 1P4]. | MCP uses desktop-app authorization prompts; plugins use approval dialog plus terminal-session authorization that expires on lock, 10 minutes idle, 12 hours, or signout [1P3, 1P5]. | Mature account product. Service accounts are scoped tokens with immutable vault or Environment permissions; Credential Broker uses OIDC trust policy [1P2, 1P3, 1P4, 1P5, 1P6]. | Requires a 1Password account. Exact plan tiers and prices were not verified. Public-preview Broker is 1Password Business [1P1, 1P6]. |
| **Bitwarden MCP Server** | By design the AI can read vault items, including passwords and secure notes, and can expose them in responses [B2]. | Native OS unlock keeps the master password out of MCP and LLM context; `BW_SESSION` comes from `bw unlock --raw` [B3, B4]. | Stdio MCP for vault management and org administration. Org admin needs Teams or Enterprise and owner or admin permissions [B2, B3, B4]. | Local use only. Open issue asks for secret values to be kept out of tool results; open issue asks for `list` field projection; open PRs cover loopback HTTP and bws-backed Secrets Manager tools [B5, B6, B7, B8]. |
| **OneCLI** | Agents get grants, not credentials. The gateway injects at request time from external vaults [O2, O5, O6]. | Chat-based human approvals exist in Enterprise and paid Cloud plans; the Community edition lacks manual approvals and an org policy console [O2, O9]. | Sandboxed agent harness with a policy gateway. Credentials are cached in gateway memory for 60 seconds and not written to disk or database [O5, O6]. | Bitwarden and 1Password external-vault integrations are beta [O7, O8]. Gateway intercepts HTTPS; plan prices were not verified [O3, O9]. |
| **Infisical Agent Vault** | Agent holds only a session token. Proxy attaches real credentials for APIs, MCP servers, databases, and SSH [I1, I2]. | Orchestrator creates time-bound, bundle-scoped sessions. Access is project membership plus access-bundle grants; agents cannot change their bundle [I2, I4]. | Can be self-hosted from a single container through HA [I8]. Revocation or expiry stops injection within a 60-second proxy poll interval [I3]. | New setups use Agent Vault in Infisical rather than the standalone repo [I5]. Standalone uses a MITM proxy with `HTTPS_PROXY`; docs warn sessions travel over plain HTTP and recommend a private network or one proxy per agent [I6, I3]. Paid-tier gating was not verified. |
| **Doppler, SOPS, pass, KeePassXC, HashiCorp Vault, macOS Keychain, Secret Service, Windows Credential Manager, AWS/GCP/Azure Secret Manager** | Not compared | Not compared | Not compared | No verified primary source for these tools exists in [sources.md](sources.md), so this document makes no factual claim about them. |

## Where competitors are stronger

- **Enterprise team RBAC and org administration.** Bitwarden MCP documents org admin features gated by Teams or Enterprise and owner or admin permissions [B3]. Infisical separates project membership from access-bundle grants and applies them to users, groups, and machine identities [I4]. Keyferryx is single-owner and has no team directory.
- **Browser and desktop integration.** 1P has a desktop app with authorization prompts, shell plugins for Claude Code, and a public-preview Credential Broker [1P3, 1P4, 1P6]. Keyferryx has no browser extension in this repo. The `browser:<origin>` request purpose exists in code, but the fill UI belongs to the Ferryx host.
- **Mature product and audit surface.** 1Password and Bitwarden ship account products with published security docs and, for Bitwarden, an active public issue and PR trail [1P5, B5 to B8]. Keyferryx is `0.1.0` early development. Its signed audit chain is local and has no independent audit.
- **Sandboxing and request-time vault fetch.** OneCLI describes one sandboxed agent per person with a gateway that reaches external vaults at request time [O2, O5, O6]. Keyferryx assumes the agent is already untrusted but does not sandbox it.
- **Platform-native proxy patterns.** Infisical Agent Vault covers APIs, MCP servers, databases, and SSH through one proxy model [I1]. Keyferryx implements only exec and HTTP delivery in this repo.

## Where keyferryx differs

- The agent and owner channels never share a dispatch table. Owner method names are explicitly forbidden on the agent surface (`crates/keyferryx-core/src/service/broker.rs`).
- A lease is bound to a canonical program path, its SHA-256 at issuance, and an argv template with anchored patterns. The binary is re-hashed on every use (`crates/keyferryx-core/src/lease.rs`, `service/exec.rs`).
- HTTP delivery is one header, with host allowlist, scheme checks, no automatic redirect, and response redaction (`crates/keyferryx-core/src/service/http_policy.rs`, `service/http.rs`).
- Policy corruption fails closed to an empty policy, and interpreter exec is downgraded from `allow` to `ask` (`crates/keyferryx-core/src/policy.rs`).
- macOS device identity creation uses a binary-scoped keychain ACL, with a warning and default-access fallback when the ACL fails (`crates/keyferryx-core/src/identity/macos.rs`).
- The audit chain is append-only by construction: `Audit::append` takes a live `WriterGuard` from the single-writer `broker.lock` (`crates/keyferryx-core/src/audit.rs`).

Use [THREAT_MODEL.md](../THREAT_MODEL.md) to read the boundary that comes with those differences. Use [docs/sources.md](sources.md) to check any external claim.
