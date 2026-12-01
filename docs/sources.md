# Sources

This is the reference index for competitor and security-adjacent claims in
[comparison.md](comparison.md) and [THREAT_MODEL.md](../THREAT_MODEL.md).

Keyferryx claims about its own implementation are cited to local source files, not to this index.

## Access status

Three dates are in play and they must not be confused.

- **`2026-11-29`** is the capture date of the research artifact `st_01a22565.txt`, which is where
  the URL list and the quoted wording came from. The prose in `comparison.md`, `README.md`, and
  `THREAT_MODEL.md` was written from that artifact, not from a live browsing session.
- **`2026-11-30`** is a live re-fetch of all 31 URLs below, performed on a build host, never on
  the authoring Mac. Every ID returned HTTP `200`.
- **`2026-12-01`** is a second live re-fetch of all 31 URLs, run from the authoring Mac. Every ID
  returned HTTP `200`. This date exists because the earlier pass ran on a different machine and a
  reader should not have to infer that.

Every re-fetch was a reachability and liveness check: it proves each URL still resolves and that
the page still exists at that address, and it does not re-prove every quoted sentence. Where a
claim depends on exact wording, the quoted text in an entry is what was carried over from the
artifact; the 200 confirms the page is still there to check it against.

All 31 entries below were covered by all three dates. There is no per-entry date field because the
three fetches were whole-file passes over the same list, not per-URL spot checks: an entry's access
date is the date of the pass that included it, and every pass included every entry. If a future
pass covers only some URLs, say which in a new subsection instead of leaving the reader to guess.

### Fetch record, 2026-11-30

- Host: `omarchy`, Linux, reached through `scripts/build-remote.sh`.
- Method: `curl -sSL -o /dev/null -w '%{http_code}' --max-time 25` per URL, one request each,
  first pass starting `2026-11-30T14:21:43Z`.
- Result: 27 of 31 returned `200` on the first pass. `B2`, `B3`, `O2`, and `O3` returned `503`,
  which is GitHub's rate-limit response for rapid sequential blob requests. All four were
  retried after a pause and returned `200` on every subsequent attempt, confirmed in a final
  pass at `2026-11-30T14:23:33Z`.
- Nothing was fetched from the authoring machine, and no page content was edited as a result.

### Fetch record, 2026-12-01

- Host: the authoring Mac. Unlike the 2026-11-30 pass, no build host was involved; a plain
  link-reachability check has no reason to need one.
- Method: `curl -sSL -o /dev/null -w '%{http_code}' --max-time 25` per URL, one request each,
  sequential, with a `keyferryx-docs-linkcheck/1.0` user agent.
- Result: 26 of 31 returned `200` on the first pass. `O2`, `O3`, `O4`, `I5`, and `I6` returned
  `503`, which is GitHub rate limiting on rapid sequential blob requests. Each was retried once
  after a pause and all five returned `200`. Final tally: 31 of 31 at `200`.
- No page content was edited as a result, and no claim was added or removed on the strength of a
  status code alone.

Re-run this check before publishing, and update the date above when you do.

## 1Password

- **1P1**: <https://developer.1password.com/docs/security-for-ai/>: official AI-agent guide: 1Password supplies secrets without placing them in prompts, config, or plaintext; local `.env` mounts remain readable by the agent.
- **1P2**: <https://developer.1password.com/docs/service-accounts/get-started/>: service accounts are scoped tokens for specific vaults or Environments with immutable permissions; CLI 2.18.0 or newer.
- **1P3**: <https://developer.1password.com/docs/environments/mcp-server/>: the Environments MCP server runs locally, uses desktop-app authorization prompts and stdio, sees only names, and never returns Environment secret values.
- **1P4**: <https://developer.1password.com/docs/cli/shell-plugins/claude-code/>: the Claude Code shell plugin can authenticate with fingerprint, Apple Watch, or system auth; it injects `ANTHROPIC_API_KEY`; CLI 2.34.0 or newer.
- **1P5**: <https://developer.1password.com/docs/cli/shell-plugins/security/>: shell plugins use an approval dialog and terminal-session authorization that ends on lock, 10 minutes of inactivity, 12 hours, or signout.
- **1P6**: <https://developer.1password.com/docs/brokered-access/>: Credential Broker is public preview in 1Password Business; OIDC validates workload identity; secrets are available only for the workflow duration; access requests are audit logged.

## Bitwarden

- **B1**: <https://github.com/bitwarden/mcp-server/tree/5420d90269e455be16804dc77a28288a652e8374>: repo description: MCP server for interaction with Bitwarden; homepage `https://bitwarden.com`; license GPL-3.0.
- **B2**: <https://github.com/bitwarden/mcp-server/blob/5420d90269e455be16804dc77a28288a652e8374/README.md#L3-L36>: README describes vault management and org administration, warns local-only use, and says AI access can read vault items and expose credentials in responses.
- **B3**: <https://github.com/bitwarden/mcp-server/blob/5420d90269e455be16804dc77a28288a652e8374/README.md#L72-L133>: prerequisites: Bitwarden CLI, Node.js 22+, and a Bitwarden account; org admin needs Teams or Enterprise and owner or admin permissions; config uses `BW_SESSION` and optional org API credentials.
- **B4**: <https://github.com/bitwarden/mcp-server/blob/5420d90269e455be16804dc77a28288a652e8374/README.md#L167-L185>: any MCP-compatible client connects over stdio; env vars include `BW_SESSION`, `BW_CLIENT_ID`, and `BW_CLIENT_SECRET`; native OS unlock behavior is documented at lines 330 to 341.
- **B5**: <https://github.com/bitwarden/mcp-server/issues/254>: open issue: opt-in setting to keep secret values out of tool results.
- **B6**: <https://github.com/bitwarden/mcp-server/issues/251>: open issue: `list` with optional field projection so finding an item does not pull whole items.
- **B7**: <https://github.com/bitwarden/mcp-server/pull/239>: open PR: opt-in loopback Streamable HTTP transport.
- **B8**: <https://github.com/bitwarden/mcp-server/pull/256>: open PR: Secrets Manager tools backed by the bws CLI.

## OneCLI

- **O1**: <https://github.com/onecli/onecli/tree/90e874c0cf4e059401577f687bee93e9f376bc65>: repo describes OneCLI as an open-source sandboxed agent harness for teams; homepage `https://onecli.sh`; license Apache-2.0.
- **O2**: <https://github.com/onecli/onecli/blob/90e874c0cf4e059401577f687bee93e9f376bc65/README.md#L44-L85>: OneCLI v2 creates one sandboxed agent per person, gates access through a gateway, supports chat-based human approvals, and says credentials are injected without being handed to the agent.
- **O3**: <https://github.com/onecli/onecli/blob/90e874c0cf4e059401577f687bee93e9f376bc65/README.md#L95-L102>: the Rust gateway intercepts HTTPS and injects credentials; the secret store is AES-256-GCM at rest and decrypted at request time.
- **O4**: <https://github.com/onecli/onecli/blob/90e874c0cf4e059401577f687bee93e9f376bc65/README.md#L123-L130>: Apache-2.0 except `ee/` paths under the OneCLI Enterprise License.
- **O5**: <https://onecli.sh/docs/index.md>: official docs: open-source vault and gateway for sandboxed agents; each agent gets granted access and reaches tools through a credential-injecting policy gateway; existing coding agents can be routed through the CLI.
- **O6**: <https://onecli.sh/docs/vaults/overview.md>: vault credentials are fetched at request time without server storage; they never hit disk or database and are cached in gateway memory for 60 seconds.
- **O7**: <https://onecli.sh/docs/vaults/bitwarden.md>: Bitwarden integration is beta, uses the Bitwarden Agent Access SDK with `aac listen --psk`, Noise over WebSocket relay, and matches credentials by URI or domain.
- **O8**: <https://onecli.sh/docs/vaults/1password.md>: 1Password integration is beta, uses a service account plus hostname to `op://` mappings; resolved values are cached in memory for 60 seconds and never written to the database.
- **O9**: <https://onecli.sh/docs/self-hosting/overview.md>: Community edition is free and open source; Enterprise is commercial; manual approvals and an org policy console are absent from Community and present in Enterprise and paid Cloud plans.

## Infisical

- **I1**: <https://infisical.com/docs/documentation/platform/agent-vault/overview>: Agent Vault brokers credentials for agents reaching APIs, MCP servers, databases, and SSH through a proxy; the proxy attaches credentials so agents never see them.
- **I2**: <https://infisical.com/docs/documentation/platform/agent-vault/how-it-works>: the agent stores only a session token; the proxy and Infisical hold real credentials; the orchestrator chooses the access bundle; service method and path rules are enforced; the agent cannot change its bundle.
- **I3**: <https://infisical.com/docs/documentation/platform/agent-vault/sessions>: sessions are time-bound and service-scoped; revocation or expiry stops credential injection within the 60-second proxy poll interval; session logs record requests.
- **I4**: <https://infisical.com/docs/documentation/platform/agent-vault/access-control>: access has two levels, project membership and access-bundle grants, and applies to users, groups, and machine identities rather than directly to agents.
- **I5**: <https://github.com/Infisical/agent-vault/blob/16ec8d5a5db38be9d2c77fe9c19c7fd7125246ba/README.md#L5-L8>: README says to use Agent Vault in Infisical instead of the standalone repo for new setups.
- **I6**: <https://github.com/Infisical/agent-vault/blob/16ec8d5a5db38be9d2c77fe9c19c7fd7125246ba/README.md#L29-L65>: standalone Agent Vault substitutes placeholders and injects headers over a MITM proxy using `HTTPS_PROXY`, and should run separately from agents.
- **I7**: <https://github.com/Infisical/agent-vault/blob/16ec8d5a5db38be9d2c77fe9c19c7fd7125246ba/README.md#L247-L251>: standalone repo is MIT expat except `ee/` premium enterprise paths.
- **I8**: <https://infisical.com/docs/self-hosting/overview.md>: Infisical can be self-hosted from a single container through HA deployments.

## Not verified

These items were in the research scope but had no verified primary source in `st_01a22565.txt`. They are deliberately absent from [comparison.md](comparison.md):

- Exact 1Password plan, tier, and prices.
- Exact OneCLI Cloud prices.
- Exact Infisical Agent Vault paid-tier gating.
- Doppler, SOPS, pass, KeePassXC, HashiCorp Vault, macOS Keychain, Secret Service, Windows Credential Manager, and AWS, GCP, and Azure Secret Manager.
- Excluded sources: `https://bitwarden.com/help/mcp/` returned 404; `https://onecli.ai/` and `https://docs.onecli.ai/` had DNS failures; `https://onecli.sh/docs/vault-integration.md` returned 404.
