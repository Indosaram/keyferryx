# Use layer contract

Code: `provider.rs`, `service/use_layer.rs`, `service/grants.rs`, `service/holder.rs` and
`service/approvers.rs` in `keyferryx-core`.

Keyferryx sits between an agent and the place a secret is stored. The agent names an item and an
operation. The broker resolves the value, performs the operation and returns the redacted result.

## Items and providers

Every usable secret is one row in the keyferryx store, so leases, policy, listing and audit keep
working on `ItemId`. A row holds either the value itself (built-in) or a link to another manager.
A link uses reserved keys in the item's existing encrypted `fields` map, which needs no format change:

| Key | Meaning |
| --- | --- |
| `kfx.provider` | `onepassword` or `bitwarden`; absent for a built-in item |
| `kfx.ref` | 1Password `op://vault/item/field`, or a Bitwarden item id |
| `kfx.ref.field` | Bitwarden field: `password`, `username`, `notes`, or `field:<name>` |
| `kfx.http.hosts` | Newline-separated host allowlist. `host:port` allows only that port |
| `kfx.http.header` | The one header that carries the value |
| `kfx.http.prefix` | Literal prefix such as `Bearer ` |

A linked row has an empty `secret`. The value is read when it is used, held in zeroizing memory for
that operation and never written to the store. A provider error is returned as itself: a linked item
never falls back to an empty or cached value.

Provider executables are resolved by the owner to an absolute path and run without a shell. Session
material such as `BW_SESSION` stays in broker memory. It is never placed in argv, logs, replies or an
agent's environment. Linking, unlocking and changing delivery rules are owner operations that need
OS presence.

## Agent operations

One request performs authorization and use. The agent never handles a lease token.

| Method | Input | Result |
| --- | --- | --- |
| `use.http` | item, method, url, headers, body, reason | status, headers, redacted body |
| `use.run` | item, program, args, env name, cwd, reason | exit code, redacted output |
| `use.fill` | item, tab, reason | filled or a typed refusal |
| `need` | title, kind, reason, suggested hosts | item id after the owner registers it |

`item` is an id or an exact title. A title matching several items is refused as `ITEM_AMBIGUOUS`.
For `use.http`, hosts, header and prefix come from the item, never from the agent. An item with no
delivery rule is refused as `DELIVERY_NOT_CONFIGURED`.

The older `request_lease`, `exec` and `http_request` methods stay for existing clients.

## Task grants

A grant is an owner decision made once for a bounded task. It names a principal scope, items,
operations, allowed hosts or pinned programs, an expiry and a total use count. Creating or widening
one needs OS presence; using one does not. Every use rechecks revocation, expiry and the remaining
count, and consumes one use before the secret is sent. A policy `deny` always wins over a grant, and
interpreters are never covered unless the grant names that exact program.

## Principals

Principals are minted by the host, never declared by the agent:

- pane: `ferryx:<workspace>:<session>`
- supervisor turn: `ferryx-supervisor:<thread>:<turn>`
- request from another machine: `machine:<device id>/<principal on that machine>`

The holder sets the machine segment from the authenticated peer. The part after `/` is the remote
machine's own claim, so a grant is only as narrow as the owner's trust in that machine.

## Requests from a machine without the vault

- `use.http` runs on the holder. The remote machine receives only the redacted response.
- `use.run` runs on the remote machine. The holder seals the value to that machine's attach key for a
  program digest the owner approved for that machine. The program is never looked up on the holder.
- `need` and approvals open on the holder, or on another enrolled device or accepted phone through
  attested approval.
- A phone is an approver: the owner accepts its signing key once, with OS presence. It holds no vault
  data. Its signature covers the exact request, the limits and, for `need`, the item text.
- When the holder is unreachable the request fails with `HOLDER_OFFLINE`.

Machines that hold their own copy through device sync use it locally and do not need a holder. Device
sync, conflict handling and attested approval are specified by the causal-sync work and reused here.

## A vault on an always-on server

A Linux server without a desktop can hold the vault, so agents keep working while the owner's own
computer is off.

1. Install `packaging/linux/org.keyferryx.approve.policy` in `/usr/share/polkit-1/actions/`.
2. Without a Secret Service, start the broker with `KEYFERRYX_ALLOW_FILE_IDENTITY=1`. The device key
   is then an unencrypted `0600` file, so anyone who can read that user's files can open the vault.
3. Run owner commands in an SSH terminal. polkit asks there for the login password; this needs
   `pkttyagent` and a user that has a password. Later approvals can come from an accepted phone.

## Limits

- A program started by `use.run` receives the value and can disclose it.
- Redaction covers known encodings of the value, not every transformation a server could apply.
- An allowed agent can misuse an allowed host. Grants and the key's own permissions bound that.
- Malware with the owner's uid that can read process memory, and root, are out of scope.
