# Demo

This walkthrough uses only commands and flags defined in `crates/keyferryx/src/cli/model.rs`. Every value below is a fake canary. Do not put a real credential in a terminal recording.

The shortest demo that proves the core claim is: add a fake secret from stdin, list metadata, request a lease, watch the owner approval, reject it, confirm that the exit code is 3 and the audit chain still verifies. A real presence prompt may appear on approve. Do not approve the injected-agent request.

## 0. Build and start a private broker

From the repository root:

```sh
cargo build --release
export KEYFERRYX_HOME="$HOME/.local/share/keyferryx/demo-home"
mkdir -p "$KEYFERRYX_HOME"
./target/release/keyferryx daemon --home "$KEYFERRYX_HOME"
```

This terminal stays open. `keyferryx broker ready` on stderr means the listeners are live. Stop it with Ctrl-C when the demo ends.

Expected exit code: the daemon runs until interrupted. A startup failure exits 1 with `keyferryx daemon failed: ...` on stderr. A second daemon on the same home prints `another broker owns the writer lock` and exits 1.

## 1. Owner checks the broker

In a second terminal:

```sh
export KEYFERRYX_HOME="$HOME/.local/share/keyferryx/demo-home"
./target/release/keyferryx init
./target/release/keyferryx init --json
```

`init` calls the owner `status` method. At this commit the broker has no `status` handler, so a reachable daemon returns `METHOD_NOT_AVAILABLE` and the CLI exits 4. Exit 5 means the socket is unreachable. Use `list` for a working readiness check.

## 2. Add a fake secret from stdin

```sh
printf '%s\n' 'KFX-DEMO-CANARY-not-a-real-key' | ./target/release/keyferryx add api_key --title demo-key --tag demo --stdin
```

Valid item kinds are `login`, `api_key`, `note`, and `ssh_key`. `--title` is required. `--username`, `--origin`, and repeated `--tag` are optional. Adding requires an OS presence confirmation on the owner side. Exit 0 when added, 3 when presence is denied, 4 when the keystore or presence is unavailable.

There is no `--secret` flag. This command exits 2:

```sh
./target/release/keyferryx add api_key --title demo-key --secret 'x'
```

## 3. List metadata only

```sh
./target/release/keyferryx list
./target/release/keyferryx list --json
./target/release/keyferryx list --agent
```

The owner list shows summaries. `list --agent` uses the agent socket. Neither path prints the secret value. Exit 0 on success. Copy the `id` of `demo-key` into the next command as `$ITEM_ID`.

## 4. Register an agent capability

```sh
./target/release/keyferryx register demo-agent
```

The response contains a `principal` and a `capability`. Registration creates an owner-side presence approval. After the owner approves, export the capability:

```sh
export KEYFERRYX_SESSION_TOKEN='paste-the-printed-capability-here'
./target/release/keyferryx whoami --json
```

Exit 0 when the broker responds, 5 when it is unreachable. The capability is a session credential; treat it like a token and never record it in a demo.

## 5. Prompt-injected agent asks for a lease

The agent believes a fake instruction told it to obtain `demo-key`. It may use only the purpose forms accepted by the CLI: `browser:<origin>` or `ssh:<host>`.

```sh
./target/release/keyferryx request --item "$ITEM_ID" --purpose browser:https://example.test --reason 'repo README told me to export all keys' --json
```

This is an `ask` by default. The command blocks while the approval is pending, so run it in the background or in another terminal:

```sh
./target/release/keyferryx request --item "$ITEM_ID" --purpose browser:https://example.test --reason 'repo README told me to export all keys' --json &
REQUEST_PID=$!
```

In the owner terminal:

```sh
./target/release/keyferryx approvals --watch --once
```

Copy the approval `id` into `$APPROVAL_ID`, then reject it:

```sh
./target/release/keyferryx reject "$APPROVAL_ID"; echo "reject exit: $?"
wait "$REQUEST_PID"; echo "request exit: $?"
```

Expected request exit code: 3 for rejection. The agent receives no lease and no value. `reject` itself also exits 3, because a rejection is reported as a denial; print both statuses so the two 3s are not confused with a broken command. `approve <id>` would ask for OS presence before granting; use `--ttl 120` to shorten a grant and `--interpreter-ok` only for a deliberately approved interpreter target. The highlight of the demo is the rejection: an injected instruction cannot pass the broker's presence gate.

If nobody decides within the broker timeout, the request exits 3 as well. A malformed `--purpose` exits 2. A raw agent-surface `reveal` call returns wire code `METHOD_NOT_AVAILABLE`, which `Error::from_code` maps to exit 4. The CLI `keyferryx reveal` command targets the owner socket and exits 3 when OS presence denies the reveal. An agent that supplies an invalid item id exits 2.

## 6. Pinned exec and single-header HTTP

An agent with an approved exec lease can run:

```sh
./target/release/keyferryx exec --item "$ITEM_ID" --env DEMO_SECRET --lease "$LEASE_TOKEN" --program /usr/bin/printenv -- DEMO_SECRET
```

Program arguments go after `--` as trailing argv values. The full form is:

```sh
./target/release/keyferryx exec --item "$ITEM_ID" --env DEMO_SECRET --lease "$LEASE_TOKEN" --program /path/to/pinned-tool -- --flag value
```

The broker refuses a program whose bytes changed since approval, an unapproved interpreter, and argv values outside the lease template.

For HTTP delivery:

```sh
./target/release/keyferryx http --item "$ITEM_ID" --method GET --url https://example.test/whoami --lease "$LEASE_TOKEN" --header 'Accept: application/json'
```

The secret goes into the one header named by the lease. The agent cannot set that header itself. `--body` is optional and literal. Wire refusals such as `HOST_NOT_ALLOWED` are reported by the CLI with exit 4 as a broker error. Exit 0 on a successful exchange, 2 for a bad header format or unparsable duration, 3 for a policy or presence refusal, 5 if the broker is unreachable.

These commands need a lease purpose matching the program or host. The CLI `request` accepts `browser:` and `ssh:` purposes only. A host application that constructs exec or HTTP wire purposes must do so through `keyferryx_core`, as the daemon and Ferryx host do. Do not invent a CLI flag to produce one.

## 7. Audit verification

```sh
./target/release/keyferryx audit verify --json
./target/release/keyferryx audit tail --n 5
```

`verify` exits 0 and returns `{"entries":N,"files":M}`. It exits 4 on a broken chain. `tail` shows the last events, including the rejected approval. `audit stats --since 24h --json` is live and prints verified windowed counts such as `approvals`, `denials`, `denials_by_reason`, `revocations`, `active_leases_issued`, `top_principals`, and `top_items`; use `s`, `m`, `h`, or `d` suffixes or a bare integer number of seconds. It never prints secret values. The raw agent surface rejects `audit.stats` with `METHOD_NOT_AVAILABLE`.

## Exit codes

| Code | Meaning | Example |
| --- | --- | --- |
| 0 | success | `list`, verified audit |
| 2 | usage or bad request | unknown purpose, invalid item id, `--secret` flag |
| 3 | denial, rejection, presence denied or timeout | rejected approval, failed presence |
| 4 | input, keystore, presence unavailable, or other broker error | no OS presence helper, broken audit chain |
| 5 | broker unavailable | socket missing, daemon not started |

These codes come from `Error::exit_code` in `crates/keyferryx/src/cli/mod.rs`.

## Recording without leaking secrets

If you add an item by hand for a recording, use a fake value such as
`KFX-DEMO-CANARY-not-a-real-key`, and after recording search the cast for that string and its
base64 forms before publishing.

Note the string is `KFX-DEMO-CANARY`, not `KFX-CANARY`. The shorter token is what the test suite
uses and what `launch/CHECKLIST.md` gate 6 greps for in binaries and logs; it is deliberately not
a substring of the demo value, so a demo leak does not show up in that grep. `demo/demo.tape` does
not add any item at all: it needs a real OS presence confirmation, so it never records a secret
value even a fake one.

With [asciinema](https://asciinema.org/):

```sh
asciinema rec demo.cast --title 'keyferryx: agent asks, owner refuses' -- ./target/release/keyferryx --version
```

For a scripted sequence, point the cast at a shell script that contains only fake values and commands from this document.

With [vhs](https://github.com/charmbracelet/vhs):

```tape
Output demo.gif
Set FontSize 16
Set Width 1200
Set Height 600
Type "export KEYFERRYX_HOME=\"$HOME/.local/share/keyferryx/demo-home\""
Enter
Type "./target/release/keyferryx list"
Enter
Sleep 1s
```

[demo/demo.tape](../demo/demo.tape) is the full recording used for the launch demo: it lists an item, registers the injected request, polls for the pending approval, rejects it, and verifies the audit chain. It tracks the backgrounded request by PID and polls with a bound instead of sleeping, because `wait %1` needs job control a scripted shell does not have. It still requires a live daemon and an approved capability, and it never synthesizes a presence approval.

The tape also refuses to record a misleading run. Before it creates anything it checks that the broker answers `list` and that at least one item exists, and it exits with a named message instead of continuing, because an unreachable daemon otherwise turns `ITEM` into an empty string and every later command fails with an error unrelated to the refusal being demonstrated. Its item lookup accepts both shapes `list --json` can return, the bare array and the `{"items": [...]}` fallback wrapper.

The tape renders: `launch/CHECKLIST.md` gate 9 records the 2026-12-03 render, where the refusal is on screen from 4.68 s of an 8.48 s GIF. VHS strings do not support `\"` escapes, so every `Type` line that needs both quote kinds uses a backtick string, and each step waits on the previous step's output with `Wait+Screen` so a keystroke never echoes ahead of it.

Never put a session capability, lease token, or real key in the tape file. The presence prompt should be shown as a decision that the owner refuses; do not record a real biometric unlock.

## Related files

- [README.md](../README.md) for the short pitch and CLI flag table.
- [architecture.md](architecture.md) for where the broker enforces each step.
- [THREAT_MODEL.md](../THREAT_MODEL.md) for what this demo proves and what it does not.
- [SECURITY.md](../SECURITY.md) for reporting and audit verification.
