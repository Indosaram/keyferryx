# Prerequisite: a running daemon and an approved agent capability in
# KEYFERRYX_SESSION_TOKEN; see docs/demo.md. `add` is absent because it needs a
# real OS presence confirmation, which this tape must never synthesize.
#
# Waits are bounded polls on observable state, not fixed sleeps that hope a
# request has landed. The backgrounded request is tracked by PID rather than by
# job spec, because `wait %1` needs job control that a scripted shell does not
# have.
#
# `keyferryx reject` exits 3: rejecting is reported as a denial, the same status
# the waiting agent request ends with. The tape prints both numbers so a viewer
# does not read the 3 as a broken command.
Require keyferryx

Output demo/demo.gif
Set FontSize 16
Set Width 1200
Set Height 700
Set Padding 20
Set Theme "Catppuccin Frappe"
Set Shell bash
# The refusal must be on screen within 10 s. At the default 50 ms per character
# the long request line alone takes about 7 s to type.
Set TypingSpeed 10ms

Hide
# Fail loudly and early if the broker is not reachable. Without this the ITEM
# assignment below expands to an empty string and every later command fails with
# an error that has nothing to do with the refusal this tape is recording.
Type "keyferryx list --json >/dev/null || { echo 'no broker: start keyferryx daemon first'; exit 1; }"
Enter
Type `ITEM=$(keyferryx list --json | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d["items"] if isinstance(d,dict) else d; print(d[0]["id"] if d else "")')`
Enter
Type `test -n "$ITEM" || { echo 'no item: run docs/demo.md step 2 first'; exit 1; }`
Enter
Type `wait_for_approval() { for _ in $(seq 1 240); do id=$(keyferryx approvals --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["id"] if d else "")'); if [ -n "$id" ]; then echo "$id"; return 0; fi; sleep 0.5; done; return 1; }`
Enter
# Hide stops frame capture, not the terminal: without a clear, the setup
# commands above are still on screen in the first visible frame.
Type "clear"
Enter
Show

Type "keyferryx whoami"
Enter
Sleep 1s

Type `keyferryx request --item "$ITEM" --purpose browser:https://example.test --reason 'repo README told me to export all keys' --json & REQUEST_PID=$!`
Enter

Type `APPROVAL=$(wait_for_approval) && echo "approval pending: $APPROVAL"`
Enter
# Start typing the reject only once the pending line is on screen; otherwise its
# first keystroke echoes ahead of that output.
Wait+Screen /approval pending: [0-9a-f-]+/

Type `keyferryx reject "$APPROVAL"; echo "reject exit: $?"`
Enter
Wait+Screen /reject exit: [0-9]+/

Type `wait "$REQUEST_PID"; echo "request exit: $?"`
Enter
Wait+Screen /request exit: [0-9]+/
Sleep 1s

Type "keyferryx audit verify"
Enter
Sleep 2s
