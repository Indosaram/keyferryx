# Launch checklist (gate, not a plan)

Nothing in `launch/` may be posted while any box below is unchecked. Each item is a command that either passes or prints the reason it cannot. Run from the repository root with `main` checked out.

No item authorizes a release tag, a crates.io publish, or a post. Those are separate owner decisions.

## 1. Tree is clean and pushed

```sh
git status --porcelain && git rev-parse HEAD && git rev-parse origin/main
```

Pass: first output is empty and the two SHAs match. A dirty or unpushed tree means `README.md` points at commits a reader cannot fetch.

`launch/CHECKLIST.md` itself always shows as modified until it is committed, so run this gate after committing, not while drafting.

## 2. Documented commit is an ancestor of the tree

```sh
grep -n 'commit `' THREAT_MODEL.md docs/architecture.md
```

Pass: every commit prefix printed by `grep` is an ancestor of `HEAD` and no documented module path has moved. Both files currently cite `eeabf635` as the last commit they were verified against and say plainly that they also describe uncommitted work on top of it, so a strict "prefix equals `HEAD`" comparison is the wrong gate: it fails the moment an unrelated commit lands while the documents are still accurate. The gate is named for what it actually checks.

That looseness has a matching obligation. Because the documents describe a working tree, the
ancestry check alone cannot detect a document that has drifted behind an uncommitted change. Gate
12 is the human half of this pair and must be run whenever `git status` shows modified sources.

```sh
git rev-parse --short=8 HEAD && git merge-base --is-ancestor eeabf635 HEAD && echo "documented base is an ancestor"
```

Pass: the documented base resolves and is an ancestor of `HEAD`. If either document cites a commit that is not an ancestor, the document is stale.

## 3. Every documented CLI command exists

```sh
keyferryx --help
keyferryx audit --help
```

Pass: the subcommands named in `README.md`, `docs/demo.md`, and this file all appear. If `keyferryx` is not on `PATH`, use `./target/release/keyferryx`, which requires a build:

```sh
cargo build --release
./target/release/keyferryx --help
```

`keyferryx init` and the `devices` command do **not** work against a standalone broker at this
revision: there is no `status` or `devices` handler in `dispatch_owner`, so they exit `4`
(`METHOD_NOT_AVAILABLE`). The docs must not present them as working. `keyferryx reject` exits `3`
on a successful denial, which is the documented design, not a failure.

## 3b. Markdown lints clean and internal links resolve

Neither check needs a build, so both work on any machine. The link checker needs no network at
all; `bunx` downloads `markdownlint-cli2` the first time it runs in a fresh environment, so do that
once before relying on this gate offline.

`.omo/` holds task evidence, not documentation: transcripts, captured build logs, and manifests that
quote tool output verbatim. `.markdownlint-cli2.jsonc` ignores it, because reformatting preserved
evidence to satisfy a prose linter is the wrong repair. That means the file count below must be
read as "documentation files under lint", not "every `.md` in the tree".

The summary line is easy to misread and the misreading inverts the gate. `markdownlint-cli2` prints
two different counts:

- `Linting: N files` is how many files it read.
- `Summary: A issues in B files` counts `B` as the files **that had issues**, not the files it read.

So `Summary: 0 issues in 0 files` is the correct output for a clean repository. Verified against
`markdownlint-cli2` v0.24.2 on 2026-11-30: a single clean file prints `Linting: 1 file` and
`Summary: 0 issues in 0 files`; three files with one bad heading prints `Linting: 3 files` and
`Summary: 1 issue in 1 file`.

That means the summary alone cannot tell "everything is clean" from "nothing was checked", because
both can print `0 issues in 0 files`. The file count has to come from the `Linting:` line. Measured
for this tree on 2026-12-01 with v0.24.2: `Linting: 13 files` / `Summary: 0 issues in 0 files`.

```sh
bunx markdownlint-cli2 "**/*.md" 2>&1 | tee /tmp/md.out
grep -Eq '^Linting: [1-9][0-9]* files?' /tmp/md.out && grep -Eq '^Summary: 0 issues' /tmp/md.out
```

Pass: both greps succeed, so at least one file was read and none had issues. A run that read zero
files fails the first grep even though its summary also says `0 issues in 0 files`. Do not gate on
the summary string alone.

`MD013` (line length) is disabled in `.markdownlint-cli2.jsonc` on purpose: the security documents
are dense with paths and tables, and re-wrapping prose to 80 columns would not make a claim easier
to check.

```sh
python3 - <<'PY'
import pathlib, re
bad = []
for path in sorted(pathlib.Path('.').glob('**/*.md')):
    if 'target' in path.parts:
        continue
    for match in re.finditer(r'\]\(([^)#\s]+)(#[^)]*)?\)', path.read_text()):
        target = match.group(1)
        if target.startswith(('http', 'mailto:', '#')):
            continue
        if not (path.parent / target).resolve().exists():
            bad.append(f"{path}: {target}")
print('broken links:', len(bad))
for entry in bad:
    print(' ', entry)
raise SystemExit(1 if bad else 0)
PY
```

Pass: exit 0 and `broken links: 0`. A relative link to a renamed file (for example the old
`docs/threat-model.md`, now `THREAT_MODEL.md` at the repository root) fails here rather than
404ing for a reader.

## 4. Remote gates green

Never build or test on a Mac that is not a picker-approved remote host. From a canonical Ferryx clone:

```sh
/Volumes/T9-Mac/project/ferryx/scripts/build-remote.sh kfx-launch -- sh -c 'cd ~/code/keyferryx && git fetch -q origin && git checkout -q origin/main && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo deny check'
```

Note the `sh -c` and the single-quoted body: `build-remote.sh` quotes every argv element
separately and runs them as a command, so a bare quoted one-liner arrives as a program name and
fails with exit 127. Wrap compound commands this way.

Pass: remote exit status 0 with `test result: ok` for every suite and no `deny` failure. Exit 3 means no idle host; retry later, do not build locally.

GitHub Actions is disabled for this repository by owner decision (2026-11-29). Do not re-enable it or trigger a run to satisfy this item.

## 5. Security suite and its mutation proof

The two suites live in different packages, and that matters for how they are invoked:

| Target | Package | Path |
| --- | --- | --- |
| `security_suite` | `keyferryx-core` | `crates/keyferryx-core/tests/security_suite.rs` |
| `security_surfaces` | `keyferryx` | `crates/keyferryx/tests/security_surfaces.rs` |

A target name that exists in one workspace member and not another makes `--workspace --test <name>`
ambiguous or missing depending on the Cargo version, so name the package explicitly:

```sh
/Volumes/T9-Mac/project/ferryx/scripts/build-remote.sh kfx-launch-sec -- sh -c 'cd ~/code/keyferryx && git checkout -q origin/main && cargo test -p keyferryx-core --test security_suite && cargo test -p keyferryx --test security_surfaces'
```

Pass: both suites report `ok` with zero failures. The mutation proof from plan todo 23 must also be re-run on a throwaway branch, and each of the three mutations (skip the presence gate in `owner_decide`, skip the program hash check in `service/exec.rs`, enable body templating in `service/http.rs`) must make a named test fail. Record the failing test names in the launch evidence file, then delete the branch.

## 6. Canary absence in shipped artifacts

```sh
grep -rn 'KFX-CANARY' --include='*' . --exclude-dir=target --exclude-dir=.git
```

Pass: every match is a test source or this checklist quoting the command. Two things make the raw
grep easy to misread, so exclude the checklist itself and check both strings:

```sh
grep -rn 'KFX-CANARY' --include='*' . --exclude-dir=target --exclude-dir=.git | grep -v '^\./launch/CHECKLIST.md:'
grep -rn 'KFX-DEMO-CANARY' --include='*' . --exclude-dir=target --exclude-dir=.git | grep -v '^\./launch/CHECKLIST.md:'
```

Pass: the first command prints only paths under `crates/` (test sources, including
`service/redact.rs` behind `#[cfg(test)]` and `store/tests/`), plus the explanatory lines in
`docs/demo.md` that name both strings to explain why they differ. The second prints only
`docs/demo.md`.

Measured for this tree on 2026-12-01 (checklist excluded): the first grep matches 14 files, all
under `crates/` except `docs/demo.md`. The second matches `docs/demo.md` only. No match appears in
`demo/demo.tape`, because the tape adds no item.

Read the hits, do not just count them: the only acceptable non-test occurrence is documentation
*about* the canary, never a canary value in a command, a cast, a database, or a log.

The demo documents do **not** use `KFX-CANARY`: they use `KFX-DEMO-CANARY-not-a-real-key`, and
`KFX-CANARY` is not a substring of it, so the first grep cannot see a demo leak at all. That is why
both strings are checked. In practice the recorded value only matters if the tape ever adds an
item; the current tape adds nothing, because `add` needs a real OS presence confirmation.

No built artifact exists yet, so "no match in a binary" is trivially true and proves nothing until
gate 4 has produced one. Rerun both greps against the built tree and the demo home at that point.

If a real demo home exists, check it too:

```sh
grep -rc 'KFX-CANARY' "${KEYFERRYX_HOME:-$HOME/.local/share/keyferryx/home}" 2>/dev/null
```

## 7. No unsupported claim in the launch text

```sh
grep -rn 'sealed lease\|device sync\|SAS\|relay' launch/ docs/launch/ | grep -v 'not implemented\|outside this repository\|Ferryx'
```

Pass: no output. Any capability named in the launch drafts must be labeled as Ferryx-host work or as absent, because this repository does not implement remote leases, relay delivery, or SAS device enrollment.

The search covers `docs/launch/` as well as `launch/`, because two older drafts (`blog-post.md`,
`reddit-rust-localllama.md`) live there and would otherwise never be read by any gate. A draft that
no gate inspects is a draft that can drift into an unsupported claim.

## 8. Comparison table is fully sourced

Three separate things have to hold, and a single script checks all three because checking only the
last one is how the table rows drifted:

1. every cited ID exists in `docs/sources.md`;
2. every **row** of a comparison table carries at least one citation, so a whole row of prose cannot
   slip through unsourced;
3. a **range** such as `[B5 to B8]` or `[1P1]`-`[1P6]` is expanded to every ID it implies, and each
   implied ID must exist.

```sh
python3 - <<'PY'
import re, sys, pathlib

sources = pathlib.Path('docs/sources.md').read_text()
defined = set(re.findall(r'^- \*\*([0-9A-Z]+)\*\*', sources, re.M))
ID = r'[0-9A-Z]+'
FENCE = re.compile(r'^```.*?^```', re.M | re.S)

def strip_fences(text):
    return FENCE.sub('', text)

def expand(text):
    ids, bad = set(), []
    for group in re.findall(r'\[([^\]]*' + ID + r'[^\]]*)\]', text):
        for chunk in group.split(','):
            chunk = chunk.strip()
            span = re.fullmatch(r'(' + ID + r')\s+to\s+(' + ID + r')', chunk)
            if span:
                lo, hi = span.group(1), span.group(2)
                a, b = re.fullmatch(r'([0-9A-Z]*?)(\d+)', lo), re.fullmatch(r'([0-9A-Z]*?)(\d+)', hi)
                if a and b and a.group(1) == b.group(1):
                    for n in range(int(a.group(2)), int(b.group(2)) + 1):
                        ids.add(f'{a.group(1)}{n}')
                else:
                    bad.append(chunk)
            elif re.fullmatch(ID, chunk) and chunk != 'ID':   # 'ID' is the doc placeholder
                ids.add(chunk)
    for lo, hi in re.findall(r'\[' + '(' + ID + r')' + r'\]\s*-\s*\[' + '(' + ID + r')' + r'\]', text):
        a, b = re.fullmatch(r'([0-9A-Z]*?)(\d+)', lo), re.fullmatch(r'([0-9A-Z]*?)(\d+)', hi)
        if a and b and a.group(1) == b.group(1):
            for n in range(int(a.group(2)), int(b.group(2)) + 1):
                ids.add(f'{a.group(1)}{n}')
        else:
            bad.append(f'{lo}-{hi}')
    for orphan in re.findall(r'\[([^,\]]*\bto\s+' + ID + r')\]', text):
        if not re.fullmatch(r'(' + ID + r')\s+to\s+(' + ID + r')', orphan.strip()):
            bad.append(orphan)
    return ids, bad

# A claims table is one whose header names what it is sourcing. Ordinary
# reference tables (CLI flags, modules, exit codes) are not in scope.
CLAIMS_HEADER = re.compile(r'caveats|primary source|differs from|where the agent sees', re.I)

files = [p for p in pathlib.Path('.').glob('**/*.md') if 'target' not in p.parts]
used, missing, unbad, unsourced = set(), [], [], []

for path in sorted(files):
    body = strip_fences(path.read_text())
    ids, bad = expand(body)
    used |= ids
    missing += [f'{path}: {m}' for m in sorted(ids - defined)]
    unbad += [f'{path}: unparseable range [{b}]' for b in bad]

    lines = body.splitlines()
    n = 0
    while n < len(lines):
        if not lines[n].startswith('|'):
            n += 1
            continue
        # Walk to the start of this table block so the header is the real header,
        # not the previous data row.
        start = n
        while start > 0 and lines[start - 1].startswith('|'):
            start -= 1
        header, block_end = lines[start], n
        while block_end + 1 < len(lines) and lines[block_end + 1].startswith('|'):
            block_end += 1
        if CLAIMS_HEADER.search(header):
            for row in range(start + 1, block_end + 1):
                line = lines[row]
                if set(line) <= set('|-: '):
                    continue
                cells = [c.strip() for c in line.strip().strip('|').split('|')]
                if not cells or not cells[0]:
                    continue
                if 'keyferryx' in cells[0].lower():
                    continue
                if 'not compared' in line.lower():
                    continue
                row_ids, _ = expand(line)
                if not row_ids:
                    unsourced.append(f'{path}:{row + 1}: {cells[0][:60]}')
        n = block_end + 1

print('defined', len(defined), 'used', len(used))
for label, items in (('missing', missing), ('ranges', unbad), ('unsourced rows', unsourced)):
    print(f'{label}: {len(items)}')
    for item in items:
        print('  ', item)
sys.exit(1 if (missing or unbad or unsourced) else 0)
PY
```

Pass: exit 0, `missing: 0`, `ranges: 0`, `unsourced rows: 0`. A row of table prose with no
citation fails, which is the case the older script could not see: it only collected bracketed IDs,
so an entirely uncited row contributed nothing and passed silently.

The access status in `docs/sources.md` must also be current, and it must state each date separately
rather than collapsing them into one:

```sh
grep -n 'Access status' -A 14 docs/sources.md
grep -c '2026-11-29' docs/sources.md
grep -c '2026-11-30' docs/sources.md
grep -c '2026-12-01' docs/sources.md
```

Pass: the `Access status` block is present and every `grep -c` count is non-zero. A file that names
only a capture date is describing an artifact, not a fetch, and fails this item. When a new fetch is
added, add its date to this gate too, or the newest record goes unchecked.

## 9. Demo renders and shows the refusal

```sh
command -v vhs ttyd ffmpeg
vhs demo/demo.tape
ls -l demo/demo.gif
```

Pass: VHS writes `demo/demo.gif` and the second-half frames show `reject exit: 3`, `request exit: 3`, and a verified audit chain. The tape needs a live daemon and an approved capability from `docs/demo.md`; it must never include a synthetic presence approval.

If `vhs` is absent this item is unverified, not passed. It is currently unverified, and the reason
is now measured rather than assumed: `vhs` and `ttyd` were checked for on a build host on
2026-11-30 and both are missing (`ffmpeg` is present). `demo/demo.gif` does not exist in the
repository and nothing has been rendered. The tape itself has never been executed, so any claim
about its timing or its frames is unproven.

The tape also needs a daemon and an approved capability, so this gate is blocked on more than
installing VHS.

## 10. Distribution plan parses with exactly five targets

```sh
python3 -c 'import tomllib,pathlib; d=tomllib.loads(pathlib.Path("dist-workspace.toml").read_text()); m=d["workspace"]["members"]; t=d["dist"]["targets"]; print("members:", m); print(len(t)); print("\n".join(t)); raise SystemExit(0 if len(t)==5 and m else 1)'
```

Pass: `dist-workspace.toml` parses, declares at least one `[workspace] members` entry, and lists
exactly five targets. The members check is part of the gate because a `dist-workspace.toml` without
it is structurally invalid: dist has no package to read and fails before it ever consults the target
list, so five targets alone would pass a file that cannot be planned. This still checks only the
plan file, which is all that exists: `dist` is not installed, no release workflow is generated, and
no artifact has been built, so nothing about the actual build is verified by this item.

If `dist` is installed, also confirm it agrees with the file:

```sh
dist plan --output-format=json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["artifacts"]["local"]))'
```

## 11. Ferryx dogfood window

```sh
keyferryx audit stats --since 14d --json
```

Pass: `chain_verified` is `true` and the window covers at least 14 days of real owner use with non-zero `approvals` and non-zero `denials_by_reason`. This measurement is the gate the plan named for launch; a fresh home cannot satisfy it. If the daemon is not running, this prints a broker-unavailable error and the item is unverified.

## 12. Threat model reviewed against the tree

```sh
grep -n 'commit `' THREAT_MODEL.md
ls THREAT_MODEL.md SECURITY.md docs/sources.md
```

Pass: the documented base is an ancestor of `HEAD` (gate 2) and a human has re-read
[THREAT_MODEL.md](../THREAT_MODEL.md) against `crates/keyferryx-core/src/service/{agent,owner,broker}.rs`,
`service/capability.rs`, `service/exec.rs`, `service/http*.rs`, `store/sync.rs`, `lease/`, `policy/`,
`audit.rs`, and `identity/` at the current tree. Confirm each residual in that file still holds and
that no new owner method reaches the agent surface. The forbidden list is longer than a short
`-A` window shows, so read the whole function rather than a fixed line count:

```sh
sed -n '/fn is_forbidden_agent_method/,/^}/p' crates/keyferryx-core/src/service/broker.rs
```

Two residuals in that file are the ones most likely to be quietly upgraded by a later edit:

- **Rollback.** `policy/persistence.rs` and `service/capability.rs` both keep their revision floor
  in `vault.db` meta, which a same-UID writer can edit. Do not upgrade that paragraph to a
  rollback-protection claim unless the floor moves somewhere the agent cannot write.
- **Session binding.** A session capability is a bearer token. Nothing in this crate binds it to a
  process or session, so a token copied out of an agent's environment works from anywhere until the
  owner revokes it. Do not describe it as session-bound.

Confirm the tree still matches the capability claims before signing off:

```sh
grep -n '"session.mint"' crates/keyferryx-core/src/service/broker.rs
grep -c '"session.mint"' crates/keyferryx-core/src/service/owner.rs   # expect 0
```

`session.mint` must appear in the forbidden list and must have no `dispatch_owner` arm. If a
dispatch arm is ever added, this threat model's residual about mint authorization changes and
needs rewriting, not just a re-read.

## 13. Support request path is live

```sh
curl -sS -o /dev/null -w '%{http_code}\n' https://github.com/Indosaram/keyferryx/security/advisories/new
```

Pass: an HTTP status indicating the page resolved (a `302`/`200` to a sign-in page is expected without a session). A `404` means `SECURITY.md` points at a dead reporting path.

## Sign-off

Every gate passes, and the owner has read `launch/hn.md`, `launch/x.md`, and `launch/selfhosted.md`
once more with the current tree in front of them. Posting is the owner's action; nothing in this
repository does it.

Gates 4, 5, 9 (render), 10 (real `dist`), and 11 cannot pass without a build host, an installed
`vhs`, an installed `dist`, and a running daemon. They are not satisfied by a document edit.

State at 2026-12-01:

| Gate | State |
| --- | --- |
| 1 | Fails: the tree is dirty. |
| 2 | Passes: `eeabf635` is an ancestor of `HEAD`. |
| 3 | Passes for `--help`; the `init` and `devices` caveats above apply. |
| 3b | Passes: `Linting: 13 files` with `0 issues`, and `broken links: 0`, both run on the real tree on 2026-12-01. |
| 4 | Unverified: no remote build was run. |
| 5 | Unverified: no remote test run. |
| 6 | Passes for a source-only tree; nothing built, so the binary half is vacuous. |
| 7 | Passes: no unsupported capability wording in `launch/`. |
| 8 | Passes: citation gate exit 0, `missing: 0`, `ranges: 0`, `unsourced rows: 0`. |
| 9 | Unverified: `vhs` and `ttyd` are absent on the build host; no GIF exists. |
| 10 | Passes for the plan file; no real `dist` run. |
| 11 | Unverified: no daemon, no 14-day home. |
| 12 | Unverified: a human has not re-read the threat model against the current tree. The residuals were checked against source while editing this file, but that is not the gate. |
| 13 | Passes: `302` to sign-in, re-checked 2026-12-01. |

Do not read this table as a release approval. Gates 1, 4, 5, 9, 10 (real run), 11, and 12 are the
blocking ones. Most need a host, a tool, a daemon, or a human that this document cannot supply.
