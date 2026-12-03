#!/usr/bin/env python3
"""Check that every external comparison claim maps to an entry in docs/sources.md.

Run from the repository root: `python3 scripts/check-sources.py`. Exit 0 means:

1. every cited ID, in any Markdown file, exists in `docs/sources.md`;
2. every range such as `[B5 to B8]` or `[1P1]`-`[1P6]` expands to IDs that all exist;
3. every **cell** of a comparison table carries at least one citation. A row-level check is not
   enough: a row whose last cell cites a range lets the prose cells before it go unsourced.

A comparison table is one whose header names what it is sourcing. Ordinary reference tables (CLI
flags, modules, exit codes) are out of scope. Two kinds of row are exempt: the keyferryx row,
whose claims cite local source files rather than this index, and an explicit "Not compared" row,
which makes no factual claim.
"""
import pathlib
import re
import sys

ID = r'[0-9A-Z]+'
FENCE = re.compile(r'^```.*?^```', re.M | re.S)
CLAIMS_HEADER = re.compile(r'caveats|primary source|differs from|where the agent sees', re.I)
SKIP_DIRS = {'target', '.omo', '.git', 'node_modules'}


def span(lo, hi):
    a, b = re.fullmatch(r'([0-9A-Z]*?)(\d+)', lo), re.fullmatch(r'([0-9A-Z]*?)(\d+)', hi)
    if a and b and a.group(1) == b.group(1):
        return {f'{a.group(1)}{n}' for n in range(int(a.group(2)), int(b.group(2)) + 1)}
    return None


def expand(text):
    ids, bad = set(), []
    for group in re.findall(r'\[([^\]]*' + ID + r'[^\]]*)\]', text):
        for chunk in group.split(','):
            chunk = chunk.strip()
            pair = re.fullmatch(r'(' + ID + r')\s+to\s+(' + ID + r')', chunk)
            if pair:
                got = span(pair.group(1), pair.group(2))
                if got is None:
                    bad.append(chunk)
                else:
                    ids |= got
            elif re.fullmatch(ID, chunk) and chunk != 'ID':  # 'ID' is the doc placeholder
                ids.add(chunk)
    for lo, hi in re.findall(r'\[(' + ID + r')\]`?\s*-\s*`?\[(' + ID + r')\]', text):
        got = span(lo, hi)
        if got is None:
            bad.append(f'{lo}-{hi}')
        else:
            ids |= got
    for orphan in re.findall(r'\[([^,\]]*\bto\s+' + ID + r')\]', text):
        if not re.fullmatch(r'(' + ID + r')\s+to\s+(' + ID + r')', orphan.strip()):
            bad.append(orphan)
    return ids, bad


def split_row(line):
    return [c.strip() for c in line.strip().strip('|').split('|')]


def main():
    root = pathlib.Path('.')
    sources = (root / 'docs/sources.md').read_text()
    defined = set(re.findall(r'^- \*\*(' + ID + r')\*\*', sources, re.M))
    files = sorted(p for p in root.glob('**/*.md') if not SKIP_DIRS & set(p.parts))
    used, missing, bad_ranges, unsourced = set(), [], [], []
    cells_checked = 0

    for path in files:
        # Blank fenced code instead of deleting it, so reported line numbers match the file.
        body = FENCE.sub(lambda m: '\n' * m.group(0).count('\n'), path.read_text())
        ids, bad = expand(body)
        used |= ids
        missing += [f'{path}: {m}' for m in sorted(ids - defined)]
        bad_ranges += [f'{path}: unparseable range [{b}]' for b in bad]

        lines = body.splitlines()
        n = 0
        while n < len(lines):
            if not lines[n].startswith('|'):
                n += 1
                continue
            start = n
            end = n
            while end + 1 < len(lines) and lines[end + 1].startswith('|'):
                end += 1
            n = end + 1
            header = split_row(lines[start])
            if not CLAIMS_HEADER.search(lines[start]):
                continue
            for row in range(start + 1, end + 1):
                line = lines[row]
                if set(line) <= set('|-: '):
                    continue
                cells = split_row(line)
                if not cells[0] or 'keyferryx' in cells[0].lower() or 'not compared' in line.lower():
                    continue
                for column, cell in zip(header[1:], cells[1:]):
                    cells_checked += 1
                    if not expand(cell)[0]:
                        unsourced.append(f'{path}:{row + 1}: {cells[0][:40]} | {column}')

    print('defined', len(defined), 'used', len(used), 'cells checked', cells_checked)
    for label, items in (('missing', missing), ('ranges', bad_ranges), ('unsourced cells', unsourced)):
        print(f'{label}: {len(items)}')
        for item in items:
            print('  ', item)
    return 1 if (missing or bad_ranges or unsourced or cells_checked == 0) else 0


if __name__ == '__main__':
    sys.exit(main())
