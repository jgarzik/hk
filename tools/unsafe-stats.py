#!/usr/bin/env python3
"""unsafe use per source directory (abi/, kernel/, modules/, user/;
doc/UNSAFE.md): unsafe blocks, unsafe fns, unsafe impls, and how many
blocks and impls have a `// SAFETY:` comment (on their line, or above
it across comment and attribute lines and the head of the enclosing
expression). An `unsafe extern` block is not a block here: clippy's
`unnecessary_safety_comment`, which the gate denies, refuses a comment
on one.

With --check the exit status is 1 unless every block and impl has its
comment and no `static mut` exists (the gate's and CI's rule).

Usage: tools/unsafe-stats.py [--check] [--root DIR]
       (or make unsafe-stats, make unsafe-check)
"""

import argparse
import re
import sys
from collections import defaultdict
from pathlib import Path

TREES = ("abi", "kernel", "modules", "user")
# Lines looked at above an unsafe block for its comment
WINDOW = 12
# Lines of an enclosing expression allowed between comment and block
# (`let x =`, `match`, a call's arguments)
HEAD_LINES = 3

BLOCK = re.compile(r"\bunsafe\s*\{")
IMPL = re.compile(r"\bunsafe\s+impl\b")
# A definition or declaration (`fn name`, a macro's `fn $name`), not a
# pointer type (`fn(`)
FN = re.compile(r'\bunsafe\s+(?:extern\s+"[^"]*"\s+)?fn\s+[A-Za-z_$]')
STATIC_MUT = re.compile(r"\bstatic\s+mut\b")
RAW_STR = re.compile(r'(?:b|c)?r(#*)"')
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def split(src):
    """`src` as (code, comments): `code` is the source with comments,
    literal contents and lifetimes blanked (same offsets, newlines
    kept); `comments` holds each line's comment text"""
    code = []
    comments = defaultdict(str)
    line = 0
    i, n = 0, len(src)

    def blank(text):
        nonlocal line
        for ch in text:
            code.append("\n" if ch == "\n" else " ")
            line += ch == "\n"

    def comment(text):
        nonlocal line
        for ch in text:
            if ch == "\n":
                code.append("\n")
                line += 1
            else:
                code.append(" ")
                comments[line] += ch

    while i < n:
        ch = src[i]
        if src.startswith("//", i):
            end = src.find("\n", i)
            end = n if end < 0 else end
            comment(src[i:end])
            i = end
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            comment(src[i:j])
            i = j
        elif (m := RAW_STR.match(src, i)) and not _in_ident(src, i):
            close = '"' + m.group(1)
            end = src.find(close, m.end())
            end = n if end < 0 else end + len(close)
            code.append(src[i : m.end()])
            blank(src[m.end() : end - len(close)])
            code.append(src[end - len(close) : end])
            i = end
        elif ch == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            code.append('"')
            blank(src[i + 1 : j])
            code.append('"')
            i = min(j + 1, n)
        elif ch == "'":
            end = _char_end(src, i)
            if end:
                blank(src[i:end])
                i = end
            else:
                # A lifetime: `&'static mut T` is no `static mut`
                m = IDENT.match(src, i + 1)
                end = m.end() if m else i + 1
                blank(src[i:end])
                i = end
        else:
            code.append(ch)
            line += ch == "\n"
            i += 1
    return "".join(code), comments


def _in_ident(src, i):
    return i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")


def _char_end(src, i):
    """The end of the char literal that starts at `src[i]`, or None for
    a lifetime"""
    if src.startswith("\\", i + 1):
        end = src.find("'", i + 3)
        return end + 1 if end >= 0 else None
    if src.startswith("'", i + 2):
        return i + 3
    return None


def has_safety(lineno, code_lines, comments):
    """Whether the unsafe block or impl on `lineno` has its comment"""
    if "SAFETY:" in comments.get(lineno, ""):
        return True
    head = 0
    for k in range(lineno - 1, max(lineno - 1 - WINDOW, -1), -1):
        code = code_lines[k].strip()
        if code and code[-1] in ";{}":
            return False
        if "SAFETY:" in comments.get(k, ""):
            return True
        if not code or code.startswith("#["):
            continue
        head += 1
        if head > HEAD_LINES:
            return False
    return False


class Counts:
    def __init__(self):
        self.blocks = self.fns = self.impls = self.documented = 0

    def add(self, other):
        self.blocks += other.blocks
        self.fns += other.fns
        self.impls += other.impls
        self.documented += other.documented

    def any(self):
        return self.blocks + self.fns + self.impls > 0

    def coverage(self):
        total = self.blocks + self.impls
        return 100 * self.documented // total if total else 100


def scan(src):
    """(Counts, the lines of each block or impl with no comment, the
    lines of each `static mut`) of one file's source"""
    code, comments = split(src)
    code_lines = code.split("\n")
    line_of = _line_index(code)
    c = Counts()
    bare = []
    for pat, is_impl in ((BLOCK, False), (IMPL, True)):
        for m in pat.finditer(code):
            if is_impl:
                c.impls += 1
            else:
                c.blocks += 1
            # The comment sits at the `unsafe` keyword, the count at
            # the token that makes it a block (`unsafe` and `{` may be
            # on different lines)
            line = line_of(m.start())
            if has_safety(line, code_lines, comments):
                c.documented += 1
            else:
                bare.append(line + 1)
    c.fns = len(FN.findall(code))
    muts = [line_of(m.start()) + 1 for m in STATIC_MUT.finditer(code)]
    return c, sorted(bare), muts


def _line_index(text):
    starts = [0]
    for m in re.finditer("\n", text):
        starts.append(m.end())

    def line_of(pos):
        lo, hi = 0, len(starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo

    return line_of


def bucket(rel):
    """The table row of the file at `rel` (a path under the root)"""
    parts = rel.parts
    if parts[0] == "abi":
        return "abi"
    if parts[0] == "kernel":
        if len(parts) == 2:
            return "(kernel top)"
        if parts[1] == "arch" and len(parts) > 3:
            return f"arch/{parts[2]}"
        return parts[1]
    return f"{parts[0]}/{parts[1]}"


def collect(root):
    """(rows by name, `path:line` of each block or impl with no
    comment, `path:line` of each `static mut`, files read)"""
    rows = defaultdict(Counts)
    bare = []
    muts = []
    files = 0
    for tree in TREES:
        for path in sorted((root / tree).rglob("*.rs")):
            rel = path.relative_to(root)
            counts, nodoc, mut = scan(path.read_text(encoding="utf-8"))
            rows[bucket(rel)].add(counts)
            bare += [f"{rel}:{n}" for n in nodoc]
            muts += [f"{rel}:{n}" for n in mut]
            files += 1
    return rows, bare, muts, files


def report(rows, muts, out):
    total = Counts()
    fmt = "{:<18} {:>7} {:>7} {:>7} {:>8}%"
    print("{:<18} {:>7} {:>7} {:>7} {:>9}".format("dir", "blocks", "fns", "impls", "SAFETY%"), file=out)
    for name, c in sorted(rows.items(), key=lambda r: (-r[1].blocks, r[0])):
        if c.any():
            print(fmt.format(name, c.blocks, c.fns, c.impls, c.coverage()), file=out)
            total.add(c)
    print(fmt.format("TOTAL", total.blocks, total.fns, total.impls, total.coverage()), file=out)
    print(f"static mut: {len(muts)}", file=out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="fail on a missing comment or a static mut")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = ap.parse_args(argv)
    rows, bare, muts, files = collect(args.root)
    report(rows, muts, sys.stdout)
    if not args.check:
        return 0
    rc = 0
    if files == 0:
        print(f"unsafe-check: no Rust source under {args.root}")
        rc = 1
    if bare:
        print("unsafe-check: unsafe block or impl with no // SAFETY: comment:")
        print("\n".join(bare))
        rc = 1
    if muts:
        print("unsafe-check: static mut (doc/UNSAFE.md rule 6):")
        print("\n".join(muts))
        rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
