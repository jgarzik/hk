#!/usr/bin/env python3
"""Compare normalized guest test output from reference Linux and hk serial logs.

Extracts lines between `=== HK_DEB_TEST_BEGIN ===` and `=== HK_DEB_TEST_END ===`
from both serial logs, strips CR/ANSI noise, and prints a unified diff if they
differ.
"""

from __future__ import annotations

import argparse
import difflib
from pathlib import Path
import re
import sys

BEGIN = "=== HK_DEB_TEST_BEGIN ==="
END = "=== HK_DEB_TEST_END ==="

# Kernel printk lines (e.g., from `trace_event=compat tp_printk` or Linux
# kernel timestamps) can interleave on the serial console during guest output.
COMPAT_LINE_RE = re.compile(
    r"^(?:\[\s*\d+\.\d+\]\s*)?[^\s-]+-\d+\s+\[\d+\]\s+compat_[a-z]+:\s+"
)
KMSG_TS_RE = re.compile(r"^\[\s*\d+\.\d+\]\s+")
STACK_DEPTH_RE = re.compile(r"^stack: tid \d+ used greatest stack depth:")


def extract_block(log_path: Path) -> list[str] | None:
    lines: list[str] = []
    inside = False
    found_end = False
    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.replace("\r", "").rstrip("\n")
            if line == BEGIN:
                inside = True
                lines = []
                continue
            if line == END and inside:
                found_end = True
                break
            if inside:
                if (
                    COMPAT_LINE_RE.match(line)
                    or KMSG_TS_RE.match(line)
                    or STACK_DEPTH_RE.match(line)
                ):
                    continue
                lines.append(line)
    return lines if found_end else None


def valid_full(path: Path, block: list[str]) -> bool:
    text = path.read_text(errors="replace")
    return (
        text.count(BEGIN) == text.count(END) == 1
        and block[:1] == ["mode=full"]
        and block[-1:] == ["HK_DEB_TEST_OK"]
        and all(block.count(line) == 1 for line in (
            "file=payload-42", "mode=640", "links=ok", "wait=143", "permissions=ok",
        ))
        and any(re.fullmatch(r"su=[1-9][0-9]*", line) for line in block)
        and any(re.fullmatch(r"hello=\S+", line) for line in block)
        and not any(bad in text for bad in (
            "KERNEL PANIC", "Kernel panic", "LOCKDEP:FAIL", "MMCHECK:FAIL",
            "HK_DEB_TEST_FAIL", "=missing", "=fail",
        ))
        and any(banner in text.split(END)[1] for banner in (
            "Will now halt.", "Switching to runlevel: 0",
        ))
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Diff Debian guest test output (Linux vs hk).")
    parser.add_argument("linux_log", type=Path, help="Reference Linux serial log")
    parser.add_argument("hk_log", type=Path, nargs="?", help="hk serial log")
    parser.add_argument("--reference", action="store_true",
                        help="validate only the full Linux stress baseline")
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args(argv)

    if args.reference:
        if args.hk_log is not None:
            parser.error("--reference takes only the Linux serial log")
        block = extract_block(args.linux_log)
        if block is None or not valid_full(args.linux_log, block):
            print(f"debian-diff: FAIL: invalid reference {args.linux_log}", file=sys.stderr)
            return 1
        return 0
    if args.hk_log is None:
        parser.error("missing hk serial log")
    for p in (args.linux_log, args.hk_log):
        if not p.is_file():
            print(f"error: serial log not found: {p}", file=sys.stderr)
            return 2

    linux_out = extract_block(args.linux_log)
    if linux_out is None:
        print(f"debian-diff: FAIL: missing {BEGIN}..{END} in {args.linux_log}", file=sys.stderr)
        return 1

    hk_out = extract_block(args.hk_log)
    if hk_out is None:
        print(f"debian-diff: FAIL: missing {BEGIN}..{END} in {args.hk_log}", file=sys.stderr)
        return 1

    if args.full:
        for path, block in ((args.linux_log, linux_out), (args.hk_log, hk_out)):
            if not valid_full(path, block):
                print(f"debian-diff: FAIL: incomplete workload or shutdown in {path}", file=sys.stderr)
                return 1

    if linux_out == hk_out:
        print(f"debian-diff: PASS ({len(hk_out)} lines match reference Linux)")
        return 0

    diff = list(
        difflib.unified_diff(
            linux_out,
            hk_out,
            fromfile=str(args.linux_log),
            tofile=str(args.hk_log),
            lineterm="",
        )
    )
    print("debian-diff: FAIL (output differs from reference Linux):", file=sys.stderr)
    for line in diff:
        print(line, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
