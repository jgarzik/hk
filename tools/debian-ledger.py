#!/usr/bin/env python3
"""Rank hk `compat` miss-ledger events from a serial log.

Parses `compat_*:` lines mirrored to the serial log by `trace_event=compat
tp_printk`, drops /proc, /sys, and /dev ENOENT paths that reference Linux also
answered ENOENT (from --linux-enoent) as well as benign isatty() TCGETS probes
on non-char fds, and writes a ranked ledger (highest count first, ties broken
by first-seen order).
"""

from __future__ import annotations

import argparse
import collections
from pathlib import Path
import re
import sys

# Matches printk lines like:
#   "[   1.234567] init-1 [000] compat_enoent: path=/proc/filesystems"
#   "sh-12 [002] compat_enosys: nr=430"
COMPAT_RE = re.compile(
    r"(?:^\[\s*\d+\.\d+\]\s*)?([^\s-]+)-(\d+)\s+\[\d+\]\s+(compat_[a-z]+):\s+(.*)$"
)
TCGETS_BENIGN_KINDS = frozenset({"reg", "pipe", "sock", "dir", "other"})


def normalize_pseudo_path(path: str) -> str:
    parts = path.split("/")
    out: list[str] = []
    for i, part in enumerate(parts):
        if i == 2 and parts[1] == "proc" and part.isdigit():
            out.append("<pid>")
        elif (
            i >= 3
            and parts[1] == "proc"
            and out[-1] in ("fd", "fdinfo", "task")
            and part.isdigit()
        ):
            out.append("<n>")
        else:
            out.append(part)
    return "/".join(out).rstrip("/") or "/"


def is_benign_isatty(event: str, fields: str) -> bool:
    if event != "compat_ioctl":
        return False
    m = re.match(r"kind=(\w+)\s+cmd=0x5401\s+errno=25$", fields)
    return bool(m and m.group(1) in TCGETS_BENIGN_KINDS)


def parse_ledger(
    serial_log: Path,
    linux_enoent: set[str],
    keep_all: bool,
) -> tuple[list[tuple[str, str, int, list[str]]], int, int]:
    counts: dict[tuple[str, str], int] = collections.Counter()
    first_seen: dict[tuple[str, str], int] = {}
    comms: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    dropped_linux_enoent = 0
    dropped_isatty = 0
    seq = 0

    with open(serial_log, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            m = COMPAT_RE.search(line)
            if not m:
                continue
            comm, _pid, event, fields = m.group(1), m.group(2), m.group(3), m.group(4).strip()
            if event == "compat_enoent" and fields.startswith("path="):
                norm = normalize_pseudo_path(fields[5:])
                if not keep_all and norm in linux_enoent:
                    dropped_linux_enoent += 1
                    continue
                fields = f"path={norm}"
            elif not keep_all and is_benign_isatty(event, fields):
                dropped_isatty += 1
                continue

            key = (event, fields)
            if key not in first_seen:
                first_seen[key] = seq
                seq += 1
            counts[key] += 1
            comms[key].add(comm)

    ranked = sorted(
        counts.items(),
        key=lambda kv: (-kv[1], first_seen[kv[0]]),
    )
    rows = [
        (ev, fields, cnt, sorted(comms[(ev, fields)]))
        for (ev, fields), cnt in ranked
    ]
    return rows, dropped_linux_enoent, dropped_isatty


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rank hk compat miss-ledger events from a serial log."
    )
    parser.add_argument("serial_log", type=Path, help="hk serial log captured with trace_event=compat tp_printk")
    parser.add_argument(
        "--linux-enoent",
        type=Path,
        default=None,
        help="File listing /proc,/sys,/dev paths Linux always answered ENOENT (dropped from ledger)",
    )
    parser.add_argument("--out", type=Path, default=None, help="Optional output file for ranked ledger")
    parser.add_argument("--all", action="store_true", help="Do not filter Linux ENOENT or benign isatty probes")
    args = parser.parse_args(argv)

    if not args.serial_log.is_file():
        print(f"error: serial log not found: {args.serial_log}", file=sys.stderr)
        return 2

    linux_enoent: set[str] = set()
    if args.linux_enoent is not None and args.linux_enoent.is_file():
        for line in args.linux_enoent.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s:
                linux_enoent.add(s)

    rows, drop_enoent, drop_isatty = parse_ledger(args.serial_log, linux_enoent, args.all)

    header = (
        f"# hk compat miss ledger ({args.serial_log.name})\n"
        f"# distinct={len(rows)} total_hits={sum(r[2] for r in rows)} "
        f"dropped_linux_enoent={drop_enoent} dropped_isatty={drop_isatty}\n"
    )
    lines = [
        f"{cnt:6d}  {ev:16s} {fields:48s} [{','.join(cs)[:40]}]\n"
        for ev, fields, cnt, cs in rows
    ]

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(header)
            fh.writelines(lines)

    sys.stdout.write(header)
    for line in lines[:30]:
        sys.stdout.write(line)
    if len(lines) > 30:
        sys.stdout.write(f"# ... ({len(lines) - 30} more lines in {args.out or 'full output'})\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
