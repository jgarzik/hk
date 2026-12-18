#!/usr/bin/env python3
"""Reduce a reference-Linux strace log into a deduplicated hk demand manifest.

Parses `strace -f -y -p 1` output captured from a Debian boot on reference
Linux, extracts every distinct kernel interface demand required by ROADMAP
Phase 0 (P):
  - syscalls (and key flags where relevant)
  - ioctl requests
  - socket triples (domain, type, protocol)
  - setsockopt/getsockopt (dir, level, optname)
  - netlink families and message types
  - mount fstypes and flags
  - /proc, /sys, and /dev paths (PIDs normalized to <pid>)
  - prctl, fcntl, and madvise commands

Classifies each demand as `present`, `absent`, or `unknown` against the hk
kernel source tree, writes one line per demand to --out, and optionally writes
all /proc, /sys, /dev paths that Linux answered with ENOENT to --linux-enoent
so tools/debian-ledger.py can filter them out.
"""

from __future__ import annotations

import argparse
import collections
import os
from pathlib import Path
import re
import sys

EXCLUDED_HK_DIRS = frozenset({".git", "target", "user", "tools"})

# strace line: "[pid  123] openat(AT_FDCWD, \"/proc/stat\", O_RDONLY) = 3"
# or "123   ioctl(0</dev/ttyS0>, TCGETS, ...) = 0"
STRACE_LINE_RE = re.compile(
    r"^(?:\[pid\s+\d+\]\s+|\d+\s+)?([a-zA-Z0-9_]+)\((.*)\)\s*=\s*(-?\d+|0x[0-9a-fA-F]+|\?)(.*)$"
)
UNFINISHED_RE = re.compile(
    r"^(?:\[pid\s+\d+\]\s+|(\d+)\s+)?([a-zA-Z0-9_]+)\((.*)<unfinished \.\.\.>$"
)
RESUMED_RE = re.compile(
    r"^(?:\[pid\s+\d+\]\s+|(\d+)\s+)?<\.\.\.\s+([a-zA-Z0-9_]+)\s+resumed>(.*)\)\s*=\s*(-?\d+|0x[0-9a-fA-F]+|\?)(.*)$"
)
PID_PREFIX_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+")
QUOTED_PATH_RE = re.compile(r'"(/(?:proc|sys|dev)(?:/[^"\\]*)?)"')
NLMSG_TYPE_RE = re.compile(r"nlmsg_type=([A-Z0-9_]+)")
RUST_LIT_RE = re.compile(r'"([A-Za-z0-9_./-]+)"')
RUST_IDENT_RE = re.compile(r"\b([A-Z][A-Z0-9_]{2,})\b")
SYS_MAP_RE = re.compile(r"SYS_([A-Z0-9_]+)\s*=>")


def normalize_pseudo_path(path: str) -> str:
    """Normalize numeric PIDs and fd numbers in /proc, /sys, /dev paths."""
    parts = path.split("/")
    out: list[str] = []
    for i, part in enumerate(parts):
        if i == 2 and parts[1] == "proc" and part.isdigit():
            out.append("<pid>")
        elif i >= 3 and parts[1] == "proc" and out[-1] in ("fd", "fdinfo", "task") and part.isdigit():
            out.append("<n>")
        else:
            out.append(part)
    res = "/".join(out).rstrip("/")
    return res or "/"


def split_top_args(argstr: str) -> list[str]:
    """Split top-level comma-separated strace arguments respecting brackets/quotes."""
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str = False
    esc = False
    for ch in argstr:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch in "([{<":
            depth += 1
            cur.append(ch)
        elif ch in ")]}>":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        args.append("".join(cur).strip())
    return args


def extract_pid(line: str) -> str:
    m = PID_PREFIX_RE.match(line)
    if not m:
        return "0"
    return m.group(1) or m.group(2) or "0"


def reconstruct_lines(trace_path: Path) -> list[tuple[str, str, str, str]]:
    """Return (syscall, argstr, ret, tail) tuples, rejoining unfinished/resumed lines."""
    pending: dict[tuple[str, str], str] = {}
    records: list[tuple[str, str, str, str]] = []
    with open(trace_path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if not line or "+++ exited" in line or "--- SIG" in line:
                continue
            pid = extract_pid(line)
            m = UNFINISHED_RE.match(line)
            if m:
                sc, prefix = m.group(2), m.group(3)
                pending[(pid, sc)] = prefix
                continue
            m = RESUMED_RE.match(line)
            if m:
                sc, suffix, ret, tail = m.group(2), m.group(3), m.group(4), m.group(5)
                prefix = pending.pop((pid, sc), "")
                records.append((sc, prefix + suffix, ret, tail))
                continue
            m = STRACE_LINE_RE.match(line)
            if m:
                records.append((m.group(1), m.group(2), m.group(3), m.group(4)))
    return records


class HkIndex:
    """Static lookup index over the hk kernel Rust sources."""

    def __init__(self, hk_root: Path, arch: str) -> None:
        self.syscalls: set[str] = set()
        self.literals: set[str] = set()
        self.consts: set[str] = set()
        self.fstypes: set[str] = set()

        arch_dir = "x86_64" if arch in ("x86_64", "amd64") else "aarch64"
        sc_file = hk_root / "kernel" / "arch" / arch_dir / "syscall.rs"
        if sc_file.is_file():
            text = sc_file.read_text(encoding="utf-8", errors="replace")
            for m in SYS_MAP_RE.finditer(text):
                self.syscalls.add(m.group(1).lower())
            # Also capture arch-specific direct match arms like `SYS_FORK =>`
            for m in re.finditer(r"\bSYS_([A-Z0-9_]+)\s*(?:\|[^=]+)?=>", text):
                self.syscalls.add(m.group(1).lower())

        for dirpath, dirnames, filenames in os.walk(str(hk_root), followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_HK_DIRS]
            for fname in filenames:
                if not fname.endswith(".rs"):
                    continue
                fpath = os.path.join(dirpath, fname)
                try:
                    text = Path(fpath).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                self.literals.update(RUST_LIT_RE.findall(text))
                self.consts.update(RUST_IDENT_RE.findall(text))
                for fm in re.finditer(r'FileSystemType\s*\{[^}]*name:\s*"([^"]+)"', text, re.S):
                    self.fstypes.add(fm.group(1))

    def classify(self, kind: str, key: str) -> str:
        if kind == "syscall":
            base = key.split()[0]
            if base in self.syscalls:
                return "present"
            # Legacy/wrapper names that map to standard Linux syscalls
            aliases = {
                "newfstatat": "fstatat",
                "fstatat64": "fstatat",
                "pread64": "pread64",
                "pwrite64": "pwrite64",
                "prlimit64": "prlimit64",
                "statfs64": "statfs",
                "fstatfs64": "fstatfs",
            }
            if aliases.get(base, base) in self.syscalls:
                return "present"
            return "absent"

        if kind == "mount":
            fstype = key.split(":", 1)[0]
            if not fstype or fstype == "none":
                return "present"
            return "present" if fstype in self.fstypes else "absent"

        if kind in ("ioctl", "prctl", "fcntl", "madvise"):
            sym = key.split()[0]
            if sym.startswith("0x") or sym.isdigit():
                return "unknown"
            return "present" if sym in self.consts else "absent"

        if kind == "sockopt":
            parts = key.split(":")
            if len(parts) >= 3:
                opt = parts[2]
                if opt.startswith("0x") or opt.isdigit():
                    return "unknown"
                return "present" if opt in self.consts else "absent"
            return "unknown"

        if kind == "socket":
            parts = key.split(":")
            dom = parts[0] if parts else ""
            if dom in ("AF_UNIX", "AF_LOCAL", "AF_INET", "AF_NETLINK", "AF_PACKET"):
                return "present"
            if dom.startswith("AF_"):
                return "absent"
            return "unknown"

        if kind == "netlink":
            parts = key.split(":")
            fam = parts[0] if parts else ""
            mtype = parts[1] if len(parts) > 1 else ""
            if fam and fam not in self.consts:
                return "absent"
            if mtype and mtype != "*" and mtype not in self.consts:
                return "absent"
            return "present" if (fam in self.consts or mtype in self.consts) else "unknown"

        if kind in ("proc", "sys", "dev"):
            comps = [
                c
                for c in key.split("/")[2:]
                if c and c not in ("<pid>", "<n>", "self", "thread-self") and not c.isdigit()
            ]
            if not comps:
                return "present"
            last = comps[-1]
            if last in self.literals or key in self.literals or key[1:] in self.literals:
                return "present"
            return "absent"

        return "unknown"


def parse_trace(trace_path: Path) -> tuple[dict[tuple[str, str], int], set[str]]:
    """Extract (kind, key) -> count demands and Linux ENOENT pseudo-fs paths."""
    demands: dict[tuple[str, str], int] = collections.Counter()
    enoent_paths: set[str] = set()
    ok_paths: set[str] = set()

    for sc, argstr, ret, tail in reconstruct_lines(trace_path):
        args = split_top_args(argstr)
        is_enoent = ret == "-1" and "ENOENT" in tail
        is_ok = ret not in ("-1", "?")

        # 1. Syscall (plus notable flag bits for key multiplexed calls)
        demands[("syscall", sc)] += 1

        # 2. Pseudo-fs paths (/proc, /sys, /dev)
        for pm in QUOTED_PATH_RE.finditer(argstr):
            norm = normalize_pseudo_path(pm.group(1))
            top = norm.split("/")[1]
            if top in ("proc", "sys", "dev"):
                demands[(top, norm)] += 1
                if is_enoent:
                    enoent_paths.add(norm)
                elif is_ok:
                    ok_paths.add(norm)

        # 3. ioctl
        if sc == "ioctl" and len(args) >= 2:
            req = args[1].split()[0]
            demands[("ioctl", req)] += 1

        # 4. socket / socketpair
        elif sc in ("socket", "socketpair") and len(args) >= 3:
            dom = args[0]
            stype = args[1]
            proto = args[2]
            demands[("socket", f"{dom}:{stype}:{proto}")] += 1
            if dom == "AF_NETLINK":
                demands[("netlink", f"{proto}:*")] += 1

        # 5. setsockopt / getsockopt
        elif sc in ("setsockopt", "getsockopt") and len(args) >= 3:
            direction = "set" if sc == "setsockopt" else "get"
            demands[("sockopt", f"{direction}:{args[1]}:{args[2]}")] += 1

        # 6. netlink message types in sendto/sendmsg
        elif sc in ("sendto", "sendmsg"):
            for nm in NLMSG_TYPE_RE.finditer(argstr):
                mtype = nm.group(1)
                if mtype == "0":
                    continue
                if mtype.startswith("RTM_"):
                    demands[("netlink", f"NETLINK_ROUTE:{mtype}")] += 1
                else:
                    demands[("netlink", f"*:{mtype}")] += 1

        # 7. mount
        elif sc == "mount" and len(args) >= 4:
            fstype = args[2].strip('"')
            if fstype == "NULL":
                fstype = "none"
            flags = args[3]
            demands[("mount", f"{fstype}:{flags}")] += 1

        # 8. prctl / fcntl / madvise
        elif sc == "prctl" and len(args) >= 1:
            demands[("prctl", args[0])] += 1
        elif sc == "fcntl" and len(args) >= 2:
            demands[("fcntl", args[1])] += 1
        elif sc == "madvise" and len(args) >= 3:
            demands[("madvise", args[2])] += 1

    return demands, enoent_paths - ok_paths


def main(argv: list[str] | None = None) -> int:
    default_hk = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Reduce a Linux strace log into a classified hk demand manifest."
    )
    parser.add_argument("strace_log", type=Path, help="Input strace log from reference Linux")
    parser.add_argument(
        "--arch",
        default="x86_64",
        choices=("x86_64", "aarch64"),
        help="Target architecture for syscall table lookup (default: x86_64)",
    )
    parser.add_argument("--hk", type=Path, default=default_hk, help="Path to hk repo root")
    parser.add_argument("--out", type=Path, required=True, help="Output manifest path")
    parser.add_argument(
        "--linux-enoent",
        type=Path,
        default=None,
        help="Optional output file listing /proc,/sys,/dev paths Linux answered ENOENT",
    )
    args = parser.parse_args(argv)

    if not args.strace_log.is_file():
        print(f"error: strace log not found: {args.strace_log}", file=sys.stderr)
        return 2

    demands, linux_enoent = parse_trace(args.strace_log)
    index = HkIndex(args.hk.resolve(), args.arch)

    counts = collections.Counter()
    lines: list[str] = []
    for (kind, key), hits in sorted(demands.items()):
        status = index.classify(kind, key)
        counts[status] += 1
        lines.append(f"{status:7s} {kind:8s} {hits:6d}  {key}\n")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(
            f"# hk Debian demand manifest ({args.arch})\n"
            f"# total={len(lines)} present={counts['present']} "
            f"absent={counts['absent']} unknown={counts['unknown']}\n"
        )
        fh.writelines(lines)

    if args.linux_enoent is not None:
        args.linux_enoent.parent.mkdir(parents=True, exist_ok=True)
        with open(args.linux_enoent, "w", encoding="utf-8") as fh:
            for p in sorted(linux_enoent):
                fh.write(f"{p}\n")

    print(
        f"debian-manifest ({args.arch}): total={len(lines)} "
        f"present={counts['present']} absent={counts['absent']} "
        f"unknown={counts['unknown']} -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
