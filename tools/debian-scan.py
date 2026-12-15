#!/usr/bin/env python3
"""Static lookahead scanner for /proc, /sys, and /dev paths in a Debian rootfs.

Scans regular files in an unpacked Debian rootfs (skipping /share/) for
embedded /proc/*, /sys/*, and /dev/* path strings, attributes each hit to its
owning package, and compares the results against string literals found in the
hk kernel Rust source tree.

This is a static pre-check heuristic for lookahead planning (e.g., systemd or
new package sets). Runtime truth comes from the Phase 0 (P) strace demand
manifest and kernel compat miss ledger.
"""

from __future__ import annotations

import argparse
import collections
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

DEFAULT_LOOKAHEAD = frozenset(
    {
        "systemd",
        "libsystemd-shared",
        "udev",
        "libudev1",
        "dbus-daemon",
        "openssh-server",
    }
)

EXCLUDED_HK_DIRS = frozenset({".git", "target", "user", "tools"})
PATH_RE = re.compile(rb"/(?:proc|sys|dev)/[A-Za-z0-9_./%*-]{2,60}")
RUST_LIT_RE = re.compile(r'"([A-Za-z0-9_./-]+)"')


def load_owners_from_debs(debs_dir: Path) -> dict[str, str]:
    """Build a root-relative path -> package name map from .deb archives."""
    owners: dict[str, str] = {}
    for deb in sorted(debs_dir.glob("*.deb")):
        pkg = deb.stem.split("_", 1)[0]
        proc = subprocess.run(
            ["dpkg-deb", "-c", str(deb)],
            capture_output=True,
            text=True,
            check=True,
        )
        for line in proc.stdout.splitlines():
            parts = line.split(None, 5)
            if len(parts) < 6:
                continue
            raw_path = parts[5].split(" -> ", 1)[0].split(" link to ", 1)[0]
            rel = raw_path.lstrip(".")
            if rel and not rel.endswith("/"):
                owners[rel] = pkg
    return owners


def load_owners_from_dpkg_info(root: Path) -> dict[str, str]:
    """Build a root-relative path -> package name map from dpkg *.list files."""
    info_dir = root / "var" / "lib" / "dpkg" / "info"
    if not info_dir.is_dir():
        return {}
    owners: dict[str, str] = {}
    for list_file in sorted(info_dir.glob("*.list")):
        pkg = list_file.stem.split(":", 1)[0]
        try:
            text = list_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            rel = line.strip()
            if rel.startswith("/"):
                owners[rel] = pkg
    return owners


def scan_rootfs(root: Path, owners: dict[str, str]) -> dict[str, set[str]]:
    """Scan regular files under root (excluding /share/) for pseudo-fs paths."""
    hits: dict[str, set[str]] = collections.defaultdict(set)
    root_str = str(root)
    for dirpath, dirnames, filenames in os.walk(root_str, followlinks=False):
        # Skip share directories (docs, locales, manpages, terminfo).
        dirnames[:] = sorted(d for d in dirnames if d != "share")
        for fname in sorted(filenames):
            fpath = os.path.join(dirpath, fname)
            try:
                st = os.lstat(fpath)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            try:
                with open(fpath, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            rel = "/" + os.path.relpath(fpath, root_str).replace(os.sep, "/")
            pkg = owners.get(rel)
            if pkg is None and rel.startswith("/usr/"):
                # Debian usrmerge: files live under /usr/{bin,sbin,lib*} while
                # dpkg metadata may still record the pre-merge /bin, /sbin, /lib path.
                pkg = owners.get(rel[4:])
            pkg = pkg or "?"
            for match in set(PATH_RE.findall(data)):
                cleaned = match.decode("ascii", errors="ignore").rstrip("./")
                if cleaned:
                    hits[cleaned].add(pkg)
    return hits


def collect_hk_literals(hk_root: Path) -> set[str]:
    """Collect simple string literals from hk kernel Rust sources."""
    literals: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(str(hk_root), followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_HK_DIRS]
        for fname in filenames:
            if not fname.endswith(".rs"):
                continue
            fpath = os.path.join(dirpath, fname)
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            literals.update(RUST_LIT_RE.findall(text))
    return literals


def path_present(path: str, literals: set[str]) -> bool:
    """Heuristic check whether a pseudo-fs path's leaf or full string is in hk."""
    comps = [
        c
        for c in path.split("/")[2:]
        if c
        and "%" not in c
        and "*" not in c
        and not c.isdigit()
        and c not in ("self", "thread-self")
    ]
    if not comps:
        return True
    last = comps[-1]
    return last in literals or path in literals or path[1:] in literals


def parse_args(argv: list[str]) -> argparse.Namespace:
    default_hk = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description=(
            "Scan an unpacked Debian rootfs for /proc, /sys, and /dev path "
            "references and compare them against hk kernel string literals."
        )
    )
    parser.add_argument(
        "root",
        type=Path,
        help="Path to the unpacked Debian rootfs directory.",
    )
    parser.add_argument(
        "--hk",
        type=Path,
        default=default_hk,
        help=f"Path to the hk repository root (default: {default_hk}).",
    )
    parser.add_argument(
        "--debs",
        type=Path,
        default=None,
        help=(
            "Optional directory of .deb files for package attribution via "
            "dpkg-deb -c (default: use <root>/var/lib/dpkg/info/*.list)."
        ),
    )
    parser.add_argument(
        "--lookahead",
        default=",".join(sorted(DEFAULT_LOOKAHEAD)),
        help=(
            "Comma-separated package names classified as lookahead-only "
            "(default: %(default)s)."
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)

    root = args.root.resolve()
    hk_root = args.hk.resolve()
    if not root.is_dir():
        print(f"error: rootfs directory not found: {root}", file=sys.stderr)
        return 2
    if not hk_root.is_dir():
        print(f"error: hk directory not found: {hk_root}", file=sys.stderr)
        return 2

    if args.debs is not None:
        debs_dir = args.debs.resolve()
        if not debs_dir.is_dir():
            print(f"error: .deb directory not found: {debs_dir}", file=sys.stderr)
            return 2
        try:
            owners = load_owners_from_debs(debs_dir)
        except (FileNotFoundError, subprocess.CalledProcessError) as exc:
            print(f"error: failed to inspect .deb files in {debs_dir}: {exc}", file=sys.stderr)
            return 2
    else:
        owners = load_owners_from_dpkg_info(root)

    lookahead = frozenset(p.strip() for p in args.lookahead.split(",") if p.strip())
    hits = scan_rootfs(root, owners)
    literals = collect_hk_literals(hk_root)

    for want_lookahead, label in ((False, "SYSV"), (True, "LOOKAHEAD-only")):
        for top in ("proc", "sys", "dev"):
            prefix = f"/{top}/"
            missing: list[str] = []
            present = 0
            for path, pkgs in sorted(hits.items()):
                if not path.startswith(prefix):
                    continue
                only_lookahead = bool(pkgs) and pkgs <= lookahead
                if only_lookahead != want_lookahead:
                    continue
                if path_present(path, literals):
                    present += 1
                else:
                    pkg_str = ",".join(sorted(pkgs))[:60]
                    missing.append(f"{path} [{pkg_str}]")
            print(f"== {label} /{top}: present~{present} missing~{len(missing)}")
            for item in missing:
                print(f"   {item}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
