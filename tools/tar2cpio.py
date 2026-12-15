#!/usr/bin/env python3
"""Convert a POSIX/GNU tar archive into an uncompressed SVR4 newc cpio archive.

Used by tools/debian-root.sh to turn rootless `mmdebstrap --mode=unshare
--format=tar` output into an initramfs cpio without unpacking root-owned files
onto the host filesystem, preserving uid/gid, setuid/setgid modes, symlinks,
hardlinks, FIFOs, and device nodes for both Linux init/initramfs.c and hk's
fs/ramfs/cpio.rs.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import stat
import sys
import tarfile

CPIO_MAGIC = b"070701"
COPY_CHUNK = 1024 * 1024


def normalize_name(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    name = name.lstrip("/")
    while name.endswith("/"):
        name = name[:-1]
    return name


def write_padded(out, data: bytes) -> None:
    out.write(data)
    rem = len(data) & 3
    if rem:
        out.write(b"\0" * (4 - rem))


def write_header(
    out,
    *,
    ino: int,
    mode: int,
    uid: int,
    gid: int,
    nlink: int,
    mtime: int,
    filesize: int,
    rdevmajor: int = 0,
    rdevminor: int = 0,
    name: bytes,
) -> None:
    namesize = len(name) + 1
    hdr = (
        f"070701"
        f"{ino & 0xffffffff:08x}"
        f"{mode & 0xffffffff:08x}"
        f"{uid & 0xffffffff:08x}"
        f"{gid & 0xffffffff:08x}"
        f"{nlink & 0xffffffff:08x}"
        f"{mtime & 0xffffffff:08x}"
        f"{filesize & 0xffffffff:08x}"
        f"{0:08x}"  # devmajor
        f"{1:08x}"  # devminor
        f"{rdevmajor & 0xffffffff:08x}"
        f"{rdevminor & 0xffffffff:08x}"
        f"{namesize & 0xffffffff:08x}"
        f"{0:08x}"  # check
    ).encode("ascii")
    out.write(hdr)
    out.write(name)
    out.write(b"\0")
    total = len(hdr) + namesize
    rem = total & 3
    if rem:
        out.write(b"\0" * (4 - rem))


def convert(tar_path: Path, cpio_path: Path) -> int:
    # Pass 1: count hardlink targets so the primary file and every LNKTYPE
    # entry share one synthetic (dev, ino) and nlink >= 2.
    link_counts: dict[str, int] = {}
    with tarfile.open(tar_path, "r:*") as tf:
        for m in tf:
            if m.islnk():
                target = normalize_name(m.linkname)
                if target:
                    link_counts[target] = link_counts.get(target, 1) + 1

    ino_for_target: dict[str, int] = {}
    mode_for_target: dict[str, int] = {}
    meta_for_target: dict[str, tuple[int, int, int]] = {}
    next_ino = 1
    entries = 0

    with tarfile.open(tar_path, "r:*") as tf, open(cpio_path, "wb") as out:
        for m in tf:
            name = normalize_name(m.name)
            if not name or name == ".":
                continue
            name_bytes = name.encode("utf-8", errors="surrogateescape")
            mtime = max(0, int(m.mtime))
            uid = max(0, int(m.uid))
            gid = max(0, int(m.gid))
            perm = m.mode & 0o7777

            if m.isdir():
                ino = next_ino
                next_ino += 1
                write_header(
                    out,
                    ino=ino,
                    mode=stat.S_IFDIR | perm,
                    uid=uid,
                    gid=gid,
                    nlink=2,
                    mtime=mtime,
                    filesize=0,
                    name=name_bytes,
                )
            elif m.isreg():
                ino = next_ino
                next_ino += 1
                nlink = link_counts.get(name, 1)
                mode = stat.S_IFREG | perm
                if nlink > 1:
                    ino_for_target[name] = ino
                    mode_for_target[name] = mode
                    meta_for_target[name] = (uid, gid, mtime)
                size = m.size
                write_header(
                    out,
                    ino=ino,
                    mode=mode,
                    uid=uid,
                    gid=gid,
                    nlink=nlink,
                    mtime=mtime,
                    filesize=size,
                    name=name_bytes,
                )
                src = tf.extractfile(m)
                written = 0
                if src is not None:
                    while True:
                        chunk = src.read(COPY_CHUNK)
                        if not chunk:
                            break
                        out.write(chunk)
                        written += len(chunk)
                if written != size:
                    raise RuntimeError(f"short read for {name}: {written} != {size}")
                rem = size & 3
                if rem:
                    out.write(b"\0" * (4 - rem))
            elif m.islnk():
                target = normalize_name(m.linkname)
                if target not in ino_for_target:
                    print(
                        f"tar2cpio: warning: hardlink target not seen yet: {name} -> {target}",
                        file=sys.stderr,
                    )
                    continue
                t_uid, t_gid, t_mtime = meta_for_target[target]
                write_header(
                    out,
                    ino=ino_for_target[target],
                    mode=mode_for_target[target],
                    uid=t_uid,
                    gid=t_gid,
                    nlink=link_counts[target],
                    mtime=t_mtime,
                    filesize=0,
                    name=name_bytes,
                )
            elif m.issym():
                ino = next_ino
                next_ino += 1
                body = m.linkname.encode("utf-8", errors="surrogateescape")
                write_header(
                    out,
                    ino=ino,
                    mode=stat.S_IFLNK | 0o777,
                    uid=uid,
                    gid=gid,
                    nlink=1,
                    mtime=mtime,
                    filesize=len(body),
                    name=name_bytes,
                )
                write_padded(out, body)
            elif m.ischr() or m.isblk():
                ino = next_ino
                next_ino += 1
                ftype = stat.S_IFCHR if m.ischr() else stat.S_IFBLK
                write_header(
                    out,
                    ino=ino,
                    mode=ftype | perm,
                    uid=uid,
                    gid=gid,
                    nlink=1,
                    mtime=mtime,
                    filesize=0,
                    rdevmajor=m.devmajor,
                    rdevminor=m.devminor,
                    name=name_bytes,
                )
            elif m.isfifo():
                ino = next_ino
                next_ino += 1
                write_header(
                    out,
                    ino=ino,
                    mode=stat.S_IFIFO | perm,
                    uid=uid,
                    gid=gid,
                    nlink=1,
                    mtime=mtime,
                    filesize=0,
                    name=name_bytes,
                )
            else:
                continue
            entries += 1

        # TRAILER!!! padded to 512-byte boundary (standard GNU cpio / initramfs)
        write_header(
            out,
            ino=0,
            mode=0,
            uid=0,
            gid=0,
            nlink=1,
            mtime=0,
            filesize=0,
            name=b"TRAILER!!!",
        )
        pos = out.tell()
        rem = pos % 512
        if rem:
            out.write(b"\0" * (512 - rem))

    return entries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert a tar archive to newc cpio.")
    parser.add_argument("tar", type=Path, help="Input tar archive")
    parser.add_argument("cpio", type=Path, help="Output uncompressed newc cpio archive")
    args = parser.parse_args(argv)
    if not args.tar.is_file():
        print(f"error: tar archive not found: {args.tar}", file=sys.stderr)
        return 2
    args.cpio.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.cpio.with_suffix(args.cpio.suffix + ".tmp")
    try:
        n = convert(args.tar, tmp)
        os.replace(tmp, args.cpio)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    print(f"tar2cpio: {n} entries -> {args.cpio} ({args.cpio.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
