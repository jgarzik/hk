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

from debian_shutdown import shutdown_seen

BEGIN = "=== HK_DEB_TEST_BEGIN ==="
END = "=== HK_DEB_TEST_END ==="

# Kernel printk lines (e.g., from `trace_event=compat tp_printk` or Linux
# kernel timestamps) can interleave on the serial console during guest output.
COMPAT_LINE_RE = re.compile(
    r"^(?:\[\s*\d+\.\d+\]\s*)?\S+-\d+\s+\[\d+\]\s+compat_[a-z]+:\s+"
)
# A Linux console message, up to and with its newline. It is printed at
# once, so it may land inside a line of the guest's that the tty is still
# sending (at power-off); cutting it out joins that line again.
KMSG_RE = re.compile(r"\[\s*\d+\.\d{6}\] [^\n]*\n")
STACK_DEPTH_RE = re.compile(r"^stack: tid \d+ used greatest stack depth:")
KSELFTEST_RE = re.compile(r"^(?:kselftest:|KSELFTEST:OK$)")
ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?=!]*[A-Za-z]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
SYSTEMD_PREFIX_RE = re.compile(
    r"(?:\[\s*\d+\.\d+\]\s+)?(?:hk-systemd-test|sh)\[\d+\]:\s+"
)

SYSTEMD_REQUIRED = [
    "SD_PID1=systemd",
    "SD_STATE=running",
    "SD_FAILED=none",
    "SD_UNIT_multi-user.target=active",
    "SD_UNIT_systemd-journald.service=active",
    "SD_UNIT_systemd-udevd.service=active",
    "SD_UNIT_dbus.service=active",
    "SD_UNIT_systemd-networkd.service=active",
    "SD_ESP_FS=vfat",
    "SD_ESP_SENTINEL=hk-esp-ok",
    "SD_SWAP=yes",
    "SD_AUTOMOUNT_UNIT=active",
    "SD_AUTOMOUNT_TRIGGERED=active:tmpfs",
    "SD_CGROUP_FS=cgroup2",
    "SD_CGROUP_PID1=0::/init.scope",
    "SD_NET_DHCP=yes",
    "SD_JOURNAL=ok",
    "SD_DBUS_SYSTEMCTL=ok",
    "HK_SYSTEMD_TEST_DONE",
]


def guest_text(log_path: Path) -> str:
    """The log without the kernel's messages from the block on (before it,
    the firmware's output ends in the middle of a line)."""
    text = log_path.read_bytes().decode(errors="replace").replace("\r", "")
    boot, mark, rest = text.partition(f"{BEGIN}\n")
    return boot + mark + KMSG_RE.sub("", rest)


def extract_block(log_path: Path, systemd: bool = False) -> list[str] | None:
    lines: list[str] = []
    inside = False
    found_end = False
    text = log_path.read_text(errors="replace") if systemd else guest_text(log_path)
    for line in text.replace("\r", "").split("\n"):
        tagged = False
        if systemd:
            line = ANSI_RE.sub("", line)
            m = SYSTEMD_PREFIX_RE.search(line)
            if m:
                line = line[m.end():]
                tagged = True
        if line == BEGIN:
            inside = True
            lines = []
            continue
        if line == END and inside:
            found_end = True
            break
        if inside:
            if systemd:
                if not line:
                    continue
                if tagged or line.startswith("SD_") or line == "HK_SYSTEMD_TEST_DONE":
                    lines.append(line)
                continue
            if (
                COMPAT_LINE_RE.match(line)
                or STACK_DEPTH_RE.match(line)
                or KSELFTEST_RE.match(line)
                or not line
            ):
                continue
            lines.append(line)
    return lines if found_end else None


def valid_systemd(path: Path, block: list[str]) -> bool:
    text = path.read_text(errors="replace")
    return (
        text.count(BEGIN) == text.count(END) == 1
        and block == SYSTEMD_REQUIRED
        and not any(bad in text for bad in (
            "KERNEL PANIC", "Kernel panic", "LOCKDEP:FAIL", "MMCHECK:FAIL",
            "MIGHT_ALLOC:FAIL", "MIGHT_SLEEP:FAIL", "HK_DEB_TEST_FAIL",
        ))
        and any(banner in text.split(END, 1)[1] for banner in (
            "All filesystems unmounted.",
            "Powering off.",
            "reboot: Power down",
            "System shutdown via PSCI",
        ))
    )


def failure_seen(text: str, guest: str) -> bool:
    """A failure marker in the raw log (the kernel's own messages too), or
    in the guest's lines, where a kernel message may have split it."""
    return any(bad in log for log in (text, guest) for bad in (
        "KERNEL PANIC", "Kernel panic", "LOCKDEP:FAIL", "MMCHECK:FAIL",
        "MIGHT_ALLOC:FAIL", "MIGHT_SLEEP:FAIL",
        "HK_DEB_TEST_FAIL", "=missing", "=fail",
    ))


def valid_full(path: Path, block: list[str], mode: str = "full") -> bool:
    text = path.read_text(errors="replace")
    guest = guest_text(path)
    required = ["file=payload-42", "mode=640", "links=ok", "wait=143", "permissions=ok"]
    if mode == "disk-rw":
        required += ["root_mount=ext4:rw", "ext4_rw=ok"]
    return (
        guest.count(BEGIN) == guest.count(END) == 1
        and block[:1] == [f"mode={mode}"]
        and block[-1:] == ["HK_DEB_TEST_OK"]
        and all(block.count(line) == 1 for line in required)
        and any(re.fullmatch(r"su=[1-9][0-9]*", line) for line in block)
        and any(re.fullmatch(r"hello=\S+", line) for line in block)
        and not failure_seen(text, guest)
        and shutdown_seen(guest.split(END)[1])
    )


def valid_disk_ro(path: Path, block: list[str]) -> bool:
    text = path.read_text(errors="replace")
    guest = guest_text(path)
    return (
        guest.count(BEGIN) == guest.count(END) == 1
        and block[:1] == ["mode=disk-ro"]
        and block[-1:] == ["HK_DEB_DISK_RO_OK"]
        and all(block.count(line) == 1 for line in (
            "root_mount=ext4:ro",
            "ro_write=erofs",
            "os=debian",
            "coreutils=install ok installed",
            "blkid_uuid=/dev/vda1",
            "blkid_partuuid=/dev/vda1",
        ))
        and not failure_seen(text, guest)
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Diff Debian guest test output (Linux vs hk).")
    parser.add_argument("linux_log", type=Path, help="Reference Linux serial log")
    parser.add_argument("hk_log", type=Path, nargs="?", help="hk serial log")
    parser.add_argument("--reference", action="store_true",
                        help="validate only the full Linux stress baseline")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--disk-ro", action="store_true")
    parser.add_argument("--disk-rw", action="store_true")
    parser.add_argument("--systemd", action="store_true")
    args = parser.parse_args(argv)

    if args.reference:
        if args.hk_log is not None:
            parser.error("--reference takes only the Linux serial log")
        block = extract_block(args.linux_log, systemd=args.systemd)
        ok = False
        if block is not None:
            if args.systemd:
                ok = valid_systemd(args.linux_log, block)
            elif args.disk_ro:
                ok = valid_disk_ro(args.linux_log, block)
            elif args.disk_rw:
                ok = valid_full(args.linux_log, block, mode="disk-rw")
            else:
                ok = valid_full(args.linux_log, block, mode="full")
        if not ok:
            print(f"debian-diff: FAIL: invalid reference {args.linux_log}", file=sys.stderr)
            return 1
        return 0
    if args.hk_log is None:
        parser.error("missing hk serial log")
    for p in (args.linux_log, args.hk_log):
        if not p.is_file():
            print(f"error: serial log not found: {p}", file=sys.stderr)
            return 2

    linux_out = extract_block(args.linux_log, systemd=args.systemd)
    if linux_out is None:
        print(f"debian-diff: FAIL: missing {BEGIN}..{END} in {args.linux_log}", file=sys.stderr)
        return 1

    hk_out = extract_block(args.hk_log, systemd=args.systemd)
    if hk_out is None:
        print(f"debian-diff: FAIL: missing {BEGIN}..{END} in {args.hk_log}", file=sys.stderr)
        return 1

    if args.systemd:
        for path, block in ((args.linux_log, linux_out), (args.hk_log, hk_out)):
            if not valid_systemd(path, block):
                print(f"debian-diff: FAIL: incomplete systemd verification or shutdown in {path}", file=sys.stderr)
                return 1
    elif args.full or args.disk_rw:
        mode = "disk-rw" if args.disk_rw else "full"
        for path, block in ((args.linux_log, linux_out), (args.hk_log, hk_out)):
            if not valid_full(path, block, mode=mode):
                print(f"debian-diff: FAIL: incomplete workload or shutdown in {path}", file=sys.stderr)
                return 1
    elif args.disk_ro:
        for path, block in ((args.linux_log, linux_out), (args.hk_log, hk_out)):
            if not valid_disk_ro(path, block):
                print(f"debian-diff: FAIL: incomplete disk-ro check in {path}", file=sys.stderr)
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
