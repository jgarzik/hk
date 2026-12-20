"""Validate an hk QEMU serial log, including output after init finished."""
import argparse
import sys
from pathlib import Path


def failure(arch, log):
    # An inode left past unmount is a kernel warning even without a panic.
    errors = (b"FAIL", b"KERNEL PANIC", b"Busy inodes after unmount")
    bad = [line for line in log.splitlines() if any(e in line for e in errors)]
    if bad:
        return b"\n".join(bad).decode(errors="replace")
    _, complete, tail = log.partition(b"BOOT_COMPLETE")
    if not complete:
        return "boot_tester did not finish"
    if b"Powering off" in tail or (arch == "aarch64" and b"System shutdown via PSCI" in tail):
        return None
    return "missing shutdown after BOOT_COMPLETE"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=["x86_64", "aarch64"])
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    try:
        reason = failure(args.arch, args.log.read_bytes())
    except OSError as error:
        sys.exit(str(error))
    if reason:
        sys.exit(f"Boot test FAILED ({args.log}): {reason}")
    print("Boot test PASSED")
