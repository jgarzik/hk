#!/usr/bin/env python3
"""Boot the Dell diagnostic image given (`make check-dell`: built with
hk.diag=test) under UEFI in QEMU, on a machine shaped like an OptiPlex
3020, twice at once:

- the hardware inventory is complete and no disk is written;
- without ACPI tables the kernel panics before any real console exists, and
  the panic is readable on the framebuffer (`earlycon=efifb`)."""

import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from stop_signals import exit_on_signals

ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = Path(os.environ.get("QEMU_LOG_DIR", str(ROOT / "target" / "qemu"))) / "dell"
OVMF = Path(os.environ.get("OVMF_DIR", "/usr/share/OVMF"))
ISO = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "target" / "dell-test.iso")
TIMEOUT_S = 180


def qemu(name: str, tmp: Path, *extra: str) -> subprocess.Popen:
    """The machine: q35, 2 CPUs, 3400 MB, GOP framebuffer, its monitor on a socket"""
    shutil.copy(OVMF / "OVMF_VARS_4M.fd", tmp / f"{name}.vars")
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK) and not os.environ.get("NO_KVM")
    return subprocess.Popen(
        [
            "qemu-system-x86_64",
            "-machine", "q35",
            *(["-enable-kvm", "-cpu", "host"] if kvm else ["-cpu", "max"]),
            "-m", "3400M", "-smp", "2",
            "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={OVMF}/OVMF_CODE_4M.fd",
            "-drive", f"if=pflash,unit=1,format=raw,file={tmp}/{name}.vars",
            "-cdrom", str(ISO), "-boot", "d",
            "-vga", "std", "-display", "none", "-no-reboot",
            "-serial", f"file:{LOG_DIR}/{name}.log",
            "-monitor", f"unix:{tmp}/{name}.sock,server,nowait",
            *extra,
        ],
        stdout=subprocess.DEVNULL,
    )


def stop(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.kill()
    proc.wait()


def check_inventory(tmp: Path) -> list[str]:
    # The image's command line (delay_use) has the USB disk's own scan come
    # long after its driver, as if it were slow to spin up
    disk, usb = tmp / "disk.img", tmp / "usb.img"
    disk.write_bytes(os.urandom(1 << 20) * 8)
    usb.write_bytes(os.urandom(1 << 20) * 4)
    before = [hashlib.sha256(d.read_bytes()).digest() for d in (disk, usb)]
    proc = qemu(
        "inventory", tmp,
        "-drive", f"id=d0,if=none,format=raw,file={disk}", "-device", "ide-hd,drive=d0,bus=ide.0",
        "-device", "qemu-xhci,id=xhci", "-device", "usb-kbd,bus=xhci.0",
        "-drive", f"id=u0,if=none,format=raw,file={usb}", "-device", "usb-storage,drive=u0,bus=xhci.0",
        "-netdev", "user,id=n0,ipv6=off", "-device", "e1000e,netdev=n0",
    )
    try:
        proc.wait(TIMEOUT_S)
    except subprocess.TimeoutExpired:
        pass
    finally:
        stop(proc)
    log = (LOG_DIR / "inventory.log").read_text(errors="replace").replace("\r", "")
    want = {
        "the report's end": r"^DIAG: done$",
        "both CPUs": r"^CPUs: 2 of ",
        "AHCI bound": r" 8086:2922 irq \d+ ahci$",
        "xHCI bound": r" 1b36:000d irq \d+ xhci_hcd$",
        "NIC bound": r" 8086:10d3 irq \d+ e1000e$",
        "the disk, read-only": r"^sd[ab] 16384 READ-ONLY ",
        "the USB disk, read-only": r"^sd[ab] 8192 READ-ONLY ",
        "the USB keyboard": r" 0627:0001 class ",
        "a DHCP lease": r"\binet 10\.0\.2\.15/",
    }
    errors = [f"inventory: no {what}" for what, re_ in want.items() if not re.search(re_, log, re.M)]
    if "KERNEL PANIC" in log:
        errors.append("inventory: kernel panic")
    if "not bound" in log:
        errors.append("inventory: a device with a matching module has no driver")
    if [hashlib.sha256(d.read_bytes()).digest() for d in (disk, usb)] != before:
        errors.append("inventory: a disk was written")
    return errors


def kernel_font() -> dict[bytes, str]:
    """Glyph bitmap -> printable character, from the kernel's 8x16 font"""
    src = (ROOT / "kernel/gfx/font.rs").read_text()
    body = src[src.index("FONT_8X16_DATA: [u8; 4096] = [") :]
    body = re.sub(r"//.*", "", body[body.index("= [") : body.index("];")])
    data = bytes(int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{2})", body))
    return {data[c * 16 : c * 16 + 16]: chr(c) for c in range(0x7E, 0x1F, -1)}


def screen_text(ppm: bytes, font: dict[bytes, str]) -> str:
    """The text on a screendump drawn in `font` from the top left corner"""
    m = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", ppm)
    if not m:
        return ""
    w, h, px = int(m[1]), int(m[2]), ppm[m.end() :]
    if len(px) < w * h * 3:
        return ""  # still being written
    lit = bytes(1 if px[i] > 64 else 0 for i in range(0, w * h * 3, 3))
    lines = []
    for y in range(0, h - 15, 16):
        line = ""
        for x in range(0, w - 7, 8):
            rows = (lit[(y + r) * w + x : (y + r) * w + x + 8] for r in range(16))
            line += font.get(bytes(sum(b << (7 - i) for i, b in enumerate(r)) for r in rows), "?")
        lines.append(line.rstrip())
    return "\n".join(lines)


def check_early_panic(tmp: Path) -> list[str]:
    font = kernel_font()
    want = "no usable ACPI tables"
    dump = tmp / "screen.ppm"
    text = ""
    proc = qemu("early-panic", tmp, "-machine", "acpi=off")
    try:
        deadline = time.monotonic() + TIMEOUT_S
        while want not in text and time.monotonic() < deadline and proc.poll() is None:
            time.sleep(1)
            try:
                with socket.socket(socket.AF_UNIX) as s:
                    s.settimeout(5)
                    s.connect(f"{tmp}/early-panic.sock")
                    s.recv(4096)
                    s.sendall(f"screendump {dump}\n".encode())
                    time.sleep(0.3)
                text = screen_text(dump.read_bytes(), font)
            except OSError:
                continue
    finally:
        stop(proc)
    (LOG_DIR / "early-panic.screen.txt").write_text(text + "\n")
    return [] if want in text else [f"early panic: {want!r} is not on the screen"]


def main() -> int:
    for need in (ISO, OVMF / "OVMF_CODE_4M.fd"):
        if not need.exists():
            print(f"check-dell: missing {need}", file=sys.stderr)
            return 1
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="hk-dell-") as d, ThreadPoolExecutor() as pool:
        runs = [pool.submit(f, Path(d)) for f in (check_inventory, check_early_panic)]
        errors = [e for r in runs for e in r.result()]
    for e in errors:
        print(f"check-dell: {e}")
    print(f"Dell image check {'FAILED' if errors else 'PASSED'} (logs: {LOG_DIR})")
    return 1 if errors else 0


if __name__ == "__main__":
    exit_on_signals()
    sys.exit(main())
