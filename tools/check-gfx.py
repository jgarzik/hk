#!/usr/bin/env python3
"""Verify fbcon (1024x768 linear framebuffer) and vgacon (80x25 VGA text mode)
render real visible glyph pixels in QEMU via monitor screendump (PPM)."""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = Path(os.environ.get("QEMU_LOG_DIR", str(ROOT / "target" / "qemu")))


def parse_ppm(path: Path) -> tuple[int, int, int, int]:
    """Parse binary P6 PPM and return (width, height, non_black_pixels, distinct_colors)."""
    data = path.read_bytes()
    if not data.startswith(b"P6"):
        raise RuntimeError(f"{path}: not a P6 PPM file")
    idx = 2
    tokens: list[bytes] = []
    n = len(data)
    while len(tokens) < 3 and idx < n:
        while idx < n and data[idx] in b" \t\r\n":
            idx += 1
        if idx < n and data[idx] == ord("#"):
            while idx < n and data[idx] != ord("\n"):
                idx += 1
            continue
        start = idx
        while idx < n and data[idx] not in b" \t\r\n":
            idx += 1
        tokens.append(data[start:idx])
    if len(tokens) != 3:
        raise RuntimeError(f"{path}: truncated PPM header")
    width, height, maxval = int(tokens[0]), int(tokens[1]), int(tokens[2])
    if maxval != 255:
        raise RuntimeError(f"{path}: unexpected maxval {maxval}")
    # Skip single whitespace byte after maxval
    idx += 1
    pixels = data[idx:]
    expected = width * height * 3
    if len(pixels) < expected:
        raise RuntimeError(f"{path}: short pixel payload ({len(pixels)} < {expected})")
    non_black = 0
    colors: set[tuple[int, int, int]] = set()
    for off in range(0, expected, 3):
        r, g, b = pixels[off], pixels[off + 1], pixels[off + 2]
        if r or g or b:
            non_black += 1
        if len(colors) < 64:
            colors.add((r, g, b))
    return width, height, non_black, len(colors)


def send_monitor_cmd(sock_path: Path, cmd: str) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(str(sock_path))
        try:
            s.recv(4096)
        except TimeoutError:
            pass
        s.sendall((cmd + "\n").encode("ascii"))
        time.sleep(0.3)
        try:
            s.recv(4096)
        except TimeoutError:
            pass


def run_case(
    name: str,
    iso_path: Path,
    expect_serial: list[str],
    forbid_serial: list[str],
    min_width: int,
    min_height: int,
    max_width: int = 8192,
    max_height: int = 8192,
    timeout_s: float = 60.0,
) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    serial_log = LOG_DIR / f"gfx_{name}.serial.log"
    ppm_path = LOG_DIR / f"gfx_{name}.ppm"
    if serial_log.exists():
        serial_log.unlink()
    if ppm_path.exists():
        ppm_path.unlink()

    with tempfile.TemporaryDirectory(prefix=f"hk-gfx-{name}-") as tmpdir:
        mon_sock = Path(tmpdir) / "monitor.sock"
        accel = ["-enable-kvm", "-cpu", "host"] if (
            os.path.exists("/dev/kvm")
            and os.access("/dev/kvm", os.R_OK | os.W_OK)
            and not os.environ.get("NO_KVM")
        ) else ["-cpu", "max"]
        cmd = [
            "qemu-system-x86_64",
            "-m", "512M",
            "-smp", "2",
            *accel,
            "-cdrom", str(iso_path),
            "-boot", "d",
            "-vga", "std",
            "-display", "none",
            "-serial", f"file:{serial_log}",
            "-monitor", f"unix:{mon_sock},server,nowait",
            "-no-reboot",
        ]
        proc = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            deadline = time.monotonic() + timeout_s
            matched = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                if serial_log.exists():
                    text = serial_log.read_text(errors="replace")
                    if "KERNEL PANIC" in text or "MIGHT_ALLOC:FAIL" in text or "LOCKDEP:FAIL" in text:
                        raise RuntimeError(f"{name}: kernel error in serial log:\n{text}")
                    if all(tok in text for tok in expect_serial):
                        for bad in forbid_serial:
                            if bad in text:
                                raise RuntimeError(
                                    f"{name}: forbidden token {bad!r} appeared in serial log:\n{text}"
                                )
                        matched = True
                        break
                time.sleep(0.1)

            if not matched:
                text = serial_log.read_text(errors="replace") if serial_log.exists() else ""
                raise RuntimeError(
                    f"{name}: timed out waiting for {expect_serial}; serial log:\n{text}"
                )

            # Give the framebuffer/VGA renderer a moment to finish flushing text.
            time.sleep(0.5)
            send_monitor_cmd(mon_sock, f"screendump {ppm_path}")

            # Wait briefly for screendump file to land.
            for _ in range(20):
                if ppm_path.exists() and ppm_path.stat().st_size > 100:
                    break
                time.sleep(0.1)

            if not ppm_path.exists():
                raise RuntimeError(f"{name}: QEMU did not produce screendump {ppm_path}")

            w, h, non_black, ncolors = parse_ppm(ppm_path)
            print(
                f"check-gfx [{name}]: screendump {w}x{h}, "
                f"non_black_pixels={non_black}, colors={ncolors}"
            )
            if w < min_width or h < min_height or w > max_width or h > max_height:
                raise RuntimeError(
                    f"{name}: unexpected screen geometry {w}x{h} "
                    f"(expected {min_width}..{max_width} x {min_height}..{max_height})"
                )
            if non_black < 500:
                raise RuntimeError(
                    f"{name}: screen appears blank (only {non_black} non-black pixels)"
                )
        finally:
            try:
                if proc.poll() is None and mon_sock.exists():
                    send_monitor_cmd(mon_sock, "quit")
            except OSError:
                pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


def build_vgacon_iso(dest_iso: Path) -> None:
    iso_tree = ROOT / "target" / "iso"
    if not (iso_tree / "boot" / "kernel").exists():
        raise RuntimeError("target/iso not populated; run 'make iso MACHINE=qemu-gfx' first")
    with tempfile.TemporaryDirectory(prefix="hk-vgacon-iso-") as tmpdir:
        stage = Path(tmpdir) / "iso"
        shutil.copytree(iso_tree, stage)
        grub_cfg = stage / "boot" / "grub" / "grub.cfg"
        grub_cfg.write_text(
            "set timeout=0\n"
            "set default=0\n"
            "insmod multiboot2\n"
            'menuentry "hk vgacon" {\n'
            "    terminal_output console\n"
            "    multiboot2 /boot/kernel console=tty0 console=ttyS0 root=/dev/ram0\n"
            "    module2 /boot/initramfs.cpio initramfs\n"
            "    set gfxpayload=text\n"
            "    boot\n"
            "}\n"
        )
        subprocess.run(
            ["grub-mkrescue", "-o", str(dest_iso), str(stage)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def main() -> int:
    gfx_iso = ROOT / "target" / "qemu-gfx.iso"
    if not gfx_iso.exists():
        print(f"Missing {gfx_iso}; run 'make iso MACHINE=qemu-gfx' first", file=sys.stderr)
        return 1

    run_case(
        name="fbcon",
        iso_path=gfx_iso,
        expect_serial=["fbcon:", "KERNEL_READY"],
        forbid_serial=[],
        min_width=800,
        min_height=600,
    )

    vga_iso = LOG_DIR / "vgacon-test.iso"
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    build_vgacon_iso(vga_iso)
    try:
        run_case(
            name="vgacon",
            iso_path=vga_iso,
            expect_serial=["KERNEL_READY"],
            forbid_serial=["fbcon:", "FB: "],
            min_width=640,
            min_height=400,
            max_width=720,
            max_height=480,
        )
    finally:
        if vga_iso.exists():
            vga_iso.unlink()

    print("check-gfx: PASSED (fbcon + vgacon)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
