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

from stop_signals import exit_on_signals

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
    send_monitor_cmds(sock_path, [cmd], delay_s=0.3)


def send_monitor_cmds(sock_path: Path, cmds: list[str], delay_s: float = 0.15) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(str(sock_path))
        try:
            s.recv(4096)
        except TimeoutError:
            pass
        for cmd in cmds:
            s.sendall((cmd + "\n").encode("ascii"))
            time.sleep(delay_s)
            try:
                s.recv(4096)
            except TimeoutError:
                pass


def build_cpio_newc_file(name: str, data: bytes, mode: int = 0o100755) -> bytes:
    """Build a minimal SVR4 newc cpio archive containing one regular file."""
    def entry(fname: bytes, payload: bytes, fmode: int) -> bytes:
        namesize = len(fname) + 1
        hdr = (
            f"070701"
            f"{0:08x}{fmode:08x}{0:08x}{0:08x}"
            f"{1:08x}{0:08x}{len(payload):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{namesize:08x}{0:08x}"
        ).encode("ascii")
        out = hdr + fname + b"\x00"
        out += b"\x00" * ((4 - (len(out) % 4)) % 4)
        out += payload
        out += b"\x00" * ((4 - (len(out) % 4)) % 4)
        return out

    return entry(name.encode("ascii"), data, mode) + entry(b"TRAILER!!!", b"", 0)


def build_sendkey_iso(dest_iso: Path, mod_cmds: str) -> None:
    """Build an ISO with a tiny rdinit script that loads keyboard module(s),
    signals SENDKEY_READY on ttyS0, reads one line from /dev/tty1, and echoes
    SENDKEY_GOT:<line> back to ttyS0."""
    iso_tree = ROOT / "target" / "iso"
    if not (iso_tree / "boot" / "kernel").exists():
        raise RuntimeError("target/iso not populated; run 'make iso MACHINE=qemu-gfx' first")
    script = (
        "#!/bin/sh\n"
        "/bin/mkdir -p /dev /proc /sys\n"
        "/sbin/mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n"
        "/sbin/mount -t proc proc /proc 2>/dev/null || true\n"
        "/sbin/mount -t sysfs sysfs /sys 2>/dev/null || true\n"
        f"{mod_cmds}\n"
        "i=0\n"
        "while [ ! -e /dev/input/event0 ] && [ $i -lt 50 ]; do\n"
        "    /bin/sleep 1\n"
        "    i=$((i + 1))\n"
        "done\n"
        "if [ ! -e /dev/input/event0 ]; then\n"
        "    /bin/echo 'SENDKEY_FAIL:no_input_event0' > /dev/ttyS0\n"
        "    /bin/sleep 5\n"
        "    exit 1\n"
        "fi\n"
        "devname=$(/bin/cat /sys/class/input/input0/name 2>/dev/null || /bin/echo unknown)\n"
        "/bin/echo \"SENDKEY_DEV:$devname\" > /dev/ttyS0\n"
        "/bin/echo 'SENDKEY_READY' > /dev/ttyS0\n"
        "IFS= read -r line < /dev/tty1\n"
        "/bin/echo \"SENDKEY_GOT:$line\" > /dev/ttyS0\n"
        "/bin/sleep 10\n"
    ).encode("ascii")
    extra_cpio = build_cpio_newc_file("sendkey-init", script, 0o100755)
    with tempfile.TemporaryDirectory(prefix="hk-sendkey-iso-") as tmpdir:
        stage = Path(tmpdir) / "iso"
        shutil.copytree(iso_tree, stage)
        initramfs = stage / "boot" / "initramfs.cpio"
        with initramfs.open("ab") as f:
            f.write(extra_cpio)
        grub_cfg = stage / "boot" / "grub" / "grub.cfg"
        grub_cfg.write_text(
            "set timeout=0\n"
            "set default=0\n"
            "insmod multiboot2\n"
            'menuentry "hk sendkey" {\n'
            "    terminal_output console\n"
            "    multiboot2 /boot/kernel console=ttyS0 console=tty0 root=/dev/ram0 rdinit=/sendkey-init\n"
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


def run_sendkey_case(
    name: str,
    mod_cmds: str,
    extra_qemu_args: list[str],
    keys: list[str],
    expect_text: str,
    timeout_s: float = 45.0,
) -> None:
    """Boot a minimal ISO, inject hardware keystrokes via QEMU monitor sendkey,
    and verify the decoded text arrives on /dev/tty1."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    serial_log = LOG_DIR / f"gfx_sendkey_{name}.serial.log"
    iso_path = LOG_DIR / f"sendkey-{name}.iso"
    if serial_log.exists():
        serial_log.unlink()
    build_sendkey_iso(iso_path, mod_cmds)

    try:
        with tempfile.TemporaryDirectory(prefix=f"hk-sendkey-{name}-") as tmpdir:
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
                *extra_qemu_args,
            ]
            proc = subprocess.Popen(
                cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            try:
                deadline = time.monotonic() + timeout_s
                ready = False
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        break
                    if serial_log.exists():
                        text = serial_log.read_text(errors="replace")
                        if "KERNEL PANIC" in text or "SENDKEY_FAIL:" in text:
                            raise RuntimeError(f"sendkey[{name}]: guest failed:\n{text}")
                        if "SENDKEY_READY" in text:
                            ready = True
                            break
                    time.sleep(0.1)
                if not ready:
                    text = serial_log.read_text(errors="replace") if serial_log.exists() else ""
                    raise RuntimeError(f"sendkey[{name}]: timed out waiting for SENDKEY_READY:\n{text}")

                # Allow shell `read < /dev/tty1` to open tty1 before injecting keys.
                time.sleep(0.3)
                send_monitor_cmds(mon_sock, [f"sendkey {k}" for k in keys], delay_s=0.18)

                want = f"SENDKEY_GOT:{expect_text}"
                got = False
                got_deadline = time.monotonic() + 15.0
                while time.monotonic() < got_deadline:
                    if proc.poll() is not None:
                        break
                    if serial_log.exists():
                        text = serial_log.read_text(errors="replace")
                        if "KERNEL PANIC" in text:
                            raise RuntimeError(f"sendkey[{name}]: kernel panic:\n{text}")
                        if want in text:
                            got = True
                            break
                    time.sleep(0.1)
                if not got:
                    text = serial_log.read_text(errors="replace") if serial_log.exists() else ""
                    raise RuntimeError(f"sendkey[{name}]: expected {want!r} in serial log:\n{text}")
                dev_line = ""
                for ln in serial_log.read_text(errors="replace").splitlines():
                    if ln.startswith("SENDKEY_DEV:"):
                        dev_line = ln.split(":", 1)[1].strip()
                print(f"check-gfx [sendkey-{name}]: {dev_line!r} decoded {expect_text!r}")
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
    finally:
        if iso_path.exists():
            iso_path.unlink()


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


def build_vgpu_script(serial_dev: str) -> bytes:
    return (
        "#!/bin/sh\n"
        "/bin/mkdir -p /dev /proc /sys\n"
        "/sbin/mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n"
        "/sbin/mount -t proc proc /proc 2>/dev/null || true\n"
        "/sbin/mount -t sysfs sysfs /sys 2>/dev/null || true\n"
        "/sbin/modprobe virtio_pci\n"
        "/sbin/modprobe virtio_gpu\n"
        "/bin/echo 'Hello from hk virtio-gpu 2D fbcon!' > /dev/tty1\n"
        "/bin/echo 'VirtIO GPU 1280x800 XRGB8888 scanout OK' > /dev/tty1\n"
        f"/bin/echo 'VGPU_READY' > {serial_dev}\n"
        "/bin/sleep 15\n"
    ).encode("ascii")


def run_virtio_gpu_case(arch: str, timeout_s: float = 60.0) -> None:
    """Verify virtio_gpu.ko 2D scanout renders visible fbcon glyph pixels on
    x86_64 or aarch64 via QEMU monitor screendump (PPM)."""
    name = f"virtio-gpu-{arch}"
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    serial_log = LOG_DIR / f"gfx_{name}.serial.log"
    ppm_path = LOG_DIR / f"gfx_{name}.ppm"
    if serial_log.exists():
        serial_log.unlink()
    if ppm_path.exists():
        ppm_path.unlink()

    with tempfile.TemporaryDirectory(prefix=f"hk-gfx-{name}-") as tmpdir:
        tmp = Path(tmpdir)
        mon_sock = tmp / "monitor.sock"

        if arch == "x86_64":
            iso_tree = ROOT / "target" / "iso"
            if not (iso_tree / "boot" / "kernel").exists():
                raise RuntimeError("target/iso not populated; run 'make iso MACHINE=qemu-gfx' first")
            stage = tmp / "iso"
            shutil.copytree(iso_tree, stage)
            with (stage / "boot" / "initramfs.cpio").open("ab") as f:
                f.write(build_cpio_newc_file("vgpu-init", build_vgpu_script("/dev/ttyS0"), 0o100755))
            (stage / "boot" / "grub" / "grub.cfg").write_text(
                "set timeout=0\n"
                "set default=0\n"
                "insmod multiboot2\n"
                'menuentry "hk virtio-gpu" {\n'
                "    terminal_output console\n"
                "    multiboot2 /boot/kernel console=ttyS0 console=tty0 root=/dev/ram0 rdinit=/vgpu-init\n"
                "    module2 /boot/initramfs.cpio initramfs\n"
                "    set gfxpayload=text\n"
                "    boot\n"
                "}\n"
            )
            iso_path = tmp / "vgpu-x86.iso"
            subprocess.run(
                ["grub-mkrescue", "-o", str(iso_path), str(stage)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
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
                "-vga", "none",
                "-device", "virtio-gpu-pci,disable-legacy=on",
                "-display", "none",
                "-serial", f"file:{serial_log}",
                "-monitor", f"unix:{mon_sock},server,nowait",
                "-no-reboot",
            ]
        else:
            kernel_img = ROOT / "target" / "aarch64-unknown-none-softfloat" / "release" / "Image"
            user_initrd = ROOT / "target" / "user" / "initramfs-aarch64.cpio"
            mods_initrd = ROOT / "target" / "modules" / "aarch64" / "modules.cpio"
            for req in (kernel_img, user_initrd, mods_initrd):
                if not req.exists():
                    raise RuntimeError(
                        f"Missing {req}; run 'make build-arm modules-arm user-arm' first"
                    )
            initrd_path = tmp / "vgpu-arm64.cpio"
            with initrd_path.open("wb") as out:
                out.write(user_initrd.read_bytes())
                out.write(mods_initrd.read_bytes())
                out.write(build_cpio_newc_file("vgpu-init", build_vgpu_script("/dev/ttyAMA0"), 0o100755))
            cmd = [
                "qemu-system-aarch64",
                "-machine", "virt,gic-version=3",
                "-cpu", "max",
                "-m", "512M",
                "-smp", "2",
                "-kernel", str(kernel_img),
                "-initrd", str(initrd_path),
                "-append", "console=ttyAMA0 console=tty0 root=/dev/ram0 rdinit=/vgpu-init",
                "-device", "virtio-gpu-pci,disable-legacy=on",
                "-display", "none",
                "-serial", f"file:{serial_log}",
                "-monitor", f"unix:{mon_sock},server,nowait",
                "-no-reboot",
            ]

        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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
                    if "fbcon: attached dynamic scanout" in text and "VGPU_READY" in text:
                        matched = True
                        break
                time.sleep(0.1)
            if not matched:
                text = serial_log.read_text(errors="replace") if serial_log.exists() else ""
                raise RuntimeError(f"{name}: timed out waiting for VGPU_READY:\n{text}")

            # Wait briefly for SYSTEM_WQ flush work to complete host transfer.
            time.sleep(0.6)
            send_monitor_cmd(mon_sock, f"screendump {ppm_path}")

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
            if w < 640 or h < 480:
                raise RuntimeError(f"{name}: unexpected screen geometry {w}x{h}")
            if non_black < 500 or ncolors < 2:
                raise RuntimeError(
                    f"{name}: screen appears blank (non_black={non_black}, colors={ncolors})"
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


def run_simpledrm_case(timeout_s: float = 60.0) -> None:
    """Verify simpledrm.ko modalias autoload (platform:simple-framebuffer),
    /dev/dri/card0 lifecycle (modprobe -> rmmod -> reload), and fbcon output on
    a 1024x768 firmware framebuffer."""
    name = "simpledrm"
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    serial_log = LOG_DIR / f"gfx_{name}.serial.log"
    ppm_path = LOG_DIR / f"gfx_{name}.ppm"
    if serial_log.exists():
        serial_log.unlink()
    if ppm_path.exists():
        ppm_path.unlink()

    iso_tree = ROOT / "target" / "iso"
    if not (iso_tree / "boot" / "kernel").exists():
        raise RuntimeError("target/iso not populated; run 'make iso MACHINE=qemu-gfx' first")

    script = (
        "#!/bin/sh\n"
        "/bin/mkdir -p /dev /proc /sys\n"
        "/sbin/mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n"
        "/sbin/mount -t proc proc /proc 2>/dev/null || true\n"
        "/sbin/mount -t sysfs sysfs /sys 2>/dev/null || true\n"
        "ma=$(/bin/cat /sys/bus/platform/devices/simple-framebuffer/modalias 2>/dev/null)\n"
        "if [ \"$ma\" != 'platform:simple-framebuffer' ]; then\n"
        "    /bin/echo \"SIMPLEDRM_FAIL:modalias=$ma\" > /dev/ttyS0\n"
        "    /bin/sleep 5\n"
        "    exit 1\n"
        "fi\n"
        "/sbin/modprobe \"$ma\"\n"
        "if [ ! -e /dev/dri/card0 ]; then\n"
        "    /bin/echo 'SIMPLEDRM_FAIL:no_card0_after_modprobe' > /dev/ttyS0\n"
        "    /bin/sleep 5\n"
        "    exit 1\n"
        "fi\n"
        "/sbin/rmmod simpledrm\n"
        "if [ -e /dev/dri/card0 ]; then\n"
        "    /bin/echo 'SIMPLEDRM_FAIL:card0_survived_rmmod' > /dev/ttyS0\n"
        "    /bin/sleep 5\n"
        "    exit 1\n"
        "fi\n"
        "/sbin/modprobe simpledrm\n"
        "if [ ! -e /dev/dri/card0 ]; then\n"
        "    /bin/echo 'SIMPLEDRM_FAIL:no_card0_after_reload' > /dev/ttyS0\n"
        "    /bin/sleep 5\n"
        "    exit 1\n"
        "fi\n"
        "/bin/echo 'Hello from hk simpledrm.ko + fbcon!' > /dev/tty1\n"
        "/bin/echo 'SIMPLEDRM_READY' > /dev/ttyS0\n"
        "/bin/sleep 15\n"
    ).encode("ascii")

    with tempfile.TemporaryDirectory(prefix="hk-gfx-simpledrm-") as tmpdir:
        tmp = Path(tmpdir)
        mon_sock = tmp / "monitor.sock"
        stage = tmp / "iso"
        shutil.copytree(iso_tree, stage)
        with (stage / "boot" / "initramfs.cpio").open("ab") as f:
            f.write(build_cpio_newc_file("simpledrm-init", script, 0o100755))
        (stage / "boot" / "grub" / "grub.cfg").write_text(
            "insmod all_video\n"
            "insmod font\n"
            "insmod gfxterm\n"
            "loadfont unicode\n"
            "set gfxmode=1024x768x32,auto\n"
            "set gfxpayload=keep\n"
            "terminal_output gfxterm\n"
            "set timeout=0\n"
            "set default=0\n"
            "insmod multiboot2\n"
            'menuentry "hk simpledrm" {\n'
            "    multiboot2 /boot/kernel console=ttyS0 console=tty0 root=/dev/ram0 rdinit=/simpledrm-init\n"
            "    module2 /boot/initramfs.cpio initramfs\n"
            "    boot\n"
            "}\n"
        )
        iso_path = tmp / "simpledrm-x86.iso"
        subprocess.run(
            ["grub-mkrescue", "-o", str(iso_path), str(stage)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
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
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + timeout_s
            matched = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                if serial_log.exists():
                    text = serial_log.read_text(errors="replace")
                    if (
                        "KERNEL PANIC" in text
                        or "MIGHT_ALLOC:FAIL" in text
                        or "LOCKDEP:FAIL" in text
                        or "SIMPLEDRM_FAIL:" in text
                    ):
                        raise RuntimeError(f"{name}: guest failed:\n{text}")
                    if "simpledrm: " in text and "SIMPLEDRM_READY" in text:
                        matched = True
                        break
                time.sleep(0.1)
            if not matched:
                text = serial_log.read_text(errors="replace") if serial_log.exists() else ""
                raise RuntimeError(f"{name}: timed out waiting for SIMPLEDRM_READY:\n{text}")

            time.sleep(0.5)
            send_monitor_cmd(mon_sock, f"screendump {ppm_path}")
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
            if w < 800 or h < 600:
                raise RuntimeError(f"{name}: unexpected screen geometry {w}x{h}")
            if non_black < 500 or ncolors < 2:
                raise RuntimeError(
                    f"{name}: screen appears blank (non_black={non_black}, colors={ncolors})"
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

    run_sendkey_case(
        name="atkbd",
        mod_cmds="/sbin/modprobe atkbd",
        extra_qemu_args=[],
        keys=["shift-h", "k", "ret"],
        expect_text="Hk",
    )
    run_sendkey_case(
        name="usbhid",
        mod_cmds="/sbin/modprobe xhci_hcd\n/sbin/modprobe usbhid",
        extra_qemu_args=["-device", "qemu-xhci,id=xhci", "-device", "usb-kbd,bus=xhci.0"],
        keys=["u", "s", "b", "ret"],
        expect_text="usb",
    )
    run_sendkey_case(
        name="virtio_input",
        mod_cmds="/sbin/modprobe virtio_pci\n/sbin/modprobe virtio_input",
        extra_qemu_args=["-device", "virtio-keyboard-pci,disable-legacy=on"],
        keys=["v", "i", "o", "ret"],
        expect_text="vio",
    )

    run_simpledrm_case()
    run_virtio_gpu_case("x86_64")
    run_virtio_gpu_case("aarch64")

    print(
        "check-gfx: PASSED (fbcon + vgacon + sendkey[atkbd,usbhid,virtio_input] "
        "+ simpledrm + virtio-gpu[x86_64,aarch64])"
    )
    return 0


if __name__ == "__main__":
    exit_on_signals()
    sys.exit(main())
