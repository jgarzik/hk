#!/usr/bin/env python3
"""Interactive Debian L7 (DEB_SYSTEMD) serial-getty login test for hk.

Boots the cached 768 MiB GPT Debian trixie systemd disk image on hk via the
standard initramfs + switch_root (`hk.deb=systemd-login`) with interactive
serial I/O (`-serial stdio`) and verifies:
  1. systemd boots to multi-user and spawns serial-getty on ttyS0 / ttyAMA0.
  2. Interactive serial login as root/root succeeds with working bash job
     control (no `no job control` / `initialize_job_control` errors).
  3. Inside the logged-in session, `systemctl is-system-running` reaches
     `running` and PID 1 is `systemd`.
  4. Interactive bash job control works under systemd's serial-getty
     (Ctrl-Z SIGTSTP -> Stopped -> bg -> kill %1 -> wait).
  5. Clean `systemctl poweroff` unmounts filesystems and exits QEMU with 0.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stop_signals import exit_on_signals

TOP = Path(__file__).resolve().parents[2]

ROOT_PARTUUID = "6b4d2e10-0000-4000-8000-000000005d03"

DISK_INIT_SH = r"""#!/bin/sh
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

ROOT=
ROOTFSTYPE=ext4
RO_RW=ro
for tok in $(cat /proc/cmdline); do
    case "$tok" in
        root=*) ROOT=${tok#root=} ;;
        rootfstype=*) ROOTFSTYPE=${tok#rootfstype=} ;;
        ro) RO_RW=ro ;;
        rw) RO_RW=rw ;;
    esac
done

for bus in pci virtio; do
    for ma in /sys/bus/"$bus"/devices/*/modalias; do
        [ -r "$ma" ] || continue
        modprobe -q -- "$(cat "$ma")" 2>/dev/null || true
    done
done

resolve_root() {
    case "$1" in
        /dev/*) [ -b "$1" ] && echo "$1" ;;
        UUID=*|PARTUUID=*)
            key=${1%%=*}
            val=$(printf '%s' "${1#*=}" | tr 'A-Z' 'a-z')
            /usr/sbin/blkid -c /dev/null -t "$key=$val" -o device 2>/dev/null | head -n 1
            ;;
    esac
}

DEV=
i=0
while [ $i -lt 50 ]; do
    DEV=$(resolve_root "$ROOT" || true)
    [ -n "$DEV" ] && [ -b "$DEV" ] && break
    sleep 1
    i=$((i + 1))
done
if [ -z "$DEV" ] || [ ! -b "$DEV" ]; then
    echo "initramfs: FAILED to resolve root=$ROOT" >&2
    exit 1
fi

mkdir -p /newroot
mount -t "$ROOTFSTYPE" -o "$RO_RW" "$DEV" /newroot

KREL=$(uname -r)
if [ -d "/lib/modules/$KREL" ] && [ -d /newroot/lib/modules ] && [ ! -d "/newroot/lib/modules/$KREL" ]; then
    mount -t tmpfs -o mode=0755 tmpfs /newroot/lib/modules
    cp -a "/lib/modules/$KREL" "/newroot/lib/modules/$KREL"
fi

mount -o move /dev /newroot/dev
umount /sys /proc
exec /sbin/switch_root /newroot /sbin/init
"""


def build_initramfs(arch: str, work: Path) -> Path:
    base_cpio = TOP / f"target/debian/debian-systemd-{arch}.cpio"
    initrd = work / "initrd"
    for d in ("proc", "sys", "dev", "newroot", "lib"):
        (initrd / d).mkdir(parents=True, exist_ok=True)

    subprocess.run(
        [str(TOP / "tools/busybox-root.sh"), str(initrd), arch],
        check=True,
        stdout=subprocess.DEVNULL,
    )

    if arch == "x86_64":
        multiarch = "x86_64-linux-gnu"
        ld_name = "ld-linux-x86-64.so.2"
    else:
        multiarch = "aarch64-linux-gnu"
        ld_name = "ld-linux-aarch64.so.1"

    with open(base_cpio, "rb") as inp:
        subprocess.run(
            [
                "cpio",
                "-id",
                "--no-absolute-filenames",
                "--quiet",
                "usr/sbin/blkid",
                f"usr/lib/{multiarch}/libc.so.6",
                f"usr/lib/{multiarch}/libblkid.so.1",
                f"usr/lib/{multiarch}/libblkid.so.1.*",
                f"usr/lib/{multiarch}/{ld_name}",
            ],
            cwd=initrd,
            stdin=inp,
            check=True,
        )

    ld_src = initrd / "usr/lib" / multiarch / ld_name
    if arch == "x86_64":
        (initrd / "lib64").mkdir(exist_ok=True)
        shutil.copy2(ld_src, initrd / "lib64" / ld_name, follow_symlinks=True)
    else:
        shutil.copy2(ld_src, initrd / "lib" / ld_name, follow_symlinks=True)

    init_sh = initrd / "init"
    init_sh.write_text(DISK_INIT_SH, encoding="utf-8")
    init_sh.chmod(0o755)

    combined = work / "initramfs.cpio"
    rel_paths = sorted(
        f"./{p.relative_to(initrd).as_posix()}" for p in initrd.rglob("*")
    )
    with open(combined, "wb") as out_fh:
        subprocess.run(
            ["cpio", "-o", "-H", "newc", "--owner=0:0", "--quiet"],
            cwd=initrd,
            input=("\n".join(rel_paths) + "\n").encode("utf-8"),
            stdout=out_fh,
            check=True,
        )
        mod_cpio = TOP / f"target/modules/{arch}/modules.cpio"
        hk_kernel = (
            TOP / "target/x86_64-unknown-none/release/kernel"
            if arch == "x86_64"
            else TOP / "target/aarch64-unknown-none-softfloat/release/kernel"
        )
        if not mod_cpio.is_file() or (
            hk_kernel.is_file() and hk_kernel.stat().st_mtime > mod_cpio.stat().st_mtime
        ):
            subprocess.run(
                [str(TOP / "tools/build-modules.sh"), arch],
                check=True,
                stdout=subprocess.DEVNULL,
            )
        with open(mod_cpio, "rb") as mod_fh:
            shutil.copyfileobj(mod_fh, out_fh)

    return combined


def build_qemu_cmd(
    arch: str,
    work: Path,
    combined_cpio: Path,
    disk_img: Path,
    mem: str,
    smp: str,
) -> list[str]:
    disk_args = [
        "-drive",
        f"file={disk_img},if=none,id=vd0,format=raw,snapshot=on",
        "-device",
        "virtio-blk-pci,drive=vd0,num-queues=2,serial=hk0,disable-legacy=on",
    ]
    net_args = [
        "-netdev",
        "user,id=n0,ipv6=off",
        "-device",
        "virtio-net-pci,disable-legacy=on,netdev=n0",
    ]

    if arch == "x86_64":
        kernel = TOP / "target/x86_64-unknown-none/release/kernel"
        if not kernel.is_file():
            raise FileNotFoundError(f"missing x86_64 kernel: {kernel}")
        iso_dir = work / "iso"
        (iso_dir / "boot/grub").mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["objcopy", "--strip-debug", str(kernel), str(iso_dir / "boot/kernel")],
            check=True,
        )
        try:
            os.link(combined_cpio, iso_dir / "boot/initramfs.cpio")
        except OSError:
            shutil.copyfile(combined_cpio, iso_dir / "boot/initramfs.cpio")
        cmdline = (
            f"console=ttyS0 rdinit=/init hk.deb=systemd-login "
            f"root=PARTUUID={ROOT_PARTUUID} rootfstype=ext4 ro"
        )
        (iso_dir / "boot/grub/grub.cfg").write_text(
            "set timeout=0\n"
            "set default=0\n"
            'menuentry "hk-debian-l7-login" {\n'
            f"    multiboot2 /boot/kernel {cmdline}\n"
            "    module2 /boot/initramfs.cpio initramfs\n"
            "    boot\n"
            "}\n",
            encoding="utf-8",
        )
        iso = work / "hk-debian-l7-login-x86_64.iso"
        subprocess.run(
            ["grub-mkrescue", "-o", str(iso), str(iso_dir)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cmd = [
            "qemu-system-x86_64",
            "-cdrom",
            str(iso),
            "-boot",
            "d",
            "-nographic",
            "-no-reboot",
            "-m",
            mem,
            "-smp",
            smp,
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-serial",
            "null",
            *disk_args,
            *net_args,
        ]
        if (
            os.uname().machine == "x86_64"
            and os.access("/dev/kvm", os.W_OK)
            and os.environ.get("NO_KVM") != "1"
        ):
            cmd += ["-enable-kvm", "-cpu", "host"]
        else:
            cmd += ["-cpu", "max"]
        return cmd

    elf = TOP / "target/aarch64-unknown-none-softfloat/release/kernel"
    if not elf.is_file():
        raise FileNotFoundError(f"missing aarch64 kernel: {elf}")
    img = work / "Image"
    subprocess.run(
        ["aarch64-linux-gnu-objcopy", "-O", "binary", str(elf), str(img)],
        check=True,
    )
    cmdline = (
        f"console=ttyAMA0 rdinit=/init hk.deb=systemd-login "
        f"root=PARTUUID={ROOT_PARTUUID} rootfstype=ext4 ro"
    )
    cmd = [
        "qemu-system-aarch64",
        "-nographic",
        "-no-reboot",
        "-m",
        mem,
        "-smp",
        smp,
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-kernel",
        str(img),
        "-initrd",
        str(combined_cpio),
        "-append",
        cmdline,
        *disk_args,
        *net_args,
    ]
    if (
        os.uname().machine == "aarch64"
        and os.access("/dev/kvm", os.W_OK)
        and os.environ.get("NO_KVM") != "1"
    ):
        cmd += ["-accel", "kvm", "-machine", "virt,gic-version=host", "-cpu", "host"]
    else:
        cmd += ["-machine", "virt,gic-version=3", "-cpu", "neoverse-n1"]
    return cmd


class SerialSession:
    def __init__(self, proc: subprocess.Popen[bytes], log_fh):
        self.proc = proc
        self.log_fh = log_fh
        self.buf = bytearray()

    def clear(self) -> None:
        self.buf.clear()

    def drain_nowait(self) -> None:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        while True:
            r, _, _ = select.select([fd], [], [], 0.0)
            if not r:
                break
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            self.buf.extend(chunk)
            self.log_fh.write(chunk)
            self.log_fh.flush()

    def send(self, data: bytes) -> None:
        """Pace serial writes so 16-byte UART RX FIFOs never overrun."""
        assert self.proc.stdin is not None
        step = 4
        for i in range(0, len(data), step):
            self.proc.stdin.write(data[i : i + step])
            self.proc.stdin.flush()
            time.sleep(0.015)
            self.drain_nowait()

    def wait_for(self, needle: bytes, timeout: float, label: str) -> bytes:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            idx = self.buf.find(needle)
            if idx != -1:
                end = idx + len(needle)
                matched = bytes(self.buf[:end])
                del self.buf[:end]
                return matched
            rem = max(0.05, min(0.5, deadline - time.monotonic()))
            r, _, _ = select.select([fd], [], [], rem)
            if r:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                self.buf.extend(chunk)
                self.log_fh.write(chunk)
                self.log_fh.flush()
                idx = self.buf.find(needle)
                if idx != -1:
                    end = idx + len(needle)
                    matched = bytes(self.buf[:end])
                    del self.buf[:end]
                    return matched
        tail = self.buf[-600:].decode("utf-8", errors="replace")
        raise RuntimeError(f"timeout waiting for {label} ({needle!r}); tail:\n{tail}")

    def drain_until_exit(self, timeout: float) -> int:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = max(0.05, min(0.5, deadline - time.monotonic()))
            r, _, _ = select.select([fd], [], [], rem)
            if r:
                chunk = os.read(fd, 4096)
                if not chunk:
                    return self.proc.wait(timeout=5)
                self.buf.extend(chunk)
                self.log_fh.write(chunk)
                self.log_fh.flush()
            if self.proc.poll() is not None:
                while True:
                    r2, _, _ = select.select([fd], [], [], 0.1)
                    if not r2:
                        break
                    chunk = os.read(fd, 4096)
                    if not chunk:
                        break
                    self.buf.extend(chunk)
                    self.log_fh.write(chunk)
                    self.log_fh.flush()
                return self.proc.returncode
        raise RuntimeError("timeout waiting for QEMU to power off cleanly")


def run_session(
    arch: str, mem: str, smp: str, step_scale: float, log_path: Path
) -> None:
    subprocess.run(
        [str(TOP / "tools/debian/systemd-disk.sh"), arch],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    disk_img = TOP / f"target/debian/debian-systemd-{arch}.img"

    work = Path(tempfile.mkdtemp(prefix=f"hk-l7-login-{arch}-"))
    proc: subprocess.Popen[bytes] | None = None
    try:
        combined = build_initramfs(arch, work)
        cmd = build_qemu_cmd(arch, work, combined, disk_img, mem, smp)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "wb") as log_fh:
            print(
                f"debian-systemd-login: booting Debian systemd ({arch}, L7 login) on hk (mem={mem})...",
                flush=True,
            )
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            sess = SerialSession(proc, log_fh)

            # 1. systemd serial-getty -> login (root / root)
            sess.wait_for(
                b"hk-debian-sd login:",
                120.0 * step_scale,
                "systemd serial-getty login prompt",
            )
            sess.clear()
            sess.send(b"root\n")
            sess.wait_for(b"Password:", 25.0 * step_scale, "root password prompt")
            sess.clear()
            sess.send(b"root\n")
            login_out = sess.wait_for(
                b"root@hk-debian-sd:",
                30.0 * step_scale,
                "root shell prompt",
            )
            if b"no job control" in login_out or b"initialize_job_control" in login_out:
                raise RuntimeError("bash reported job control failure after systemd serial login")

            # 2. Verify PID 1 is systemd and system reaches running state
            sess.clear()
            max_iters = int(60 * step_scale)
            sess.send(
                f"for i in $(seq 1 {max_iters}); do st=$(systemctl is-system-running 2>/dev/null); "
                f"[ \"$st\" = running ] && break; sleep 0.5; done; "
                f"printf 'HK_SD_LOGIN=%s:%s\\n' \"$(ps -p 1 -o comm= | tr -d ' ')\" \"$st\"\n".encode()
            )
            sess.wait_for(
                b"HK_SD_LOGIN=systemd:running",
                45.0 * step_scale,
                "systemd running state",
            )
            sess.wait_for(b"root@hk-debian-sd:", 20.0 * step_scale, "prompt after state check")

            # 3. Interactive bash job control on systemd serial-getty
            sess.clear()
            sess.send(b"sleep 30\n")
            sess.wait_for(b"sleep 30", 15.0 * step_scale, "sleep echo")
            time.sleep(0.5 * step_scale)
            sess.send(b"\x1a")  # Ctrl-Z (SIGTSTP)
            sess.wait_for(b"Stopped", 20.0 * step_scale, "Ctrl-Z Stopped")
            sess.wait_for(b"root@hk-debian-sd:", 20.0 * step_scale, "prompt after Ctrl-Z")
            sess.clear()
            sess.send(b"bg && jobs && kill %1 && { wait; printf 'HK_%s\\n' SD_JOBCTL_OK; }\n")
            jc_out = sess.wait_for(b"HK_SD_JOBCTL_OK", 20.0 * step_scale, "HK_SD_JOBCTL_OK")
            if b"no job control" in jc_out:
                raise RuntimeError("bash bg reported no job control under systemd")
            sess.wait_for(b"root@hk-debian-sd:", 20.0 * step_scale, "prompt after jobctl")

            # 4. Clean systemctl poweroff (exit interactive bash so systemd does not
            # wait DefaultTimeoutStopSec=90s for bash, which ignores SIGTERM).
            sess.clear()
            sess.send(b"systemctl --no-block poweroff && exit\n")
            rc = sess.drain_until_exit(60.0 * step_scale)
            if rc != 0:
                raise RuntimeError(f"QEMU exited with non-zero status {rc} on systemctl poweroff")
            if (
                b"All filesystems unmounted." not in sess.buf
                and b"Powering off." not in sess.buf
                and b"System shutdown via PSCI" not in sess.buf
            ):
                raise RuntimeError("missing systemd-shutdown banner during clean poweroff")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        shutil.rmtree(work, ignore_errors=True)

    full_log = log_path.read_text(encoding="utf-8", errors="replace")
    for bad in (
        "KERNEL PANIC",
        "Kernel panic",
        "LOCKDEP:FAIL",
        "MMCHECK:FAIL",
        "MIGHT_ALLOC:FAIL",
        "MIGHT_SLEEP:FAIL",
    ):
        if bad in full_log:
            raise RuntimeError(f"fatal marker {bad!r} found in serial log")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Interactive Debian L7 (DEB_SYSTEMD) serial-getty login harness."
    )
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--mem", default=os.environ.get("DEBIAN_MEM", "1536M"))
    parser.add_argument("--smp", default=os.environ.get("QEMU_SMP", "4"))
    parser.add_argument("--log", type=Path, default=None)
    args = parser.parse_args(argv)

    log_path = args.log or (TOP / f"target/debian/serial-hk-{args.arch}-systemd-login.log")
    is_tcg = (
        args.arch != os.uname().machine
        or not os.access("/dev/kvm", os.W_OK)
        or os.environ.get("NO_KVM") == "1"
    )
    step_scale = 2.5 if is_tcg else 1.0

    try:
        run_session(args.arch, args.mem, args.smp, step_scale, log_path)
    except Exception as exc:
        print(f"L7 DEB_SYSTEMD login ({args.arch}): FAIL: {exc}", file=sys.stderr)
        print(f"  serial log: {log_path}", file=sys.stderr)
        return 1

    print(f"L7 DEB_SYSTEMD login ({args.arch}): PASS (serial log: {log_path})")
    return 0


if __name__ == "__main__":
    exit_on_signals()
    raise SystemExit(main())
