#!/usr/bin/env python3
"""Interactive Debian L3 (DEB_LOGIN + DEB_SU) test harness for hk.

Boots the cached Debian trixie sysvinit rootfs on hk in QEMU with interactive
serial I/O (`-serial stdio`) and verifies:
  1. Serial agetty -> login password authentication (root/root), with zero
     bash job-control initialization errors.
  2. Interactive bash job control on the serial console (Ctrl-Z SIGTSTP ->
     Stopped -> bg -> jobs -> kill %1 -> wait).
  3. Interactive shell + job control inside a Unix98 pty (/usr/bin/script ->
     /dev/pts/*).
  4. DEB_SU: root -> debuser, unprivileged debuser -> root bad-password
     rejection, and debuser -> root password escalation via setuid su +
     unix_chkpwd.
  5. Clean sysvinit runlevel 0 `poweroff` (QEMU exits cleanly with code 0).

All serial bytes are teed to `--log` so tools/debian/ledger.py can analyze
compat trace events from the run.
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

from debian_shutdown import shutdown_seen
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stop_signals import exit_on_signals

TOP = Path(__file__).resolve().parents[2]


def build_overlay(work: Path) -> Path:
    ov = work / "overlay"
    (ov / "etc").mkdir(parents=True, exist_ok=True)
    init_sh = ov / "init"
    init_sh.write_text(
        "#!/bin/sh\n"
        "export PATH=/usr/sbin:/usr/bin:/sbin:/bin\n"
        "mount -t proc proc /proc 2>/dev/null || true\n"
        "mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n"
        "exec /sbin/init\n",
        encoding="utf-8",
    )
    init_sh.chmod(0o755)

    rc_local = ov / "etc" / "rc.local"
    rc_local.write_text("#!/bin/sh\necho HK_L3_READY\nexit 0\n", encoding="utf-8")
    rc_local.chmod(0o755)

    ov_cpio = work / "overlay.cpio"
    rel_paths = sorted(
        f"./{p.relative_to(ov).as_posix()}" for p in ov.rglob("*")
    )
    with open(ov_cpio, "wb") as out_fh:
        subprocess.run(
            ["cpio", "-o", "-H", "newc", "--quiet"],
            cwd=ov,
            input=("\n".join(rel_paths) + "\n").encode("utf-8"),
            stdout=out_fh,
            check=True,
        )
    return ov_cpio


def build_qemu_cmd(arch: str, work: Path, combined_cpio: Path, mem: str, smp: str) -> list[str]:
    if arch == "x86_64":
        kernel = TOP / "target/x86_64-unknown-none/release/kernel"
        if not kernel.is_file():
            raise FileNotFoundError(f"missing x86_64 kernel: {kernel}")
        iso_dir = work / "iso"
        (iso_dir / "boot/grub").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(kernel, iso_dir / "boot/kernel")
        try:
            os.link(combined_cpio, iso_dir / "boot/initramfs.cpio")
        except OSError:
            shutil.copyfile(combined_cpio, iso_dir / "boot/initramfs.cpio")
        cmdline = "console=ttyS0 rdinit=/init hk.deb=login trace_event=compat tp_printk"
        (iso_dir / "boot/grub/grub.cfg").write_text(
            "set timeout=0\n"
            "set default=0\n"
            'menuentry "hk-debian-l3" {\n'
            f"    multiboot2 /boot/kernel {cmdline}\n"
            "    module2 /boot/initramfs.cpio initramfs\n"
            "    boot\n"
            "}\n",
            encoding="utf-8",
        )
        iso = work / "hk-debian-l3-x86_64.iso"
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
            "-netdev",
            "user,id=n0,ipv6=off",
            "-device",
            "virtio-net-pci,disable-legacy=on,netdev=n0",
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
    cmdline = "console=ttyAMA0 rdinit=/init hk.deb=login trace_event=compat tp_printk"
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
        "-netdev",
        "user,id=n0,ipv6=off",
        "-device",
        "virtio-net-pci,disable-legacy=on,netdev=n0",
    ]
    if os.uname().machine == "aarch64" and os.access("/dev/kvm", os.W_OK) and os.environ.get("NO_KVM") != "1":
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
        """Pace serial writes so 16-byte UART RX FIFOs (16550/PL011) never overrun."""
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
                # Drain any remaining buffered output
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


def run_session(arch: str, mem: str, smp: str, step_scale: float, log_path: Path) -> None:
    subprocess.run([str(TOP / "tools/debian/root.sh"), arch], check=True, stdout=subprocess.DEVNULL)
    base_cpio = TOP / f"target/debian/debian-{arch}.cpio"

    work = Path(tempfile.mkdtemp(prefix=f"hk-l3-{arch}-"))
    proc: subprocess.Popen[bytes] | None = None
    try:
        ov_cpio = build_overlay(work)
        combined = work / "initramfs.cpio"
        with open(combined, "wb") as out:
            for part in (base_cpio, ov_cpio):
                with open(part, "rb") as inp:
                    shutil.copyfileobj(inp, out)

        cmd = build_qemu_cmd(arch, work, combined, mem, smp)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "wb") as log_fh:
            print(f"debian-login: booting Debian ({arch}, L3 interactive) on hk (mem={mem})...", flush=True)
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            sess = SerialSession(proc, log_fh)

            # 1. Serial agetty -> login (root / root)
            sess.wait_for(b"hk-debian login:", 90.0 * step_scale, "agetty login prompt")
            sess.clear()
            sess.send(b"root\n")
            sess.wait_for(b"Password:", 20.0 * step_scale, "root password prompt")
            sess.clear()
            sess.send(b"root\n")
            login_out = sess.wait_for(b"root@hk-debian:", 25.0 * step_scale, "root shell prompt")
            if b"no job control" in login_out or b"initialize_job_control" in login_out:
                raise RuntimeError("bash reported job control failure after serial login")

            # Verify pam_loginuid actually set /proc/self/loginuid to 0
            sess.clear()
            sess.send(b"printf 'LUID_%s\\n' $(cat /proc/self/loginuid)\n")
            sess.wait_for(b"LUID_0", 15.0 * step_scale, "loginuid=0")
            sess.wait_for(b"root@hk-debian:", 15.0 * step_scale, "prompt after loginuid")

            # 2. Interactive bash job control on serial console
            sess.clear()
            sess.send(b"sleep 30\n")
            sess.wait_for(b"sleep 30", 10.0 * step_scale, "sleep echo")
            time.sleep(0.5 * step_scale)
            sess.send(b"\x1a")  # Ctrl-Z (SIGTSTP)
            sess.wait_for(b"Stopped", 15.0 * step_scale, "Ctrl-Z Stopped")
            sess.wait_for(b"root@hk-debian:", 15.0 * step_scale, "prompt after Ctrl-Z")
            sess.clear()
            sess.send(b"bg && jobs && kill %1 && { wait; printf 'HK_%s\\n' JOBCTL_OK; }\n")
            jc_out = sess.wait_for(b"HK_JOBCTL_OK", 15.0 * step_scale, "HK_JOBCTL_OK")
            if b"no job control" in jc_out:
                raise RuntimeError("bash bg reported no job control")
            sess.wait_for(b"root@hk-debian:", 15.0 * step_scale, "prompt after jobctl")

            # 3. Interactive pty shell + job control via /usr/bin/script
            sess.clear()
            sess.send(
                b"script -qefc \"bash -ic 'tty; sleep 10 & jobs; kill %1; wait; printf %s_%s_OK HK PTY; echo'\" /dev/null\n"
            )
            pty_out = sess.wait_for(b"HK_PTY_OK", 25.0 * step_scale, "HK_PTY_OK")
            if b"/dev/pts/" not in pty_out:
                raise RuntimeError("script pty session did not attach to /dev/pts/*")
            if b"no job control" in pty_out:
                raise RuntimeError("bash reported no job control inside pty")
            sess.wait_for(b"root@hk-debian:", 15.0 * step_scale, "prompt after pty")

            # 4. DEB_SU: root -> debuser, bad password rejected, debuser -> root with password
            sess.clear()
            sess.send(b"su - debuser -c 'printf \"HK_SU_USER=%s:%s\\n\" $(id -u) $(id -g)'\n")
            sess.wait_for(b"HK_SU_USER=1000:1000", 20.0 * step_scale, "su root->debuser")
            sess.wait_for(b"root@hk-debian:", 15.0 * step_scale, "prompt after su -c")

            sess.clear()
            sess.send(b"su - debuser\n")
            su_out = sess.wait_for(b"debuser@hk-debian:", 20.0 * step_scale, "debuser shell prompt")
            if b"no job control" in su_out:
                raise RuntimeError("bash reported no job control under su - debuser")

            # Bad password must fail
            sess.clear()
            sess.send(b"su -c 'printf \"HK_%s\\n\" BAD_PASS_LEAK'\n")
            sess.wait_for(b"Password:", 20.0 * step_scale, "su bad-pass prompt")
            sess.clear()
            sess.send(b"wrongpass\n")
            bad_out = sess.wait_for(b"debuser@hk-debian:", 25.0 * step_scale, "prompt after bad password")
            if b"HK_BAD_PASS_LEAK" in bad_out:
                raise RuntimeError("su accepted wrong password!")

            # Good password must escalate to uid 0
            sess.clear()
            sess.send(b"su -c 'printf \"HK_SU_ROOT=%s\\n\" $(id -u)'\n")
            sess.wait_for(b"Password:", 20.0 * step_scale, "su good-pass prompt")
            sess.clear()
            sess.send(b"root\n")
            sess.wait_for(b"HK_SU_ROOT=0", 25.0 * step_scale, "su debuser->root")
            sess.wait_for(b"debuser@hk-debian:", 15.0 * step_scale, "debuser prompt after su")

            sess.clear()
            sess.send(b"exit\n")
            sess.wait_for(b"root@hk-debian:", 15.0 * step_scale, "return to root prompt")

            # 5. Clean sysvinit poweroff (runlevel 0)
            sess.clear()
            sess.send(b"poweroff\n")
            rc = sess.drain_until_exit(45.0 * step_scale)
            if rc != 0:
                raise RuntimeError(f"QEMU exited with non-zero status {rc} on poweroff")
            if not shutdown_seen(sess.buf.decode("utf-8", errors="replace")):
                raise RuntimeError("missing runlevel 0 shutdown output during clean poweroff")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        shutil.rmtree(work, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Interactive Debian L3 (DEB_LOGIN + DEB_SU) harness.")
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--mem", default=os.environ.get("DEBIAN_MEM", "1536M"))
    parser.add_argument("--smp", default=os.environ.get("QEMU_SMP", "4"))
    parser.add_argument("--log", type=Path, default=None)
    args = parser.parse_args(argv)

    log_path = args.log or (TOP / f"target/debian/serial-hk-{args.arch}-login.log")
    # TCG (cross-arch, missing /dev/kvm, or NO_KVM=1) needs more generous per-step timeouts
    is_tcg = (
        args.arch != os.uname().machine
        or not os.access("/dev/kvm", os.W_OK)
        or os.environ.get("NO_KVM") == "1"
    )
    step_scale = 2.5 if is_tcg else 1.0

    try:
        run_session(args.arch, args.mem, args.smp, step_scale, log_path)
    except Exception as exc:
        print(f"L3 DEB_LOGIN/DEB_SU ({args.arch}): FAIL: {exc}", file=sys.stderr)
        print(f"  serial log: {log_path}", file=sys.stderr)
        return 1

    print(f"L3 DEB_LOGIN/DEB_SU ({args.arch}): PASS (serial log: {log_path})")
    return 0


if __name__ == "__main__":
    exit_on_signals()
    raise SystemExit(main())
