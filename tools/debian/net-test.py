#!/usr/bin/env python3
"""Debian L4 (DEB_NET) networking test harness for hk.

Boots the cached Debian trixie sysvinit rootfs on hk in QEMU with slirp
user-mode networking and guestfwd peers (matching tools/qemu-net.sh) and
verifies:
  1. DHCP lease via sysvinit ifupdown + dhclient on eth0 (10.0.2.15/24,
     default route 10.0.2.2, /etc/resolv.conf nameserver 10.0.2.3), plus
     `ifdown eth0 && ifup eth0` bounce.
  2. iproute2 (`ip link`, `ip addr`, `ip route`, `ip neigh`, `ip rule`).
  3. Real Debian `ethtool` over both NETLINK_GENERIC ("ethtool" family)
     and SIOCETHTOOL ioctl (`ethtool eth0`, `ethtool -i`, `-k`, `-g`,
     `-l` on virtio_net, and `ethtool lo`).
  4. Real Debian `ss` over NETLINK_SOCK_DIAG (`ss -tuln`, `ss -0`, `ss -x`,
     `ss -s`, verifying dhclient's UDP :68 socket is listed with zero
     netlink errors).
  5. `/proc/net/fib_trie` and `/proc/net/fib_triestat`.
  6. `ping` to 127.0.0.1 and slirp gateway 10.0.2.2.
  7. TCP HTTP fetch from 10.0.2.100:80 (`hk netpeer ok`) and TCP echo
     to 10.0.2.100:7.
  8. Real glibc DNS resolution through slirp 10.0.2.3 (`getent ahostsv4`).
  9. Clean sysvinit runlevel 0 `poweroff` (QEMU exit 0).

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

GUEST_SCRIPT = r"""#!/bin/bash
set -u

fail() {
    echo "HK_DEB_NET_FAIL:$1"
    exit 1
}

run_check() {
    local name=$1
    shift
    echo "[L4] $name: $*"
    local out rc
    out=$("$@" 2>&1)
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "$out"
        fail "$name (exit $rc)"
    fi
    echo "$out"
    LAST_OUT=$out
}

LAST_OUT=""

echo "[L4] === starting Debian L4 DEB_NET suite ==="

# 1. Verify boot-time DHCP lease on eth0 (from /etc/init.d/networking + dhclient)
check_lease() {
    local phase=$1
    local addr route
    addr=$(ip -4 -br addr show dev eth0 2>&1) || fail "${phase}_ip_addr"
    echo "[L4] ${phase} addr: $addr"
    echo "$addr" | grep -q '10\.0\.2\.15/24' || fail "${phase}_no_10_0_2_15"

    route=$(ip -4 route show 2>&1) || fail "${phase}_ip_route"
    echo "[L4] ${phase} route:"
    echo "$route"
    echo "$route" | grep -q '^default via 10\.0\.2\.2 ' || fail "${phase}_no_default_route"

    grep -q '^nameserver 10\.0\.2\.3' /etc/resolv.conf || fail "${phase}_no_resolv_conf"
}

check_lease boot

# Bounce eth0 with ifdown/ifup to exercise full dhclient release + renew
run_check ifdown_eth0 ifdown eth0
run_check ifup_eth0 ifup eth0
check_lease bounce

# 2. iproute2 control plane
run_check ip_link ip -br link
echo "$LAST_OUT" | grep -q '^lo ' || fail "ip_link_no_lo"
echo "$LAST_OUT" | grep -q '^eth0 ' || fail "ip_link_no_eth0"
run_check ip_addr ip -br addr
run_check ip_route ip route
run_check ip_neigh ip neigh
run_check ip_rule ip rule

# 3. Real Debian ethtool (genetlink + SIOCETHTOOL)
run_check ethtool_eth0 ethtool eth0
echo "$LAST_OUT" | grep -q 'Link detected: yes' || fail "ethtool_eth0_no_link"
echo "$LAST_OUT" | grep -qiE 'netlink error|cannot get' && fail "ethtool_eth0_error"

run_check ethtool_drvinfo ethtool -i eth0
echo "$LAST_OUT" | grep -qE '^driver: (virtio_net|e1000)$' || fail "ethtool_drvinfo_driver"
DRIVER=$(echo "$LAST_OUT" | awk '/^driver:/ {print $2}')

run_check ethtool_features ethtool -k eth0
echo "$LAST_OUT" | grep -q '^Features for eth0:' || fail "ethtool_features_header"
echo "$LAST_OUT" | grep -qiE 'netlink error|cannot get' && fail "ethtool_features_error"

run_check ethtool_rings ethtool -g eth0
echo "$LAST_OUT" | grep -q '^Ring parameters for eth0:' || fail "ethtool_rings_header"
echo "$LAST_OUT" | grep -qiE 'netlink error|cannot get' && fail "ethtool_rings_error"

if [ "$DRIVER" = "virtio_net" ]; then
    run_check ethtool_channels ethtool -l eth0
    echo "$LAST_OUT" | grep -q '^Channel parameters for eth0:' || fail "ethtool_channels_header"
    echo "$LAST_OUT" | grep -qiE 'netlink error|cannot get' && fail "ethtool_channels_error"
fi

run_check ethtool_lo ethtool lo
echo "$LAST_OUT" | grep -q 'Link detected: yes' || fail "ethtool_lo_no_link"

# 4. Real Debian ss (NETLINK_SOCK_DIAG)
for args in "-tuln" "-0" "-x" "-s"; do
    run_check "ss_${args#-}" ss "$args"
    echo "$LAST_OUT" | grep -qiE 'cannot open netlink|protocol not supported|rtnetlink answers' \
        && fail "ss_${args#-}_netlink_err"
done
run_check ss_uln ss -uln
echo "$LAST_OUT" | grep -q ':68 ' || fail "ss_uln_no_dhclient_68"

# 5. /proc/net/fib_trie and /proc/net/fib_triestat
[ -r /proc/net/fib_trie ] || fail "fib_trie_missing"
grep -q '10\.0\.2\.15' /proc/net/fib_trie || fail "fib_trie_no_eth0_ip"
grep -q '127\.0\.0\.1' /proc/net/fib_trie || fail "fib_trie_no_lo_ip"
[ -r /proc/net/fib_triestat ] || fail "fib_triestat_missing"
grep -q 'Main:' /proc/net/fib_triestat || fail "fib_triestat_no_main"

# 6. ICMP ping (loopback + slirp gateway)
run_check ping_lo ping -c 2 -W 5 127.0.0.1
echo "$LAST_OUT" | grep -q ' 0% packet loss' || fail "ping_lo_loss"

run_check ping_gw ping -c 2 -W 5 10.0.2.2
echo "$LAST_OUT" | grep -q ' 0% packet loss' || fail "ping_gw_loss"

# 7. TCP HTTP fetch (10.0.2.100:80) and TCP echo (10.0.2.100:7) via slirp guestfwd
echo "[L4] tcp_http: GET / HTTP/1.0 -> 10.0.2.100:80"
HTTP_OUT=$(
    exec 3<>/dev/tcp/10.0.2.100/80 || exit 1
    printf 'GET / HTTP/1.0\r\nHost: hk\r\n\r\n' >&3
    cat <&3
    exec 3<&- 3>&-
) || fail "tcp_http_connect"
echo "$HTTP_OUT"
echo "$HTTP_OUT" | grep -q 'hk netpeer ok' || fail "tcp_http_body"

echo "[L4] tcp_echo: 10.0.2.100:7"
ECHO_OUT=$(
    exec 3<>/dev/tcp/10.0.2.100/7 || exit 1
    printf 'hk-l4-echo-check\n' >&3
    IFS= read -r -t 5 line <&3 || exit 2
    printf '%s\n' "$line"
    exec 3<&- 3>&-
) || fail "tcp_echo_connect"
echo "[L4] tcp_echo got: $ECHO_OUT"
[ "$ECHO_OUT" = "hk-l4-echo-check" ] || fail "tcp_echo_mismatch"

# 8. Real glibc DNS resolution over slirp 10.0.2.3
run_check dns_getent getent ahostsv4 deb.debian.org
echo "$LAST_OUT" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+[[:space:]]' || fail "dns_no_ipv4"

echo "HK_DEB_NET_OK"
exit 0
"""


def build_overlay(work: Path, mod_cpio: Path) -> Path:
    ov = work / "overlay"
    (ov / "etc").mkdir(parents=True, exist_ok=True)
    (ov / "usr/local/bin").mkdir(parents=True, exist_ok=True)
    # Debian trixie is usr-merged (/lib -> usr/lib); stage modules under
    # usr/lib/modules so unpacking never collides with the /lib symlink.
    with open(mod_cpio, "rb") as mod_fh:
        subprocess.run(
            ["cpio", "-id", "--no-absolute-filenames", "--quiet"],
            cwd=ov / "usr",
            stdin=mod_fh,
            check=True,
        )

    init_sh = ov / "init"
    init_sh.write_text(
        "#!/bin/sh\n"
        "export PATH=/usr/sbin:/usr/bin:/sbin:/bin\n"
        "mount -t proc proc /proc 2>/dev/null || true\n"
        "mount -t sysfs sysfs /sys 2>/dev/null || true\n"
        "mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n"
        "if command -v modprobe >/dev/null 2>&1; then\n"
        "    for bus in pci virtio; do\n"
        '        for ma in /sys/bus/"$bus"/devices/*/modalias; do\n'
        '            [ -r "$ma" ] || continue\n'
        '            modprobe -q -- "$(cat "$ma")" 2>/dev/null || true\n'
        "        done\n"
        "    done\n"
        "fi\n"
        "exec /sbin/init\n",
        encoding="utf-8",
    )
    init_sh.chmod(0o755)

    test_sh = ov / "usr/local/bin/hk-deb-net"
    test_sh.write_text(GUEST_SCRIPT, encoding="utf-8")
    test_sh.chmod(0o755)

    rc_local = ov / "etc/rc.local"
    rc_local.write_text(
        "#!/bin/sh\n"
        "/usr/local/bin/hk-deb-net\n"
        "RC=$?\n"
        "echo \"HK_DEB_NET_RC=$RC\"\n"
        "(sleep 1; /sbin/poweroff) >/dev/null 2>&1 &\n"
        "exit 0\n",
        encoding="utf-8",
    )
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


def net_args(nic: str) -> list[str]:
    http_peer = TOP / "tools/netpeer/http.py"
    fwd = (
        "guestfwd=tcp:10.0.2.100:7-cmd:cat,"
        f"guestfwd=tcp:10.0.2.100:80-cmd:python3 -I {http_peer}"
    )
    if nic == "virtio":
        model = "virtio-net-pci,disable-legacy=on"
    elif nic == "e1000":
        model = "e1000"
    else:
        raise ValueError(f"unsupported nic: {nic}")
    return [
        "-netdev",
        f"user,id=n0,ipv6=off,{fwd}",
        "-device",
        f"{model},netdev=n0",
    ]


def build_qemu_cmd(
    arch: str, nic: str, work: Path, combined_cpio: Path, mem: str, smp: str
) -> list[str]:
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
        cmdline = "console=ttyS0 rdinit=/init hk.deb=net trace_event=compat tp_printk"
        (iso_dir / "boot/grub/grub.cfg").write_text(
            "set timeout=0\n"
            "set default=0\n"
            'menuentry "hk-debian-l4" {\n'
            f"    multiboot2 /boot/kernel {cmdline}\n"
            "    module2 /boot/initramfs.cpio initramfs\n"
            "    boot\n"
            "}\n",
            encoding="utf-8",
        )
        iso = work / "hk-debian-l4-x86_64.iso"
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
            *net_args(nic),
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
    cmdline = "console=ttyAMA0 rdinit=/init hk.deb=net trace_event=compat tp_printk"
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
        *net_args(nic),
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


def run_net_test(
    arch: str, nic: str, mem: str, smp: str, timeout: float, log_path: Path
) -> None:
    subprocess.run(
        [str(TOP / "tools/debian/root.sh"), arch],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    base_cpio = TOP / f"target/debian/debian-{arch}.cpio"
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

    work = Path(tempfile.mkdtemp(prefix=f"hk-l4-{arch}-"))
    proc: subprocess.Popen[bytes] | None = None
    try:
        ov_cpio = build_overlay(work, mod_cpio)
        combined = work / "initramfs.cpio"
        with open(combined, "wb") as out:
            for part in (base_cpio, ov_cpio):
                with open(part, "rb") as inp:
                    shutil.copyfileobj(inp, out)

        cmd = build_qemu_cmd(arch, nic, work, combined, mem, smp)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        buf = bytearray()
        with open(log_path, "wb") as log_fh:
            print(
                f"debian-net: booting Debian ({arch}, nic={nic}, L4 DEB_NET) on hk (mem={mem})...",
                flush=True,
            )
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            assert proc.stdout is not None
            fd = proc.stdout.fileno()
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                rem = max(0.05, min(0.5, deadline - time.monotonic()))
                r, _, _ = select.select([fd], [], [], rem)
                if r:
                    chunk = os.read(fd, 4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    log_fh.write(chunk)
                    log_fh.flush()
                if proc.poll() is not None:
                    while True:
                        r2, _, _ = select.select([fd], [], [], 0.1)
                        if not r2:
                            break
                        chunk = os.read(fd, 4096)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        log_fh.write(chunk)
                        log_fh.flush()
                    break
            else:
                tail = buf[-1000:].decode("utf-8", errors="replace")
                raise RuntimeError(f"timeout after {timeout:.0f}s; tail:\n{tail}")

            rc = proc.wait(timeout=5)
            text = buf.decode("utf-8", errors="replace")
            for bad in (
                "KERNEL PANIC",
                "MIGHT_SLEEP:FAIL",
                "MIGHT_ALLOC:FAIL",
                "LOCKDEP:FAIL",
                "SCHED:FAIL",
            ):
                if bad in text:
                    raise RuntimeError(f"{bad} detected in serial log")
            if "HK_DEB_NET_FAIL:" in text:
                for line in text.splitlines():
                    if "HK_DEB_NET_FAIL:" in line:
                        raise RuntimeError(line.strip())
            if "HK_DEB_NET_OK" not in text:
                tail = text[-1000:]
                raise RuntimeError(f"missing HK_DEB_NET_OK (rc={rc}); tail:\n{tail}")
            if rc != 0:
                raise RuntimeError(f"QEMU exited with non-zero status {rc} on poweroff")
            if not shutdown_seen(text):
                raise RuntimeError("missing runlevel 0 shutdown output during clean poweroff")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        shutil.rmtree(work, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Debian L4 (DEB_NET) harness.")
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--nic", choices=("virtio", "e1000"), default="virtio")
    parser.add_argument("--mem", default=os.environ.get("DEBIAN_MEM", "1536M"))
    parser.add_argument("--smp", default=os.environ.get("QEMU_SMP", "4"))
    parser.add_argument("--log", type=Path, default=None)
    args = parser.parse_args(argv)

    log_path = args.log or (TOP / f"target/debian/serial-hk-{args.arch}-net.log")
    is_tcg = (
        args.arch != os.uname().machine
        or not os.access("/dev/kvm", os.W_OK)
        or os.environ.get("NO_KVM") == "1"
    )
    timeout = 360.0 if is_tcg else 150.0

    try:
        run_net_test(args.arch, args.nic, args.mem, args.smp, timeout, log_path)
    except Exception as exc:
        print(f"L4 DEB_NET ({args.arch}, nic={args.nic}): FAIL: {exc}", file=sys.stderr)
        print(f"  serial log: {log_path}", file=sys.stderr)
        return 1

    print(f"L4 DEB_NET ({args.arch}, nic={args.nic}): PASS (serial log: {log_path})")
    return 0


if __name__ == "__main__":
    exit_on_signals()
    raise SystemExit(main())
