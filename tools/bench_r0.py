#!/usr/bin/env python3
"""Run hk's two-tier Ring 0 microbenchmark and pathological-flow suite.

Tier 1 (host, <2 s): native `cargo test --release -p hk-kernel -- --ignored
bench_r0_host --nocapture` exercising pure Ring 0 sync, timekeeper, and
O(N^2)/O(K*M) timer queue hot paths.

Tier 2 (x86_64 KVM <10 s, optional aarch64 TCG <30 s): boots the real kernel
with `hk.bench_r0` on 4 vCPUs, parses every `HK-BENCH-R0` line (in-kernel and
userspace boundary benchmarks) from the serial log, and cleans up temporary
artifacts.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET_BENCH = ROOT / "target" / "bench"
LINE_RE = re.compile(
    r"HK-BENCH-R0\s+(?P<name>\S+)\s+iters=(?P<iters>\d+)\s+"
    r"p50_cyc=(?P<p50_cyc>[0-9.]+)\s+p95_cyc=(?P<p95_cyc>[0-9.]+)\s+"
    r"mean_cyc=(?P<mean_cyc>[0-9.]+)\s+p50_ns=(?P<p50_ns>[0-9.]+)\s+"
    r"p95_ns=(?P<p95_ns>[0-9.]+)\s+mean_ns=(?P<mean_ns>[0-9.]+)"
)


def parse_lines(
    text: str, prefix: str = ""
) -> dict[str, dict[str, float | int]]:
    """Extract all `HK-BENCH-R0` records from `text`."""
    out: dict[str, dict[str, float | int]] = {}
    for line in text.splitlines():
        m = LINE_RE.search(line)
        if not m:
            continue
        name = f"{prefix}{m.group('name')}"
        out[name] = {
            "iters": int(m.group("iters")),
            "p50_cyc": float(m.group("p50_cyc")),
            "p95_cyc": float(m.group("p95_cyc")),
            "mean_cyc": float(m.group("mean_cyc")),
            "p50_ns": float(m.group("p50_ns")),
            "p95_ns": float(m.group("p95_ns")),
            "mean_ns": float(m.group("mean_ns")),
        }
    return out


def run_host() -> tuple[dict[str, dict[str, float | int]], float]:
    """Run Tier 1 host benchmarks via cargo test --release."""
    t0 = time.monotonic()
    cmd = [
        "cargo",
        "test",
        "--release",
        "-p",
        "hk-kernel",
        "--",
        "--ignored",
        "bench_r0_host",
        "--nocapture",
    ]
    proc = subprocess.run(
        cmd, cwd=ROOT / "kernel", capture_output=True, text=True
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        sys.exit(proc.returncode)
    return parse_lines(proc.stdout), time.monotonic() - t0


def build_x86_bench_iso(work_dir: Path) -> Path:
    """Assemble a temporary x86-64 ISO with `hk.bench_r0` appended."""
    stage = work_dir / "iso"
    boot_dir = stage / "boot"
    grub_dir = boot_dir / "grub"
    grub_dir.mkdir(parents=True, exist_ok=True)

    elf = ROOT / "target" / "x86_64-unknown-none" / "release" / "kernel"
    subprocess.run(
        ["objcopy", "--strip-debug", str(elf), str(boot_dir / "kernel")],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    initramfs = boot_dir / "initramfs.cpio"
    with initramfs.open("wb") as out:
        for part in (
            ROOT / "target" / "user" / "initramfs-x86_64.cpio",
            ROOT / "target" / "modules" / "x86_64" / "modules.cpio",
        ):
            out.write(part.read_bytes())

    grub_cfg = (ROOT / "boot" / "grub.cfg").read_text()
    lines = []
    for line in grub_cfg.splitlines():
        if "multiboot2 /boot/kernel " in line:
            line = line + " hk.bench_r0"
        lines.append(line)
    (grub_dir / "grub.cfg").write_text("\n".join(lines) + "\n")

    iso_path = work_dir / "hk-bench-r0.iso"
    subprocess.run(
        ["grub-mkrescue", "-o", str(iso_path), str(stage)],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    shutil.rmtree(stage, ignore_errors=True)
    return iso_path


def run_x86(
    timeout_s: int, no_build: bool
) -> tuple[dict[str, dict[str, float | int]], float]:
    """Run Tier 2 x86-64 Ring 0 benchmarks under QEMU (4 vCPUs)."""
    if not no_build:
        subprocess.run(
            ["make", "--no-print-directory", "user", "build", "modules"],
            cwd=ROOT,
            check=True,
        )
    work_dir = TARGET_BENCH / "run-x86"
    shutil.rmtree(work_dir, ignore_errors=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        iso = build_x86_bench_iso(work_dir)
        serial = work_dir / "serial.log"
        t0 = time.monotonic()
        kvm = os.access("/dev/kvm", os.W_OK) and os.environ.get("NO_KVM") != "1"
        cmd = ["timeout", str(timeout_s), "qemu-system-x86_64"]
        if kvm:
            cmd += ["-enable-kvm", "-cpu", os.environ.get("QEMU_CPU", "host")]
        else:
            cmd += ["-cpu", os.environ.get("QEMU_CPU", "max")]
        cmd += [
            "-cdrom",
            str(iso),
            "-boot",
            "d",
            "-nographic",
            "-m",
            "512M",
            "-smp",
            "4",
            "-serial",
            f"file:{serial}",
            "-monitor",
            "none",
        ]
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        dt = time.monotonic() - t0
        text = serial.read_text(errors="replace") if serial.exists() else ""
        if "BENCH_R0_COMPLETE" not in text:
            sys.stderr.write(
                f"bench_r0 (x86_64): missing BENCH_R0_COMPLETE (rc={proc.returncode})\n"
            )
            sys.stderr.write(text[-2000:])
            sys.exit(1)
        return parse_lines(text), dt
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def run_aarch64(
    timeout_s: int, no_build: bool
) -> tuple[dict[str, dict[str, float | int]], float]:
    """Run Tier 2 aarch64 Ring 0 benchmarks under QEMU (4 vCPUs)."""
    if not no_build:
        subprocess.run(
            ["make", "--no-print-directory", "user-arm", "build-arm", "modules-arm"],
            cwd=ROOT,
            check=True,
        )
    work_dir = TARGET_BENCH / "run-arm64"
    shutil.rmtree(work_dir, ignore_errors=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        serial = work_dir / "serial.log"
        img = ROOT / "target" / "aarch64-unknown-none-softfloat" / "release" / "Image"
        initrd = ROOT / "target" / "modules" / "aarch64" / "initramfs.cpio"
        t0 = time.monotonic()
        cmd = [
            "timeout",
            str(timeout_s),
            "qemu-system-aarch64",
            "-M",
            "virt,gic-version=3",
            "-cpu",
            os.environ.get("QEMU_CPU_ARM", "neoverse-n1"),
            "-m",
            "512M",
            "-smp",
            "4",
            "-kernel",
            str(img),
            "-initrd",
            str(initrd),
            "-append",
            "console=ttyAMA0 hk.bench_r0",
            "-nographic",
            "-serial",
            f"file:{serial}",
            "-monitor",
            "none",
        ]
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        dt = time.monotonic() - t0
        text = serial.read_text(errors="replace") if serial.exists() else ""
        if "BENCH_R0_COMPLETE" not in text:
            sys.stderr.write(
                f"bench_r0 (aarch64): missing BENCH_R0_COMPLETE (rc={proc.returncode})\n"
            )
            sys.stderr.write(text[-2000:])
            sys.exit(1)
        return parse_lines(text, prefix="arm64."), dt
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def git_head() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def format_table(
    results: dict[str, dict[str, float | int]], baseline: dict | None
) -> str:
    """Format an 80-column benchmark summary or baseline comparison table."""
    lines: list[str] = []
    if baseline is None:
        lines.append(
            f"{'Benchmark':<34} {'p50 cyc':>10} {'p95 cyc':>10} "
            f"{'p50 ns':>10} {'p95 ns':>10}"
        )
        lines.append("-" * 78)
        for name, row in results.items():
            lines.append(
                f"{name:<34} {row['p50_cyc']:>10.1f} {row['p95_cyc']:>10.1f} "
                f"{row['p50_ns']:>10.1f} {row['p95_ns']:>10.1f}"
            )
        return "\n".join(lines)

    base_map = baseline.get("results", baseline)
    lines.append(
        f"{'Benchmark':<34} {'base ns':>10} {'now ns':>10} "
        f"{'delta':>9} {'speedup':>8}"
    )
    lines.append("-" * 76)
    for name, row in results.items():
        now = float(row["p50_ns"])
        if name in base_map and float(base_map[name]["p50_ns"]) > 0:
            old = float(base_map[name]["p50_ns"])
            pct = ((now - old) / old) * 100.0
            spd = old / now if now > 0 else 0.0
            flag = " !" if pct > 5.0 else (" *" if pct < -5.0 else "")
            lines.append(
                f"{name:<34} {old:>10.1f} {now:>10.1f} "
                f"{pct:>+8.1f}% {spd:>7.2f}x{flag}"
            )
        else:
            lines.append(
                f"{name:<34} {'(new)':>10} {now:>10.1f} {'':>9} {'':>8}"
            )
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--tier",
        choices=("host", "x86_64", "aarch64", "default", "all"),
        default="default",
        help="default = host + x86_64; all = host + x86_64 + aarch64",
    )
    ap.add_argument(
        "--save", type=Path, default=TARGET_BENCH / "latest.json"
    )
    ap.add_argument("--compare", type=Path, default=None)
    ap.add_argument("--timeout", "-T", type=int, default=60)
    ap.add_argument("--no-build", action="store_true")
    args = ap.parse_args()

    results: dict[str, dict[str, float | int]] = {}
    timings: dict[str, float] = {}

    if args.tier in ("host", "default", "all"):
        r, dt = run_host()
        results.update(r)
        timings["host"] = round(dt, 2)
    if args.tier in ("x86_64", "default", "all"):
        r, dt = run_x86(args.timeout, args.no_build)
        results.update(r)
        timings["x86_64"] = round(dt, 2)
    if args.tier in ("aarch64", "all"):
        r, dt = run_aarch64(max(args.timeout, 90), args.no_build)
        results.update(r)
        timings["aarch64"] = round(dt, 2)

    if not results:
        sys.stderr.write("bench_r0: no benchmark lines captured\n")
        return 1

    baseline = json.loads(args.compare.read_text()) if args.compare else None
    print(format_table(results, baseline))
    print(f"\nWall clock: {timings}  (head={git_head()})")

    args.save.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "head": git_head(),
        "timings_sec": timings,
        "results": results,
    }
    args.save.write_text(json.dumps(payload, indent=2) + "\n")
    print(f"Saved: {args.save}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
