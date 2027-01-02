#!/usr/bin/env python3
"""Mutation checks: break Ring 0 / Ring 1 on purpose and require a test to fail.

Each file in `tools/mutants/*.mutant` describes one deliberate break:

    # Why this break matters.
    scenario: x86_64        # host | x86_64 | aarch64 (a module: host only)
    fails: MOV_SS_DB        # test name token or `scenario`
    file: kernel/arch/x86_64/entry.rs
    replace: idt_stub!(exception_handler_1, 1, 0, db_common);
    with: idt_stub!(exception_handler_1, 1, 0, idt_common);

Optional fields:
    panics: <text>          # the test (`fails`) cannot report: the kernel
                            # panics, with this text in its message
    occurrence: N           # 1-based matching line (default 1)
    filter: <substr>        # cargo test filter for `scenario: host`
    arch: aarch64           # host test arch (`x86_64` default, or `aarch64`)
    mode: r0 | r1 | full    # boot_tester subset (default: r0 -> hk.r0_test)
    cmdline: <args>         # explicit boot_tester kernel cmdline override
    full: true              # legacy alias for `mode: full`

Usage: mutants.py [--jobs N] [--ring r0|r1] [name_or_glob...]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MUTANTS = ROOT / "tools" / "mutants"
WORKTREES = ROOT / "target" / "mutant-worktrees"

# The whole boot_tester (make check's own limit)
FULL_BOOT_TIMEOUT = 600
# Fast Ring 1 boot subset (allows TCG headroom on aarch64)
R1_BOOT_TIMEOUT = 120
VALID_MODES = ("r0", "r1", "full")

sys.path.insert(0, str(ROOT / "tools"))
import check_boot  # noqa: E402


def default_jobs() -> int:
    """Bounded worker count (~25% of host CPUs) so the host stays responsive."""
    env = os.environ.get("MUTANT_JOBS")
    if env:
        return max(1, int(env))
    cpus = os.cpu_count() or 1
    return min(4, max(1, cpus // 4))


def parse(path: Path) -> dict[str, str]:
    """Parse one `.mutant` specification file."""
    fields: dict[str, str] = {}
    for line in path.read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        key, _, value = line.partition(":")
        fields[key] = value[1:] if value.startswith(" ") else value
    missing = {"scenario", "fails", "file"} - fields.keys()
    if missing or ("remove" in fields) == ("replace" in fields):
        raise ValueError(
            f"{path.name}: needs scenario, fails, file and one of remove/replace"
        )
    if "replace" in fields and "with" not in fields:
        raise ValueError(f"{path.name}: replace needs with")
    if fields["scenario"] not in ("host", "x86_64", "aarch64"):
        raise ValueError(f"{path.name}: invalid scenario {fields['scenario']!r}")
    if "mode" in fields:
        if fields["mode"] not in VALID_MODES:
            raise ValueError(f"{path.name}: invalid mode {fields['mode']!r}")
        if "full" in fields:
            raise ValueError(f"{path.name}: cannot specify both mode and full")
    if in_module(fields) and fields["scenario"] != "host":
        # It would pass for a mutant that no test catches
        raise ValueError(f"{path.name}: boots reuse the prebuilt modules")
    return fields


def in_module(fields: dict[str, str]) -> bool:
    """Whether the mutant is in a loadable module."""
    return fields["file"].startswith("modules/")


def mutate(text: str, fields: dict[str, str], name: str) -> str:
    """Apply the mutation in `fields` to `text` and return the mutated text."""
    target = fields.get("remove", fields.get("replace", ""))
    lines = text.split("\n")
    matches = [i for i, line in enumerate(lines) if line == target]
    occurrence = int(fields.get("occurrence", "1"))
    if len(matches) < occurrence:
        raise ValueError(
            f"{name}: {fields['file']} has {len(matches)} lines equal to "
            f"{target!r}, not {occurrence}"
        )
    at = matches[occurrence - 1]
    if "remove" in fields:
        lines[at : at + 1] = []
    else:
        lines[at : at + 1] = [fields["with"]]
    return "\n".join(lines)


def evidence(lines: list[str]) -> str:
    """What did fail: FAIL lines or a panic's message, else the last line."""
    bad = [line for line in lines if "FAIL" in line or "Message: " in line]
    shown = list(dict.fromkeys(bad))[:4] or lines[-1:]
    return "; ".join(line.strip()[:120] for line in shown)


def check_panic(text: str, ok: bool, lines: list[str]) -> tuple[bool, str]:
    """Whether the kernel panicked with `text` in its message."""
    messages = [line for line in lines if "Message: " in line]
    if not ok and any(text in line for line in messages):
        return True, f"caught (panic: {text})"
    if not ok:
        return False, f"NOT CAUGHT (no panic {text!r}): {evidence(lines)}"
    return False, f"SURVIVED (no panic {text!r})"


def check_caught(
    fields: dict[str, str], ok: bool, output: str
) -> tuple[bool, str]:
    """Determine whether a mutant was caught by the expected test/failure."""
    fails = fields["fails"]
    if fails == "scenario":
        if not ok:
            return True, "caught (scenario failed as expected)"
        return False, "SURVIVED (scenario unexpectedly passed)"
    # Its name alone is not enough: it is also in "NAME:OK"
    lines = output.splitlines()
    if "panics" in fields:
        return check_panic(fields["panics"], ok, lines)
    if not ok and any(fails in line and "FAIL" in line for line in lines):
        return True, f"caught ({fails} failed)"
    if not ok:
        return False, f"NOT CAUGHT (not by {fails}): {evidence(lines)}"
    return False, f"SURVIVED ({fails} did not fail)"


def boot_mode(fields: dict[str, str]) -> str:
    """Resolve the boot mode (`r0`, `r1`, or `full`) from mutant fields."""
    if "mode" in fields:
        return fields["mode"]
    if fields.get("full", "").lower() == "true":
        return "full"
    return "r0"


def boot_cmdline(fields: dict[str, str]) -> str:
    """Extra boot_tester cmdline tokens for a boot mutant."""
    if "cmdline" in fields:
        return fields["cmdline"]
    mode = boot_mode(fields)
    if mode == "r1":
        return "hk.r1_test"
    if mode == "full":
        return ""
    return "hk.r0_test"


def boot_timeout(
    fields: dict[str, str], fast: int, r1_fast: int = R1_BOOT_TIMEOUT
) -> int:
    """Seconds for a boot based on mode (`r0`, `r1`, or `full`)."""
    mode = boot_mode(fields)
    if mode == "full":
        return FULL_BOOT_TIMEOUT
    if mode == "r1":
        return r1_fast
    return fast


def select_names(
    available: list[str], patterns: list[str], ring: str | None = None
) -> list[str]:
    """Select mutant stems by optional `--ring` prefix and name/glob filters."""
    pool = available
    if ring:
        prefix = f"{ring}-"
        pool = [n for n in pool if n.startswith(prefix)]
    if not patterns:
        return pool
    selected: list[str] = []
    seen: set[str] = set()
    for raw in patterns:
        pat = raw.removesuffix(".mutant")
        if any(ch in pat for ch in "*?["):
            matches = [n for n in pool if fnmatch.fnmatchcase(n, pat)]
            if not matches:
                raise ValueError(f"no mutants match pattern {raw!r}")
        else:
            matches = [pat]
        for m in matches:
            if m not in seen:
                seen.add(m)
                selected.append(m)
    return selected


def build_env(parallel_workers: int, timeout_s: int) -> dict[str, str]:
    env = dict(os.environ)
    env["BOOT_TEST_TIMEOUT"] = str(timeout_s)
    if parallel_workers > 1:
        env.setdefault("CARGO_BUILD_JOBS", "2")
    return env


def run_host_mutant(
    name: str, fields: dict[str, str], wt: Path, env: dict[str, str]
) -> tuple[bool, str]:
    """Run a `scenario: host` mutant via cargo test."""
    test_arch = fields.get("arch", "x86_64")
    # As `make test` runs them
    area, args = ("modules", "--lib") if in_module(fields) else ("kernel", "-phk-kernel")
    cmd = ["cargo", "test", args]
    run_env = dict(env)
    if test_arch == "aarch64":
        run_env.pop("QEMU_CPU", None)
        run_env["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"] = (
            "aarch64-linux-gnu-gcc"
        )
        run_env["QEMU_LD_PREFIX"] = "/usr/aarch64-linux-gnu"
        cmd += ["--target", "aarch64-unknown-linux-gnu"]
    filt = fields.get("filter", "")
    if filt:
        cmd.append(filt)
    proc = subprocess.run(
        cmd, cwd=wt / area, capture_output=True, text=True, env=run_env
    )
    out = proc.stdout + "\n" + proc.stderr
    if proc.returncode != 0 and "could not compile" in out:
        return False, f"did not compile:\n{proc.stderr[-1000:]}"
    return check_caught(fields, proc.returncode == 0, out)


def build_x86_iso(wt: Path, cmdline: str, env: dict[str, str]) -> tuple[bool, str]:
    """Build only hk-kernel (x86-64) and assemble the ISO reusing prebuilt user/modules."""
    b = subprocess.run(
        [
            "cargo",
            "build",
            "-p",
            "hk-kernel",
            "--target",
            "x86_64-unknown-none",
            "--release",
        ],
        cwd=wt / "kernel",
        capture_output=True,
        text=True,
        env=env,
    )
    if b.returncode != 0:
        return False, f"build failed:\n{b.stderr[-1000:]}"

    elf = wt / "target" / "x86_64-unknown-none" / "release" / "kernel"
    symvers = wt / "target" / "x86_64-unknown-none" / "Module.symvers"
    crc = subprocess.run(
        [sys.executable, "tools/genmodcrc.py", "patch-kernel", str(elf), "--symvers", str(symvers)],
        cwd=wt,
        capture_output=True,
        text=True,
        env=env,
    )
    if crc.returncode != 0:
        return False, f"genmodcrc failed:\n{crc.stderr[-1000:]}"

    iso_boot = wt / "target" / "iso" / "boot"
    grub_dir = iso_boot / "grub"
    grub_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["objcopy", "--strip-debug", str(elf), str(iso_boot / "kernel")],
        cwd=wt,
        check=True,
        capture_output=True,
    )
    initramfs = iso_boot / "initramfs.cpio"
    with initramfs.open("wb") as out:
        for part in (
            wt / "target" / "user" / "initramfs-x86_64.cpio",
            wt / "target" / "modules" / "x86_64" / "modules.cpio",
        ):
            out.write(part.read_bytes())

    grub_cfg = (wt / "boot" / "grub.cfg").read_text()
    extra = f" virtio_blk.poll_queues=1 {cmdline}".rstrip()
    lines = []
    for line in grub_cfg.splitlines():
        if "multiboot2 /boot/kernel " in line:
            line = line + extra
        lines.append(line)
    (grub_dir / "grub.cfg").write_text("\n".join(lines) + "\n")

    iso_path = wt / "target" / "hk-x86_64.iso"
    mk = subprocess.run(
        ["grub-mkrescue", "-o", str(iso_path), str(wt / "target" / "iso")],
        cwd=wt,
        capture_output=True,
        text=True,
        env=env,
    )
    if mk.returncode != 0:
        return False, f"grub-mkrescue failed:\n{mk.stderr[-1000:]}"
    return True, ""


def build_arm_image(wt: Path, env: dict[str, str]) -> tuple[bool, str]:
    """Build only hk-kernel (aarch64) Image reusing prebuilt user-arm/modules-arm."""
    b = subprocess.run(
        [
            "cargo",
            "build",
            "-p",
            "hk-kernel",
            "--target",
            "aarch64-unknown-none-softfloat",
            "--release",
        ],
        cwd=wt / "kernel",
        capture_output=True,
        text=True,
        env=env,
    )
    if b.returncode != 0:
        return False, f"build-arm failed:\n{b.stderr[-1000:]}"

    elf = wt / "target" / "aarch64-unknown-none-softfloat" / "release" / "kernel"
    img = wt / "target" / "aarch64-unknown-none-softfloat" / "release" / "Image"
    symvers = wt / "target" / "aarch64-unknown-none-softfloat" / "Module.symvers"
    crc = subprocess.run(
        [sys.executable, "tools/genmodcrc.py", "patch-kernel", str(elf), "--symvers", str(symvers)],
        cwd=wt,
        capture_output=True,
        text=True,
        env=env,
    )
    if crc.returncode != 0:
        return False, f"genmodcrc failed:\n{crc.stderr[-1000:]}"
    oc = subprocess.run(
        ["aarch64-linux-gnu-objcopy", "-O", "binary", str(elf), str(img)],
        cwd=wt,
        capture_output=True,
        text=True,
        env=env,
    )
    if oc.returncode != 0:
        return False, f"objcopy failed:\n{oc.stderr[-1000:]}"
    return True, ""


def run_boot_mutant(
    name: str, fields: dict[str, str], wt: Path, env: dict[str, str]
) -> tuple[bool, str]:
    """Build and boot a `x86_64` or `aarch64` mutant under QEMU."""
    arch = fields["scenario"]
    log_dir = wt / "target" / "qemu" / name
    log_dir.mkdir(parents=True, exist_ok=True)
    run_env = dict(env)
    run_env["QEMU_LOG_DIR"] = str(log_dir)
    cmdline = boot_cmdline(fields)
    if cmdline:
        run_env["HK_CMDLINE"] = f"virtio_blk.poll_queues=1 {cmdline}"

    if arch == "x86_64":
        ok_b, err = build_x86_iso(wt, cmdline, run_env)
        if not ok_b:
            return False, err
        timeout = int(run_env["BOOT_TEST_TIMEOUT"])
        subprocess.run(
            ["./run-qemu.sh", "-t", "-T", str(timeout)],
            cwd=wt,
            capture_output=True,
            text=True,
            env=run_env,
        )
        serial_path = log_dir / "serial.log"
    else:
        ok_b, err = build_arm_image(wt, run_env)
        if not ok_b:
            return False, err
        timeout = int(run_env["BOOT_TEST_TIMEOUT"])
        subprocess.run(
            ["./run-qemu.sh", "--arch", "arm", "-t", "-T", str(timeout)],
            cwd=wt,
            capture_output=True,
            text=True,
            env=run_env,
        )
        serial_path = log_dir / "serial_arm.log"

    raw = serial_path.read_bytes() if serial_path.exists() else b""
    reason = check_boot.failure(arch, raw)
    shutil.rmtree(log_dir, ignore_errors=True)
    ok = reason is None
    text = raw.decode(errors="replace") + (f"\n{reason}" if reason else "")
    return check_caught(fields, ok, text)


def setup_worktree(wt: Path) -> None:
    """Create a detached git worktree sharing prebuilt user/modules artifacts."""
    subprocess.run(
        ["git", "worktree", "add", "--detach", str(wt), "HEAD"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    wt_target = wt / "target"
    wt_target.mkdir(parents=True, exist_ok=True)
    for item in ("user", "modules", "vfat.img", "disk.img"):
        src = ROOT / "target" / item
        dst = wt_target / item
        if src.exists() and not dst.exists():
            dst.symlink_to(src)


def remove_worktree(wt: Path) -> None:
    subprocess.run(
        ["git", "worktree", "remove", "--force", str(wt)],
        cwd=ROOT,
        capture_output=True,
    )
    shutil.rmtree(wt, ignore_errors=True)


def run_one(
    name: str,
    wt: Path,
    parallel_workers: int,
    timeout_s: int,
    r1_timeout_s: int = R1_BOOT_TIMEOUT,
) -> tuple[str, bool, str, float]:
    t0 = time.monotonic()
    fields = parse(MUTANTS / f"{name}.mutant")
    source = wt / fields["file"]
    original = source.read_bytes()
    env = build_env(
        parallel_workers, boot_timeout(fields, timeout_s, r1_timeout_s)
    )
    try:
        source.write_text(mutate(original.decode(), fields, name))
        if fields["scenario"] == "host":
            caught, msg = run_host_mutant(name, fields, wt, env)
        else:
            caught, msg = run_boot_mutant(name, fields, wt, env)
    finally:
        source.write_bytes(original)
    return name, caught, msg, time.monotonic() - t0


def ensure_prereqs(names: list[str]) -> None:
    """Ensure shared user/modules/disk artifacts exist before spawning workers."""
    scenarios = {parse(MUTANTS / f"{n}.mutant")["scenario"] for n in names}
    targets: list[str] = []
    if "x86_64" in scenarios:
        targets += ["user", "modules", "vfat-image", "disk-image"]
    if "aarch64" in scenarios:
        targets += ["user-arm", "modules-arm", "vfat-image", "disk-image"]
    if targets:
        # Deduplicate preserving order
        uniq = list(dict.fromkeys(targets))
        subprocess.run(["make", "--no-print-directory", *uniq], cwd=ROOT, check=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jobs", "-j", type=int, default=default_jobs())
    ap.add_argument("--timeout", "-T", type=int, default=45,
                    help="seconds for an hk.r0_test boot")
    ap.add_argument("--r1-timeout", type=int, default=R1_BOOT_TIMEOUT,
                    help="seconds for an hk.r1_test boot")
    ap.add_argument("--ring", choices=("r0", "r1"), default=None,
                    help="run only mutants with the given ring prefix")
    ap.add_argument("names", nargs="*")
    args = ap.parse_args()

    available = sorted(p.stem for p in MUTANTS.glob("*.mutant"))
    try:
        names = select_names(available, args.names, args.ring)
    except ValueError as e:
        sys.exit(f"mutants: {e}")

    if not names:
        sys.exit("mutants: no .mutant files found")

    ensure_prereqs(names)

    # Clean stale worktrees first
    if WORKTREES.exists():
        for child in WORKTREES.iterdir():
            remove_worktree(child)
        shutil.rmtree(WORKTREES, ignore_errors=True)
    WORKTREES.mkdir(parents=True, exist_ok=True)

    jobs = max(1, min(args.jobs, len(names)))
    workers = [WORKTREES / f"w{i}" for i in range(jobs)]
    lock = threading.Lock()
    free_wts = list(workers)

    def worker_run(name: str) -> tuple[str, bool, str, float]:
        with lock:
            wt = free_wts.pop()
        try:
            return run_one(name, wt, jobs, args.timeout, args.r1_timeout)
        finally:
            with lock:
                free_wts.append(wt)

    survived = 0
    try:
        for wt in workers:
            setup_worktree(wt)
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            futs = [pool.submit(worker_run, n) for n in names]
            for fut in concurrent.futures.as_completed(futs):
                name, caught, msg, dt = fut.result()
                tag = "PASS" if caught else "FAIL"
                print(f"[{tag}] {name:<36} ({dt:4.1f}s) {msg}", flush=True)
                if not caught:
                    survived += 1
    finally:
        for wt in workers:
            remove_worktree(wt)
        shutil.rmtree(WORKTREES, ignore_errors=True)
        subprocess.run(["git", "worktree", "prune"], cwd=ROOT, capture_output=True)

    total = len(names)
    print(f"\nMutants: {total - survived}/{total} caught")
    return 1 if survived else 0


if __name__ == "__main__":
    raise SystemExit(main())
