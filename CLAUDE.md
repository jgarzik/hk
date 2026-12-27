# CLAUDE.md

hk: stable-Rust (no nightly) no_std SMP kernel, x86-64 + aarch64, Linux syscall ABI. Four top-level Cargo areas share one repo-root `target/` (no `src/` dirs): `abi/` (`hk-abi` zero-dep leaf crate shared by kernel and modules), `kernel/` (resident image), `modules/` (unconditional loadable `.ko` modules, zero dependency on `hk-kernel`), and `user/` (userspace test binaries). Core hardware code goes in `kernel/arch/` or `kernel/hw/`; generic layers stay out of `kernel/hw/`. Architecture: `DESIGN.md`. Directories spill: split past ~40 files, never a near-empty one.

## Mission
- Fast Linux-compatible kernel for modern multi-core 64-bit machines (`x86-64`, `aarch64`). Run 100% of *useful* Linux programs, not 100% of Linux's legacy surface. Modern hardware only; targets: QEMU/virtio, Dell OptiPlex 3020.
- Syscalls, `ioctl`s, `/proc`, `/sys`: pragmatic, workload-driven subset (what modern Debian and real programs need).
- Micro-macrokernel, no Kconfig: keep the built-in kernel minimal (arch, core subsystems, essential virtual filesystems) and conditional compilation near zero. Hardware drivers belong in a separate subtree built unconditionally as loadable `.ko` modules (never compiled into the kernel).
- Dual-stack networking (IPv4 + IPv6): no single-family assumptions in shared net layers.
- No users yet: redesign internals freely (no compat shims) if `doc/LOCKING.md` stays correct. Linux ABI/semantics are binding.

## Build / verify
- Makefile targets only (bare cargo lacks `--target`). `kernel/`, `modules/`, and `user/` are separate Cargo areas with isolated subdirs under `target/`; setup: `DEVELOPMENT.md`.
- Done = `make gate` (`tools/gate.sh`) prints GATE-OK: steps `fmt-check unsafe-check clippy clippy-arm clippy-lockdep clippy-arm-lockdep test test-arm test-debian` (warning-free; `-lockdep` = that target with `CLIPPY_FEATURES=--features lockdep`, not a target), then `check check-uefi check-arm check-linux check-linux-arm check-linux-ci check-linux-arm-ci check-debian check-debian-arm` in parallel (`-ci`: CI's reference Linux, Ubuntu `CI_UBUNTU`). `check*` pass = `BOOT_COMPLETE` followed by shutdown, no `FAIL`, `KERNEL PANIC` or busy-inode warning in `target/qemu/serial{,_arm}.log` (`QEMU_LOG_DIR`, per tree). `check-linux*` PASS is cached by input hash; `LINUX_NOCACHE=1` reruns.
- `check-linux*` run the same `user/boot_tester` as init on real Linux: tests must pass on BOTH; Linux defines expected behavior. `check-debian{,-arm}` compares Debian trixie through L7 (systemd) against Linux. `DEBIAN_NOCACHE=1` rebuilds the images and reruns both lanes. Use `helpers::host_mode()` and `helpers::skip()` for genuine environment differences. Keep a reason with every skip.

## Rules
- Minimal `#[cfg]` (no Kconfig, no subsystem/driver feature flags): restrict conditional compilation (`#[cfg]`) to `kernel/arch/mod.rs`, `#[cfg(test)]`, and narrow debug checks (`lockdep`, `mmcheck`). Generic code calls arch callbacks in `kernel/arch/{x86_64,aarch64}/`; no scattered `#[cfg(target_arch)]` gating logic. Narrow lint-only `#[cfg_attr(target_arch = ..., expect(dead_code, reason = ...))]` is permitted on generic helpers or uapi constants compiled on both arches when only one arch calls them (so the private-root dead-code gate stays active on the calling arch). `aarch64`: modern syscalls only; numbers are per-arch.
- New syscall or regression: extend the owning behavior suite in `user/boot_tester/` and update `doc/SYSCALLS.md` for syscall changes. Register new suites in their nearest `mod.rs`. Keep `main.rs` for boot phases. Use `harness` for verdicts and isolation, and `helpers` for shared support. See DEVELOPMENT.md for ordering and verification.
- Keep host unit tests with the code they exercise. Extract large groups into a private `tests` child module. Test host tooling in `tools/tests/` (`make test-debian`).
- Locking is top priority. Read `doc/LOCKING.md` first. Mimic Linux lock order/semantics (i_rwsem, mmap_lock, rename_lock, sk_lock, RTNL…); document any deviation there. IRQ-reachable state → `IrqSpinlock`; no `Mutex`/`RwLock` in IRQ context; never sleep under a spinlock. Each new/changed lock: IRQ class + order position, `doc/LOCKING.md` updated in the SAME commit. Cycles and sleep-under-spin are critical bugs.
- Prefer per-CPU structures (state, queues, caches, counters, allocators); justify globals. Per-CPU still needs IRQ/preempt discipline and barriers for cross-CPU reads.
- Small functions, short Linux-style names (`tcp_rcv`, `fib::lookup`). Design/style: `doc/STYLE.md`.
- `unsafe`: `doc/UNSAFE.md` (wrapper first, `// SAFETY:` on every block, `# Safety` on every unsafe fn, no `static mut`, no refs into device memory). A safe fn that can cause UB is a bug.
- `user/boot_tester` is no_std, provides its own `mem*`/`bcmp`.
- Gate the tip of a series. Small, logical commits. Develop privately, publish a curated series; fixes for gate or review findings go on top. A repro test lands with or after its fix.

## Known issues, plan
`BUGS.md`; phase order and scope: `doc/ROADMAP.md`.
