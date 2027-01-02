//! Boot tester - Thin orchestrator for kernel test suite
//!
//! Runs every suite of the subsystem directories (fs/, net/, ...) in order

#![no_std]
#![no_main]

mod aio;
mod arch;
mod bench_r0;
mod blk;
mod exec;
mod fs;
mod harness;

mod helpers;
mod io;
mod ipc;
mod mem;
mod mm;
mod mount;
mod net;
mod ns;
mod path;
mod proc;
mod process;
mod signal;
mod thread;
mod time;
mod uring;

use core::panic::PanicInfo;

use hk_syscall::{
    LINUX_REBOOT_CMD_POWER_OFF, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, TCSBRK, sys_exit,
    sys_exit_group, sys_getpid, sys_ioctl, sys_reboot,
};

use helpers::{
    dev_setup, fail_count, fs_setup, host_mode, init_host_mode, loopback_up, print, print_num,
    println, thp_setup,
};

/// The program's entry point
///
/// # Safety
/// Only the kernel starts it, with the initial stack.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "xor ebp, ebp",
        "and rsp, -16",
        "call {main}",
        "ud2",
        main = sym rust_start,
    )
}

/// The program's entry point
///
/// # Safety
/// Only the kernel starts it, with the initial stack.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "mov x29, xzr",
        "mov x30, xzr",
        "bl {main}",
        "brk 0",
        main = sym rust_start,
    )
}

extern "C" fn rust_start() -> ! {
    // The suite mounts filesystems, manipulates devices and powers off the VM.
    if sys_getpid() != 1 {
        println(b"boot_tester requires PID 1");
        sys_exit_group(1);
    }
    init_host_mode();

    println(b"=== hk Boot Tester ===");
    if host_mode() {
        println(b"(host mode: running on a non-hk kernel)");
    }
    fs_setup();
    thp_setup();
    dev_setup();
    loopback_up();
    println(b"");

    // Run all test categories (or Ring 0 bench / fast subset / CI shard)
    if cmdline_has(b"hk.bench_r0") {
        bench_r0::run();
    } else if cmdline_has(b"hk.r0_test") {
        run_r0_tests();
    } else if cmdline_has(b"hk.r1_test") {
        run_r1_tests();
    } else if cmdline_has(b"hk.net_test") {
        hk_syscall::sys_setsid();
        net::run_tests();
    } else if let Some((shard, total)) = cmdline_shard() {
        run_sharded_tests(shard, total, cmdline_has(b"hk.no_net"));
    } else {
        run_all_tests();
    }

    // Print final marker
    println(b"");
    println(b"BOOT_COMPLETE");

    if host_mode() {
        print(b"Host mode: ");
        print_num(i64::from(fail_count()));
        println(b" failed checks"); // must not itself contain "FAIL"
    }

    // Shutdown the system via ACPI S5, the console drained first
    // (tcdrain): the kernel's power-off message must not land inside
    // the output still queued for the serial port
    println(b"Powering off...");
    sys_ioctl(1, TCSBRK, 1);
    sys_reboot(
        LINUX_REBOOT_MAGIC1,
        LINUX_REBOOT_MAGIC2,
        LINUX_REBOOT_CMD_POWER_OFF,
    )
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    helpers::print_panic(info);
    sys_exit(1);
}

/// Read `/proc/cmdline` into `buf` and return the byte count.
fn read_cmdline(buf: &mut [u8]) -> Option<usize> {
    let fd = hk_syscall::sys_open(c"/proc/cmdline", hk_syscall::O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    let n = hk_syscall::sys_read(fd as u64, buf);
    hk_syscall::sys_close(fd as u64);
    if n <= 0 {
        return None;
    }
    Some(n as usize)
}

/// Return true if `/proc/cmdline` contains the whitespace-separated word `flag`.
fn cmdline_has(flag: &[u8]) -> bool {
    let mut buf = [0u8; 512];
    let Some(n) = read_cmdline(&mut buf) else {
        return false;
    };
    buf[..n]
        .split(|&b| b == b' ' || b == b'\n' || b == b'\t')
        .any(|w| w == flag)
}

/// Parse an ASCII decimal integer.
fn parse_usize(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut v = 0usize;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(usize::from(b - b'0'))?;
    }
    Some(v)
}

/// Parse `hk.shard=K/N` (1-indexed `1 <= K <= N`) from `/proc/cmdline`.
/// Returns `(K - 1, N)` when present and valid.
fn cmdline_shard() -> Option<(usize, usize)> {
    let mut buf = [0u8; 512];
    let n = read_cmdline(&mut buf)?;
    for word in buf[..n].split(|&b| b == b' ' || b == b'\n' || b == b'\t') {
        if let Some(rest) = word.strip_prefix(b"hk.shard=") {
            let slash = rest.iter().position(|&b| b == b'/')?;
            let k = parse_usize(&rest[..slash])?;
            let total = parse_usize(&rest[slash + 1..])?;
            if k >= 1 && total >= 1 && k <= total {
                return Some((k - 1, total));
            }
        }
    }
    None
}

/// Fast Ring 0 verification subset (`hk.r0_test` on the kernel command line):
/// exercises fault/trap/exception, uaccess, seccomp entry, prctl/CR4.TSD, and
/// FP/SIMD context-switch preservation in a few seconds for rapid Ring 0 tests.
fn run_r0_tests() {
    signal::r0_tests();
    io::r0_tests();
    process::r0_tests();
    arch::r0_tests();
}

/// Fast Ring 1 verification subset (`hk.r1_test` on the kernel command line):
/// exercises signals, ptrace regsets, futexes/PI futexes, scheduler/RCU/rusage,
/// exec `RLIMIT_AS`, `/proc/<pid>/mem`, and Ring 1 soak suites in seconds for
/// rapid Ring 1 mutation testing.
fn run_r1_tests() {
    hk_syscall::sys_setsid();
    signal::r1_tests();
    ipc::r1_tests();
    process::r1_tests();
    exec::r1_tests();
    proc::r1_tests();
    mm::r1_tests();
}

/// Ordered subsystem suites. Init-only checks precede stress and driver
/// lifecycle tests; disk and async I/O precede hot removal (`blk::drivers`),
/// and external workloads run last.
const ALL_SUITES: &[fn()] = &[
    io::stdio,
    fs::initial,
    mount::run_tests,
    proc::devices,
    process::init,
    time::clocks,
    fs::run_tests,
    proc::run_tests,
    exec::run_tests,
    signal::run_tests,
    arch::cpu,
    ipc::run_tests,
    mm::run_tests,
    io::run_tests,
    process::run_tests,
    ns::run_tests,
    blk::run_tests,
    mm::pressure,
    uring::run_tests,
    aio::run_tests,
    net::run_tests,
    process::drivers,
    blk::drivers,
    io::terminal,
    arch::thread_state,
    io::events,
    time::run_tests,
    signal::tracing,
    process::stress,
    io::faults,
    exec::workloads,
    arch::privileged,
];

/// Index of `process::init` in [`ALL_SUITES`], which verifies initial
/// pgid/sid == 0 and then calls `setsid()` to move PID 1 to session/pgrp 1.
const PROCESS_INIT_IDX: usize = 4;

/// Index of `net::run_tests` in [`ALL_SUITES`], skipped by `hk.no_net` when
/// networking runs in its own dedicated `hk.net_test` shard.
const NET_TESTS_IDX: usize = 20;

fn run_all_tests() {
    for suite in ALL_SUITES {
        suite();
    }
}

fn run_sharded_tests(shard: usize, total: usize, skip_net: bool) {
    // Shards that do not run `process::init` establish session/pgrp 1 up front
    // so suites like `SETPGID_CHILD` and `AUTOFS_DIRECT` see pgid != 0.
    if PROCESS_INIT_IDX % total != shard {
        hk_syscall::sys_setsid();
    }
    for (idx, suite) in ALL_SUITES.iter().enumerate() {
        if skip_net && idx == NET_TESTS_IDX {
            continue;
        }
        if idx % total == shard {
            suite();
        }
    }
}
