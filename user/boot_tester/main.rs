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
    println,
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
    dev_setup();
    loopback_up();
    println(b"");

    // Run all test categories (or Ring 0 bench / fast Ring 0 test subset)
    if cmdline_has(b"hk.bench_r0") {
        bench_r0::run();
    } else if cmdline_has(b"hk.r0_test") {
        run_r0_tests();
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

/// Return true if `/proc/cmdline` contains the whitespace-separated word `flag`.
fn cmdline_has(flag: &[u8]) -> bool {
    let fd = hk_syscall::sys_open(c"/proc/cmdline", hk_syscall::O_RDONLY, 0);
    if fd < 0 {
        return false;
    }
    let mut buf = [0u8; 512];
    let n = hk_syscall::sys_read(fd as u64, &mut buf);
    hk_syscall::sys_close(fd as u64);
    if n <= 0 {
        return false;
    }
    buf[..n as usize]
        .split(|&b| b == b' ' || b == b'\n' || b == b'\t')
        .any(|w| w == flag)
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

/// Init-only checks precede stress and driver lifecycle tests. Keep disk
/// and async I/O ahead of hot removal, and external workloads last.
fn run_all_tests() {
    io::stdio();
    fs::initial();
    mount::run_tests();
    proc::devices();
    process::init();
    time::clocks();
    fs::run_tests();
    proc::run_tests();
    exec::run_tests();
    signal::run_tests();
    arch::cpu();
    ipc::run_tests();
    mm::run_tests();
    io::run_tests();
    process::run_tests();
    ns::run_tests();
    blk::run_tests();
    mm::pressure();
    uring::run_tests();
    aio::run_tests();
    net::run_tests();
    process::drivers();
    blk::drivers();
    io::terminal();
    arch::thread_state();
    io::events();
    time::run_tests();
    signal::tracing();
    process::stress();
    io::faults();
    exec::workloads();
    arch::privileged();
}
