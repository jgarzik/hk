//! Shared test utilities for boot_tester modules

use crate::path::Path;
use core::ffi::CStr;
use core::sync::atomic::AtomicU32;

use hk_syscall::{
    CLOCK_MONOTONIC, O_RDONLY, SIGKILL, Timespec, sys_clock_gettime, sys_close, sys_kill,
    sys_nanosleep, sys_open, sys_read, sys_sched_yield, sys_wait4,
};

mod environment;
mod output;
mod setup;
pub use environment::*;
pub use output::*;
pub use setup::*;

/// Architecture page size (4 KiB on x86-64 and aarch64)
pub const PAGE: u64 = 4096;
/// Architecture page size as `usize`
pub const PAGE_USIZE: usize = PAGE as usize;

/// Read all of `path` into `buf`; bytes read or
/// a negative errno
pub fn read_file(path: &CStr, buf: &mut [u8]) -> i64 {
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        return fd;
    }
    let mut n = 0;
    while n < buf.len() {
        let r = sys_read(fd as u64, &mut buf[n..]);
        if r <= 0 {
            break;
        }
        n += r as usize;
    }
    sys_close(fd as u64);
    n as i64
}

/// A block device from /proc/partitions
#[derive(Clone, Copy)]
pub struct BlkDev {
    pub major: u32,
    pub minor: u32,
    /// Size in KiB
    pub blocks: u64,
    pub name: [u8; 32],
    pub len: usize,
}

impl BlkDev {
    pub fn name(&self) -> &[u8] {
        &self.name[..self.len]
    }

    /// "/dev/<name>"
    pub fn path(&self) -> Path {
        Path::new().with(b"/dev/").with(self.name())
    }
}

fn parse_num(f: &[u8]) -> u64 {
    f.iter()
        .take_while(|c| c.is_ascii_digit())
        .fold(0, |n, &c| n * 10 + u64::from(c - b'0'))
}

/// One data line of /proc/partitions ("major minor #blocks name")
fn parse_part_line(line: &[u8]) -> Option<BlkDev> {
    let mut f = line.split(|&c| c == b' ').filter(|s| !s.is_empty());
    let (ma, mi, bl, nm) = (f.next()?, f.next()?, f.next()?, f.next()?);
    if !ma[0].is_ascii_digit() || nm.len() > 31 {
        return None;
    }
    let mut d = BlkDev {
        major: parse_num(ma) as u32,
        minor: parse_num(mi) as u32,
        blocks: parse_num(bl),
        name: [0; 32],
        len: nm.len(),
    };
    d.name[..nm.len()].copy_from_slice(nm);
    Some(d)
}

/// Find a block device in /proc/partitions: the first whose name
/// starts with `prefix` and whose size is `blocks` KiB (0: any size)
pub fn find_blkdev(prefix: &[u8], blocks: u64) -> Option<BlkDev> {
    let mut buf = [0u8; 4096];
    let n = read_file(c"/proc/partitions", &mut buf);
    if n <= 0 {
        return None;
    }
    buf[..n as usize]
        .split(|&c| c == b'\n')
        .filter_map(parse_part_line)
        .find(|d| d.name().starts_with(prefix) && (blocks == 0 || d.blocks == blocks))
}

/// Major and minor of a user dev_t (glibc gnu_dev_major/minor)
pub fn dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32
}

pub fn dev_minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32
}

/// A kB field of a /proc file (e.g. b"SwapFree:" of /proc/meminfo,
/// b"VmSwap:" of /proc/self/status), -1 if missing
pub fn proc_kb(path: &CStr, key: &[u8]) -> i64 {
    let mut buf = [0u8; 4096];
    let n = read_file(path, &mut buf);
    if n <= 0 {
        return -1;
    }
    let Some(l) = buf[..n as usize]
        .split(|&c| c == b'\n')
        .find(|l| l.starts_with(key))
    else {
        return -1;
    };

    l[key.len()..]
        .iter()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .fold(0i64, |n, &c| n * 10 + i64::from(c - b'0'))
}

/// swapon(2) of `path`, no flags
pub fn swap_on(path: &CStr) -> i64 {
    hk_syscall::sys_swapon(path, 0)
}

/// swapoff(2) of `path`
pub fn swap_off(path: &CStr) -> i64 {
    hk_syscall::sys_swapoff(path)
}

/// SwapFree comes within `tol` kB of `want` kB, waiting up to 2 s for
/// frees still in flight; the last value seen
pub fn freeswap_within(want: i64, tol: i64) -> Result<i64, i64> {
    let ts = hk_syscall::Timespec {
        tv_sec: 0,
        tv_nsec: 10_000_000,
    };
    let mut got = -1;
    for _ in 0..200 {
        got = proc_kb(c"/proc/meminfo", b"SwapFree:");
        if (got - want).abs() <= tol {
            return Ok(got);
        }
        hk_syscall::sys_nanosleep(&ts, None);
    }
    Err(got)
}

/// The monotonic clock, in nanoseconds
pub fn now_ns() -> i64 {
    let mut t = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_clock_gettime(CLOCK_MONOTONIC, &mut t);
    t.tv_sec * 1_000_000_000 + t.tv_nsec
}

/// Let others run for `us` microseconds, without sleeping
pub fn yield_for_us(us: u64) {
    let end = now_ns() + us as i64 * 1000;
    while now_ns() < end {
        sys_sched_yield();
    }
}

/// Sleep `ms` milliseconds
pub fn sleep_ms(ms: u64) {
    let ts = Timespec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    sys_nanosleep(&ts, None);
}

/// Wait for a child whose status is irrelevant during cleanup.
pub fn wait_child(pid: i64) {
    let mut st = 0;
    while sys_wait4(pid, Some(&mut st), 0, None) == -4 {}
}

/// Kill and reap a child, never a process group on a failed fork.
pub fn reap(pid: i64) {
    if pid > 0 {
        sys_kill(pid, SIGKILL);
        wait_child(pid);
    }
}

/// Compare-and-swap on a futex word: the value found (no atomic RMW
/// from core: on arm64 it needs a libc helper boot_tester lacks)
pub fn cas(word: &AtomicU32, old: u32, new: u32) -> u32 {
    let p = word.as_ptr();
    let found: u32;
    // SAFETY: an atomic operation on a live atomic
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "lock cmpxchg dword ptr [{p}], {new:e}",
            p = in(reg) p,
            new = in(reg) new,
            inout("eax") old => found,
            options(nostack),
        );
    }
    // SAFETY: as above
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "1: ldaxr {f:w}, [{p}]",
            "   cmp {f:w}, {old:w}",
            "   b.ne 2f",
            "   stlxr {t:w}, {new:w}, [{p}]",
            "   cbnz {t:w}, 1b",
            "2: clrex",
            p = in(reg) p,
            old = in(reg) old,
            new = in(reg) new,
            f = out(reg) found,
            t = out(reg) _,
            options(nostack),
        );
    }
    found
}
