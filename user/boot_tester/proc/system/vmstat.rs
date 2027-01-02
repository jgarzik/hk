//! /proc/vmstat (Linux mm/vmstat.c)
//!
//! - PROC_VMSTAT: pgfault rises by at least the pages just written for
//!   the first time, pgpgin by at least the kB just read from a disk past
//!   the page cache
//! - MAJFLT_FILE: a fault that has to read a mapped disk is major, in
//!   /proc/self/stat and pgmajfault; one that finds the page cached is not

use crate::harness::{fail_why, pass};
use crate::helpers::*;
use hk_syscall::Space;
use hk_syscall::*;

/// The line "`key` <n>" of /proc/vmstat
pub fn counter(key: &[u8]) -> i64 {
    let mut buf = [0u8; 16384];
    let n = read_file(c"/proc/vmstat", &mut buf).max(0) as usize;
    buf[..n]
        .split(|&c| c == b'\n')
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(b" "))
        .and_then(|v| core::str::from_utf8(v).ok()?.parse().ok())
        .unwrap_or(-1)
}

const PAGES: u64 = 64;

/// What went wrong, with its value
type Why = (&'static [u8], i64);

/// Write `PAGES` new pages
fn fault() -> Result<(), Why> {
    let mut vm = Space::new();
    let len = PAGES * 4096;
    let rw = PROT_READ | PROT_WRITE;
    let p = vm.mmap(0, len, rw, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 {
        return Err((b"mmap", p));
    }
    for i in 0..PAGES {
        vm.put::<u8>(p as u64 + i * 4096, 1);
    }
    vm.munmap(p as u64, len);
    Ok(())
}

/// Read 4kB of the first disk with O_DIRECT; false without one (the
/// reference VM may have none)
fn read_disk() -> Result<bool, Why> {
    #[repr(align(4096))]
    struct Page([u8; 4096]);
    let mut page = Page([0; 4096]);
    let fd = sys_open(c"/dev/vda", O_RDONLY | O_DIRECT, 0);
    if fd < 0 {
        return if host_mode() {
            Ok(false)
        } else {
            Err((b"open disk", fd))
        };
    }
    let n = sys_pread64(fd as i32, &mut page.0[..4096], 0);
    sys_close(fd as u64);
    if n == 4096 {
        Ok(true)
    } else {
        Err((b"read disk", n))
    }
}

fn counts() -> Result<(), Why> {
    let (faults, inkb) = (counter(b"pgfault"), counter(b"pgpgin"));
    if faults < 0 || inkb < 0 || counter(b"nr_free_pages") <= 0 {
        return Err((b"lines", faults.min(inkb)));
    }
    fault()?;
    let d = counter(b"pgfault") - faults;
    if d < PAGES as i64 {
        return Err((b"pgfault rose by", d));
    }
    if read_disk()? {
        let d = counter(b"pgpgin") - inkb;
        if d < 4 {
            return Err((b"pgpgin rose by", d));
        }
    }
    Ok(())
}

/// This process's major faults
pub fn majflt() -> i64 {
    stat_field(12)
}

/// This process's minor faults
pub fn minflt() -> i64 {
    stat_field(10)
}

/// Field `n` of /proc/self/stat (proc_pid_stat(5)), one after the name
fn stat_field(n: usize) -> i64 {
    let mut buf = [0u8; 512];
    let len = read_file(c"/proc/self/stat", &mut buf).max(0) as usize;
    let comm_end = buf[..len].iter().rposition(|&c| c == b')').unwrap_or(0);
    buf[comm_end..len]
        .split(|&c| c == b' ')
        .nth(n - 2)
        .and_then(|v| core::str::from_utf8(v).ok()?.parse().ok())
        .unwrap_or(-1)
}

/// Major faults of a read of /dev/vda's megabyte `MB` through a new
/// mapping: (this process's, pgmajfault's)
fn map_disk(fd: i64) -> Result<(i64, i64), Why> {
    let mut vm = Space::new();
    const MB: u64 = 3 << 20;
    let p = vm.mmap(0, 4096, PROT_READ, MAP_SHARED, fd as i32, MB);
    if p < 0 {
        return Err((b"mmap disk", p));
    }
    let (own, all) = (majflt(), counter(b"pgmajfault"));
    vm.get::<u8>(p as u64);
    let d = (majflt() - own, counter(b"pgmajfault") - all);
    vm.munmap(p as u64, 4096);
    Ok(d)
}

fn major_faults() -> Result<(), Why> {
    const POSIX_FADV_DONTNEED: i32 = 4;
    let fd = sys_open(c"/dev/vda", O_RDONLY, 0);
    if fd < 0 {
        return if host_mode() {
            Ok(())
        } else {
            Err((b"open disk", fd))
        };
    }
    sys_fadvise64(fd as i32, 0, 0, POSIX_FADV_DONTNEED);
    let cold = map_disk(fd);
    let warm = map_disk(fd);
    sys_close(fd as u64);
    let ((own, all), warm) = (cold?, warm?);
    if own != 1 || all < 1 {
        return Err((b"cold fault's counts", own * 100 + all));
    }
    if warm.0 != 0 {
        return Err((b"major faults on a cached page", warm.0));
    }
    Ok(())
}

pub fn run_tests() {
    for (name, r) in [
        (&b"PROC_VMSTAT"[..], counts()),
        (b"MAJFLT_FILE", major_faults()),
    ] {
        match r {
            Ok(()) => pass(name),
            Err((why, v)) => fail_why(name, why, v),
        }
    }
}
