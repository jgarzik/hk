//! /proc/vmstat (Linux mm/vmstat.c)
//!
//! - PROC_VMSTAT: pgfault rises by at least the pages just written for
//!   the first time, pgpgin by at least the kB just read from a disk past
//!   the page cache

use crate::harness::{fail_why, pass};
use crate::helpers::*;
use hk_syscall::*;

/// The line "`key` <n>" of /proc/vmstat
fn counter(key: &[u8]) -> i64 {
    let mut buf = [0u8; 16384];
    let n = read_file(b"/proc/vmstat\0", &mut buf).max(0) as usize;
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
    let len = PAGES * 4096;
    let rw = PROT_READ | PROT_WRITE;
    let p = sys_mmap(0, len, rw, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 {
        return Err((b"mmap", p));
    }
    for i in 0..PAGES {
        // SAFETY: a page of the mapping above
        unsafe { core::ptr::write_volatile((p as u64 + i * 4096) as *mut u8, 1) };
    }
    sys_munmap(p as u64, len);
    Ok(())
}

/// Read 4kB of the first disk with O_DIRECT; false without one (the
/// reference VM may have none)
fn read_disk() -> Result<bool, Why> {
    #[repr(align(4096))]
    struct Page([u8; 4096]);
    let mut page = Page([0; 4096]);
    let fd = sys_open(b"/dev/vda\0".as_ptr(), O_RDONLY | O_DIRECT, 0);
    if fd < 0 {
        return if host_mode() {
            Ok(false)
        } else {
            Err((b"open disk", fd))
        };
    }
    let n = sys_pread64(fd as i32, page.0.as_mut_ptr(), 4096, 0);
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

pub fn run_tests() {
    const N: &[u8] = b"PROC_VMSTAT";
    match counts() {
        Ok(()) => pass(N),
        Err((why, v)) => fail_why(N, why, v),
    }
}
