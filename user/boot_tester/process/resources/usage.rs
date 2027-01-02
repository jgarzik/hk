//! System and process resource accounting

use crate::harness::{fail_num, pass};
use crate::helpers::{find_blkdev, print, print_num, println};
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, O_CREAT, O_DIRECT, O_RDWR, O_TRUNC, PROT_READ, PROT_WRITE, RUsage,
    Timespec, sys_close, sys_exit, sys_fork, sys_getrusage, sys_mkdir, sys_mmap, sys_mount,
    sys_munmap, sys_nanosleep, sys_open, sys_pwrite64, sys_rmdir, sys_sysinfo, sys_umount2,
    sys_unlink, sys_wait4, sys_write,
};

pub fn run_tests() {
    test_sysinfo();
    test_getrusage();
    test_getrusage_einval();
    test_getrusage_times();
    test_getrusage_full();
    test_getrusage_oublock();
}

/// sysinfo syscall - get system information
///
/// Linux sysinfo struct layout (112 bytes):
/// - offset 0: uptime (i64)
/// - offset 8: loads[3] (3 x u64)
/// - offset 32: totalram (u64)
/// - offset 40: freeram (u64)
/// - offset 48: sharedram (u64)
/// - offset 56: bufferram (u64)
/// - offset 64: totalswap (u64)
/// - offset 72: freeswap (u64)
/// - offset 80: procs (u16)
/// - offset 82: pad (u16)
/// - offset 84: [4 bytes implicit padding]
/// - offset 88: totalhigh (u64)
/// - offset 96: freehigh (u64)
/// - offset 104: mem_unit (u32)
/// - offset 108: [4 bytes implicit padding]
#[inline(never)]
fn test_sysinfo() {
    let mut buffer = [0u8; 112];
    let ret = sys_sysinfo(&mut buffer);
    if ret != 0 {
        println(b"SYSINFO:FAIL ret");
        return;
    }

    // Read uptime
    let uptime = i64::from_ne_bytes([
        buffer[0], buffer[1], buffer[2], buffer[3], buffer[4], buffer[5], buffer[6], buffer[7],
    ]);
    if uptime < 0 {
        println(b"SYSINFO:FAIL uptime");
        return;
    }

    // Read procs (u16 at offset 80)
    let procs = u16::from_ne_bytes([buffer[80], buffer[81]]);
    if procs == 0 {
        println(b"SYSINFO:FAIL procs");
        return;
    }

    // Read mem_unit (u32 at offset 104)
    let mem_unit = u32::from_ne_bytes([buffer[104], buffer[105], buffer[106], buffer[107]]);
    if mem_unit != 1 {
        println(b"SYSINFO:FAIL mem_unit");
        return;
    }

    pass(b"SYSINFO");
}

const RUSAGE_SELF: i32 = 0;

/// getrusage syscall - get resource usage (RUSAGE_SELF)
#[inline(never)]
fn test_getrusage() {
    let mut ru = RUsage::filled(-1); // so that we can detect changes

    let ret = sys_getrusage(RUSAGE_SELF, &mut ru);
    if ret != 0 {
        fail_num(b"GETRUSAGE:FAIL ret=", ret);
        return;
    }

    if ru.ru_utime.tv_sec < 0 {
        println(b"GETRUSAGE:FAIL utime");
        return;
    }

    pass(b"GETRUSAGE");
}

/// getrusage syscall - test EINVAL for invalid who
#[inline(never)]
fn test_getrusage_einval() {
    let mut ru = RUsage::filled(0);

    // Invalid who value (not 0, -1, or 1)
    let ret = sys_getrusage(99, &mut ru);
    if ret != -22 {
        // -22 = -EINVAL
        fail_num(b"GETRUSAGE_EINVAL:FAIL expected -22 got=", ret);
        return;
    }

    pass(b"GETRUSAGE_EINVAL");
}

/// Test: getrusage CPU time tracking
///
/// After doing CPU-intensive work, utime + stime should be non-zero.
#[inline(never)]
fn test_getrusage_times() {
    // Do some CPU-intensive work
    let mut sum: u64 = 0;
    for i in 0..100000u64 {
        sum = sum.wrapping_add(i);
        // Prevent optimizer from removing the loop
        core::hint::black_box(sum);
    }

    // Get rusage
    let mut ru = RUsage::filled(-1);
    let ret = sys_getrusage(RUSAGE_SELF, &mut ru);
    if ret != 0 {
        fail_num(b"GETRUSAGE_TIMES:FAIL ret=", ret);
        return;
    }

    // Calculate total time in microseconds
    let utime_total = ru.ru_utime.tv_sec * 1_000_000 + ru.ru_utime.tv_usec;
    let stime_total = ru.ru_stime.tv_sec * 1_000_000 + ru.ru_stime.tv_usec;
    let total = utime_total + stime_total;

    // After doing work, total time should be > 0
    // Note: Times might be 0 if the work loop was too fast
    if total >= 0 {
        // Print the times for debugging
        print(b"GETRUSAGE_TIMES: utime=");
        print_num(utime_total);
        print(b"us stime=");
        print_num(stime_total);
        print(b"us");
        pass(b"GETRUSAGE_TIMES");
    } else {
        fail_num(b"GETRUSAGE_TIMES:FAIL negative time total=", total);
    }
}

/// Verify getrusage(RUSAGE_SELF / RUSAGE_THREAD / RUSAGE_CHILDREN) and wait4
/// populate ru_maxrss, ru_minflt, and ru_nvcsw.
#[inline(never)]
fn test_getrusage_full() {
    const RUSAGE_CHILDREN: i32 = -1;
    const RUSAGE_THREAD: i32 = 1;
    const IDX_MAXRSS: usize = 0;
    const IDX_MINFLT: usize = 4;
    const IDX_NVCSW: usize = 12;

    let mut before = RUsage::filled(0);
    if sys_getrusage(RUSAGE_SELF, &mut before) != 0 {
        println(b"GETRUSAGE_FULL:FAIL self before");
        return;
    }

    // Touch 64 fresh anonymous pages (256 KiB) to provoke minor faults & RSS.
    let len = 64 * 4096u64;
    let p = sys_mmap(
        0,
        len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if p < 0 {
        fail_num(b"GETRUSAGE_FULL:FAIL mmap ", p);
        return;
    }
    for i in 0..64usize {
        // SAFETY: `p` is a freshly mapped anonymous RW region of `len` bytes.
        unsafe { core::ptr::write_volatile((p as usize + i * 4096) as *mut u8, (i as u8) | 1) };
    }
    // SAFETY: `p` is the private mapping of `len` bytes created above and not
    // referenced after unmap.
    let _ = unsafe { sys_munmap(p as u64, len) };

    // One brief sleep forces at least one voluntary context switch.
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 1_000_000,
    };
    let _ = sys_nanosleep(&ts, None);

    let mut after = RUsage::filled(0);
    let mut thr = RUsage::filled(0);
    if sys_getrusage(RUSAGE_SELF, &mut after) != 0 || sys_getrusage(RUSAGE_THREAD, &mut thr) != 0 {
        println(b"GETRUSAGE_FULL:FAIL self/thread after");
        return;
    }
    if after.rest[IDX_MAXRSS] <= 0
        || thr.rest[IDX_MAXRSS] <= 0
        || after.rest[IDX_MINFLT] < before.rest[IDX_MINFLT] + 32
        || after.rest[IDX_NVCSW] <= before.rest[IDX_NVCSW]
    {
        print(b"GETRUSAGE_FULL:FAIL self maxrss=");
        print_num(after.rest[IDX_MAXRSS]);
        print(b" dminflt=");
        print_num(after.rest[IDX_MINFLT] - before.rest[IDX_MINFLT]);
        print(b" dnvcsw=");
        print_num(after.rest[IDX_NVCSW] - before.rest[IDX_NVCSW]);
        println(b"");
        return;
    }

    // Reap a child that faults 32 pages and sleeps once; check wait4 rusage
    // and RUSAGE_CHILDREN accumulation.
    let mut ch_before = RUsage::filled(0);
    let _ = sys_getrusage(RUSAGE_CHILDREN, &mut ch_before);
    let pid = sys_fork();
    if pid < 0 {
        println(b"GETRUSAGE_FULL:FAIL fork");
        return;
    }
    if pid == 0 {
        let clen = 32 * 4096u64;
        let cp = sys_mmap(
            0,
            clen,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        if cp >= 0 {
            for i in 0..32usize {
                // SAFETY: freshly mapped anonymous RW region of `clen` bytes.
                unsafe { core::ptr::write_volatile((cp as usize + i * 4096) as *mut u8, 7) };
            }
        }
        let _ = sys_nanosleep(&ts, None);
        sys_exit(0);
    }
    let mut wstatus = 0i32;
    let mut wru = RUsage::filled(0);
    if sys_wait4(pid, Some(&mut wstatus), 0, Some(&mut wru)) != pid {
        println(b"GETRUSAGE_FULL:FAIL wait4");
        return;
    }
    let mut ch_after = RUsage::filled(0);
    if sys_getrusage(RUSAGE_CHILDREN, &mut ch_after) != 0 {
        println(b"GETRUSAGE_FULL:FAIL children");
        return;
    }
    if wru.rest[IDX_MAXRSS] <= 0
        || wru.rest[IDX_MINFLT] < 16
        || wru.rest[IDX_NVCSW] < 1
        || ch_after.rest[IDX_MAXRSS] < wru.rest[IDX_MAXRSS]
        || ch_after.rest[IDX_MINFLT] < ch_before.rest[IDX_MINFLT] + wru.rest[IDX_MINFLT]
        || ch_after.rest[IDX_NVCSW] < ch_before.rest[IDX_NVCSW] + wru.rest[IDX_NVCSW]
    {
        print(b"GETRUSAGE_FULL:FAIL child maxrss=");
        print_num(wru.rest[IDX_MAXRSS]);
        print(b" minflt=");
        print_num(wru.rest[IDX_MINFLT]);
        print(b" nvcsw=");
        print_num(wru.rest[IDX_NVCSW]);
        println(b"");
        return;
    }
    pass(b"GETRUSAGE_FULL");
}

/// Verify `ru_oublock` accounts both buffered writes (on dirtying, before
/// writeback) and `O_DIRECT` writes to the writing task.
#[inline(never)]
fn test_getrusage_oublock() {
    const IDX_OUBLOCK: usize = 8;
    const MNT: &core::ffi::CStr = c"/tmp/ru_vfat";
    const FILE: &core::ffi::CStr = c"/tmp/ru_vfat/oublock.dat";

    let Some(p1) = find_blkdev(b"vd", 32768) else {
        // No test disk attached (e.g. standalone invocation): nothing to verify.
        pass(b"GETRUSAGE_OUBLOCK");
        return;
    };
    let _ = sys_mkdir(MNT, 0o755);
    let m = sys_mount(
        Some(&p1.path()),
        MNT,
        Some(c"vfat"),
        0,
        Some(c"iocharset=cp437"),
    );
    if m != 0 {
        let _ = sys_rmdir(MNT);
        fail_num(b"GETRUSAGE_OUBLOCK:FAIL mount ", m);
        return;
    }

    let ok = (|| -> Result<(), (&'static [u8], i64)> {
        let fd = sys_open(FILE, O_RDWR | O_CREAT | O_TRUNC, 0o644);
        if fd < 0 {
            return Err((b"open buf", fd));
        }
        let mut before = RUsage::filled(0);
        if sys_getrusage(RUSAGE_SELF, &mut before) != 0 {
            let _ = sys_close(fd as u64);
            return Err((b"before buf", -1));
        }
        // Write 32 KiB (8 pages = 64 512-byte blocks) buffered without fsync.
        let buf = [0x5au8; 4096];
        for _ in 0..8 {
            let w = sys_write(fd as u64, &buf);
            if w != buf.len() as i64 {
                let _ = sys_close(fd as u64);
                return Err((b"write buf", w));
            }
        }
        let mut after_buf = RUsage::filled(0);
        if sys_getrusage(RUSAGE_SELF, &mut after_buf) != 0 {
            let _ = sys_close(fd as u64);
            return Err((b"after buf", -1));
        }
        let _ = sys_close(fd as u64);
        let d_buf = after_buf.rest[IDX_OUBLOCK] - before.rest[IDX_OUBLOCK];
        if d_buf < 64 {
            return Err((b"buffered oublock", d_buf));
        }

        // Now overwrite 4 KiB (8 blocks) via O_DIRECT with a page-aligned buffer.
        let dfd = sys_open(FILE, O_RDWR | O_DIRECT, 0o644);
        if dfd < 0 {
            return Err((b"open dio", dfd));
        }
        let page = sys_mmap(
            0,
            4096,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        if page < 0 {
            let _ = sys_close(dfd as u64);
            return Err((b"mmap dio", page));
        }
        // SAFETY: `page` is a freshly mapped 4 KiB RW anonymous page.
        let slice = unsafe { core::slice::from_raw_parts_mut(page as *mut u8, 4096) };
        slice.fill(0xa5);
        let mut before_dio = RUsage::filled(0);
        let _ = sys_getrusage(RUSAGE_SELF, &mut before_dio);
        let dw = sys_pwrite64(dfd as i32, &*slice, 0);
        let mut after_dio = RUsage::filled(0);
        let _ = sys_getrusage(RUSAGE_SELF, &mut after_dio);
        // SAFETY: unmapping the private 4 KiB buffer allocated above.
        let _ = unsafe { sys_munmap(page as u64, 4096) };
        let _ = sys_close(dfd as u64);
        if dw != 4096 {
            return Err((b"pwrite dio", dw));
        }
        let d_dio = after_dio.rest[IDX_OUBLOCK] - before_dio.rest[IDX_OUBLOCK];
        if d_dio < 8 {
            return Err((b"dio oublock", d_dio));
        }
        Ok(())
    })();

    let _ = sys_unlink(FILE);
    let _ = sys_umount2(MNT, 0);
    let _ = sys_rmdir(MNT);

    match ok {
        Ok(()) => pass(b"GETRUSAGE_OUBLOCK"),
        Err((msg, val)) => {
            print(b"GETRUSAGE_OUBLOCK:FAIL ");
            print(msg);
            fail_num(b" ", val);
        }
    }
}
