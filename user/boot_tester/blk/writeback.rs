//! Periodic writeback (Linux the bdi flusher: wb_workfn, kupdate-style
//! writeback every vm.dirty_writeback_centisecs of what is older than
//! vm.dirty_expire_centisecs): a buffered write to vda3, with no fsync
//! or sync, reaches the disk by itself. Both intervals are shortened for
//! the test and put back after. Seen
//! through the whole disk vda with O_DIRECT: its page cache is not the
//! partition's, and a direct read there writes nothing of vda3's back.
//! With vm.dirty_writeback_centisecs 0 periodic writeback is off: the
//! write stays in memory (Linux wb_check_old_data_flush, wb_workfn).

use crate::blk::dsync::{p3_start, pat};
use crate::harness::{R, check, report_r};
use crate::helpers::{BlkDev, find_blkdev, read_file, sleep_ms};
use core::ffi::CStr;
use hk_syscall::Space;
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, O_RDONLY, O_RDWR, O_WRONLY, PROT_READ, PROT_WRITE, Timespec,
    sys_clock_gettime, sys_close, sys_open, sys_pread64, sys_pwrite64, sys_write,
};

const O_DIRECT: u32 = hk_syscall::O_DIRECT;
const O_DSYNC: u32 = 0o10000;
/// A page of vda3 (16 MiB) no other test touches
const OFF: i64 = (12 << 20) + 458752;
const MSG: &[u8; 8] = b"FLUSHER!";
const WB: &CStr = c"/proc/sys/vm/dirty_writeback_centisecs";
const EXP: &CStr = c"/proc/sys/vm/dirty_expire_centisecs";
/// How long the write may take to land (the interval is 0.5 s)
const WAIT_MS: u64 = 15000;
/// How long a write is watched for with periodic writeback off: longer
/// than the default interval, after which a pass armed before the test
/// has run
const OFF_MS: u64 = 6500;

pub fn run_tests() {
    report_r(b"BLK_WRITEBACK_PERIODIC", periodic(b"50", OFF, true));
    report_r(b"BLK_WRITEBACK_OFF", periodic(b"0", OFF + 4096, false));
}

/// With the interval `centisecs` and everything expired at once, a
/// buffered write at `off` of vda3 lands by itself, or with `lands`
/// false does not
fn periodic(centisecs: &[u8], off: i64, lands: bool) -> R {
    let (Some(vda), Some(p3), Some(start)) = (
        find_blkdev(b"vd", 131072),
        find_blkdev(b"vd", 16384),
        p3_start(),
    ) else {
        return check(b"no vda3", false, 0);
    };
    let (mut wb, mut exp) = ([0u8; 16], [0u8; 16]);
    let nwb = read_file(WB, &mut wb);
    let nexp = read_file(EXP, &mut exp);
    check(b"read sysctls", nwb > 0 && nexp > 0, nwb.min(nexp))?;
    set(WB, centisecs);
    set(EXP, b"0");
    let r = landed(&vda, &p3, off, start * 512 + off, lands);
    set(WB, &wb[..nwb as usize]);
    set(EXP, &exp[..nexp as usize]);
    // Put the pattern back, on the disk before return
    let fd = open_dev(&p3, O_RDWR | O_DSYNC);
    let w = sys_pwrite64(fd as i32, &pat(off), off);
    sys_close(fd as u64);
    r?;
    check(b"restore", w == 8, w)
}

/// Write `MSG` buffered at `off` of vda3 and wait for it at byte
/// `disk_off` of vda (O_DIRECT): there within `WAIT_MS` if `lands`,
/// else not there after `OFF_MS`; vda3 stays open meanwhile
fn landed(vda: &BlkDev, p3: &BlkDev, off: i64, disk_off: i64, lands: bool) -> R {
    let mut vm = Space::new();
    let fd = open_dev(p3, O_RDWR);
    check(b"open vda3", fd >= 0, fd)?;
    let w = sys_pwrite64(fd as i32, &MSG[..8], off);
    let r = check(b"write", w == 8, w).and_then(|()| {
        if lands {
            let waited = wait(&mut vm, vda, disk_off, WAIT_MS)?;
            check(b"on disk without sync", waited <= WAIT_MS, waited as i64)
        } else {
            let waited = wait(&mut vm, vda, disk_off, OFF_MS)?;
            check(
                b"written with writeback off",
                waited > OFF_MS,
                waited as i64,
            )
        }
    });
    sys_close(fd as u64);
    r
}

/// Poll the disk's sector holding `disk_off` for `MSG`, up to `limit`
/// ms: the ms waited when it showed, past `limit` if it never did
fn wait(
    vm: &mut Space,
    vda: &BlkDev,
    disk_off: i64,
    limit: u64,
) -> Result<u64, (&'static [u8], i64)> {
    let disk = open_dev(vda, O_RDONLY | O_DIRECT);
    check(b"open vda", disk >= 0, disk)?;
    let buf = vm.mmap(
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    let sector = disk_off & !511;
    let at = (disk_off - sector) as usize;
    let mut seen = false;
    let t0 = now_ms();
    let mut waited = 0;
    while buf > 0 && !seen && waited <= limit {
        let n = sys_pread64(disk as i32, vm.span(buf as u64, 512), sector);
        seen = n == 512 && vm.is((buf as usize + at) as u64, MSG);
        // Clock time, not sleeps counted: an emulated guest's sleeps run
        // long
        waited = now_ms() - t0;
        if !seen {
            sleep_ms(100);
        }
    }
    if buf > 0 {
        vm.munmap(buf as u64, 4096);
    }
    sys_close(disk as u64);
    check(b"mmap", buf > 0, buf)?;
    Ok(waited)
}

/// CLOCK_MONOTONIC in ms
fn now_ms() -> u64 {
    let mut t = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_clock_gettime(1, &mut t);
    (t.tv_sec * 1000 + t.tv_nsec / 1_000_000) as u64
}

fn set(path: &CStr, v: &[u8]) {
    let fd = sys_open(path, O_WRONLY, 0);
    sys_write(fd as u64, v);
    sys_close(fd as u64);
}

fn open_dev(d: &BlkDev, flags: u32) -> i64 {
    sys_open(&d.path(), flags, 0)
}
