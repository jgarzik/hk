//! The SCSI midlayer and its disk and generic drivers (Linux
//! `drivers/scsi/{scsi_sysfs,sd,sg,scsi_ioctl}.c`), on the AHCI disk, which
//! no other test has at the same time:
//! - SCSI_DELETE_RACE: stores to `delete` that run at once, also with the
//!   transport's module on its way out, all end
//! - SCSI_CMD_ALLOWED: what SG_IO lets a user without CAP_SYS_RAWIO send
//!   through a disk, a partition and an sg node, by how each was opened
//! - SCSI_CACHE_TYPE: what the disks' caching mode pages say is what sysfs
//!   shows and what the block layer goes by (the USB disks too)
//! - SCSI_REMOVE_FLUSH: a disk that is removed gets its write cache flushed

use core::ffi::CStr;
use hk_syscall::{
    Anon, BLKRRPART, O_RDONLY, O_RDWR, O_WRONLY, SYSLOG_ACTION_READ_ALL, sys_close,
    sys_delete_module, sys_exit, sys_fork, sys_fsync, sys_ioctl, sys_open, sys_pipe, sys_pread64,
    sys_pwrite64, sys_read, sys_setresuid, sys_syslog, sys_wait4, sys_write,
};

use super::ahci::{SG_DXFER_NONE, ahci_disk, load_ahci, path, sg_exec, unload_ahci, with_ahci};
use crate::harness::{R, check};
use crate::helpers::{host_mode, read_file, sleep_ms};
use crate::path::Path;
use crate::proc::sysfs::each_entry;

const WNOHANG: i32 = 1;
const ENODEV: i64 = -19;
const EAGAIN: i64 = -11;

/// Children that wait for each other's start
struct Crew<const N: usize> {
    pids: [i64; N],
    start: [i32; 2],
}

impl<const N: usize> Crew<N> {
    /// Fork: each child runs `f` with its number once `go` is called; 0 from
    /// `f` is success
    fn new(f: impl Fn(usize) -> u8) -> Self {
        let mut start = [-1i32; 2];
        assert!(sys_pipe(&mut start) == 0, "pipe");
        let pids = core::array::from_fn(|i| {
            let pid = sys_fork();
            if pid == 0 {
                sys_close(start[1] as u64);
                let _ = sys_read(start[0] as u64, &mut [0u8; 1]);
                sys_exit(u64::from(f(i)));
            }
            pid
        });
        Self { pids, start }
    }

    /// Let them run, and wait for all, 30 seconds at most: the first status
    /// that is not 0, -1 if one does not end
    fn go(self) -> i64 {
        sys_close(self.start[0] as u64);
        sys_close(self.start[1] as u64);
        let mut bad = 0;
        let mut left = 3000;
        for pid in self.pids {
            let mut st = 0i32;
            while sys_wait4(pid, Some(&mut st), WNOHANG, None) == 0 {
                if left == 0 {
                    return -1;
                }
                left -= 1;
                sleep_ms(10);
            }
            if bad == 0 {
                bad = i64::from(st);
            }
        }
        bad
    }
}

fn store(p: &CStr, data: &[u8]) -> i64 {
    let fd = sys_open(p, O_WRONLY, 0);
    if fd < 0 {
        return fd;
    }
    let r = sys_write(fd as u64, data);
    sys_close(fd as u64);
    r
}

/// The disk after a scan of its host, which Linux does in the background
fn rescan(scan: &CStr) -> Option<Path> {
    (0..3).find_map(|_| {
        let _ = store(scan, b"- - -\n");
        ahci_disk().map(|d| d.sd)
    })
}

/// Writers of `delete` at once: each is told that it wrote or that the
/// device is gone, and the device is gone. `unload`: with ahci's unload
/// among them
fn delete_at_once(sd: &Path, unload: bool) -> R {
    let attr = path(&[b"/sys/block/", sd.bytes(), b"/device/delete"]);
    // Open before one of them removes the file
    let fds: [i64; 4] = core::array::from_fn(|_| sys_open(&attr, O_WRONLY, 0));
    check(b"open delete", fds.iter().all(|&f| f >= 0), fds[0])?;
    let crew = Crew::<5>::new(|i| match fds.get(i) {
        Some(&fd) => {
            let r = sys_write(fd as u64, b"1\n");
            u8::from(r != 2 && r != ENODEV)
        }
        None if unload => {
            let r = sys_delete_module(c"ahci", 0);
            2 * u8::from(r != 0 && r != EAGAIN)
        }
        None => 0,
    });
    let st = crew.go();
    for fd in fds {
        sys_close(fd as u64);
    }
    check(b"writers (-1: one hangs)", st == 0, st)?;
    let again = sys_open(&attr, O_WRONLY, 0);
    check(b"delete is gone", again < 0, again)
}

fn delete_race() -> R {
    let d = ahci_disk().ok_or((&b"no ahci disk"[..], 0))?;
    let scan = path(&[b"/sys/class/scsi_host/", d.host.bytes(), b"/scan"]);
    let mut sd = d.sd;
    for round in 0..8 {
        delete_at_once(&sd, false)?;
        sd = rescan(&scan).ok_or((&b"no disk after a rescan"[..], round))?;
    }
    for round in 0..4 {
        delete_at_once(&sd, true)?;
        let r = unload_ahci();
        check(b"unload ahci", r == 0, r)?;
        let r = load_ahci();
        check(b"load ahci again", r == 0, r)?;
        sd = ahci_disk()
            .ok_or((&b"no disk after a reload"[..], round))?
            .sd;
    }
    Ok(())
}

const EPERM: i64 = -1;
const ENOTTY: i64 = -25;
const EMSGSIZE: i64 = -90;

const TEST_UNIT_READY: [u8; 6] = [0; 6];
/// Of no sector: nothing is written
const WRITE_10: [u8; 10] = [0x2a, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// CHECK POWER MODE, which changes nothing, but could be any ATA command
const ATA_PASS_THROUGH: [u8; 16] = [0x85, 3 << 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xe5, 0];

/// SG_IO of a command without data: 0 if it was sent, however it ended
fn send(fd: i64, cdb: &[u8]) -> i64 {
    sg_exec(fd as i32, cdb, SG_DXFER_NONE, &mut [], &mut [0u8; 32]).map_or_else(|e| e, |_| 0)
}

/// What TEST UNIT READY, WRITE (10) and ATA PASS-THROUGH (16) get on `fd`
fn sends(fd: i64) -> [i64; 3] {
    [
        send(fd, &TEST_UNIT_READY),
        send(fd, &WRITE_10),
        send(fd, &ATA_PASS_THROUGH),
    ]
}

/// The status of a child that is nobody and checks what each of `fds` lets
/// through: 0, or 1 + the number of the first that is wrong; 100 if it
/// could not become nobody
fn as_nobody(fds: &[(i64, [i64; 3])]) -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresuid(65534, 65534, 65534) != 0 {
            sys_exit(100);
        }
        let bad = fds.iter().position(|&(fd, want)| sends(fd) != want);
        sys_exit(bad.map_or(0, |i| i as u64 + 1));
    }
    let mut st = 0i32;
    if sys_wait4(pid, Some(&mut st), 0, None) != pid {
        return -1;
    }
    i64::from(st >> 8)
}

fn cmd_allowed() -> R {
    let d = ahci_disk().ok_or((&b"no ahci disk"[..], 0))?;
    let dev = path(&[b"/dev/", d.sd.bytes()]);
    let ro = sys_open(&dev, O_RDONLY, 0);
    let rw = sys_open(&dev, O_RDWR, 0);
    let sg_ro = sys_open(&d.sg, O_RDONLY, 0);
    let sg_rw = sys_open(&d.sg, O_RDWR, 0);
    let fds = [ro, rw, sg_ro, sg_rw];
    let r = (|| {
        check(b"open", fds.iter().all(|&f| f >= 0), fds[0])?;
        for (i, fd) in fds.into_iter().enumerate() {
            check(b"root sends all", sends(fd) == [0; 3], i as i64)?;
        }
        let short = send(ro, &TEST_UNIT_READY[..5]);
        check(b"5 byte command", short == EMSGSIZE, short)?;
        let bad = as_nobody(&[
            (ro, [0, EPERM, EPERM]),
            (rw, [0, 0, EPERM]),
            (sg_ro, [0, EPERM, EPERM]),
            // An sg node open for both is not filtered
            (sg_rw, [0, 0, 0]),
        ]);
        check(b"nobody: ro 1, rw 2, sg ro 3, sg rw 4", bad == 0, bad)
    })();
    for fd in fds {
        sys_close(fd as u64);
    }
    r?;
    partition_allowed(&dev)
}

/// A partition lets only CAP_SYS_RAWIO send: a command is to the whole
/// disk. The disk has none, so it gets an MBR with one for the while; its
/// medium goes with the virtual machine, and is put back all the same
fn partition_allowed(dev: &CStr) -> R {
    let mut old = [0u8; 512];
    let fd = sys_open(dev, O_RDWR, 0);
    let n = sys_pread64(fd as i32, &mut old, 0);
    check(b"read sector 0", n == 512, n)?;
    let mut mbr = [0u8; 512];
    // Type 0x83, 64 sectors from sector 64
    mbr[446 + 4] = 0x83;
    mbr[446 + 8] = 64;
    mbr[446 + 12] = 64;
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    let r = put_mbr(fd, &mbr).and_then(|()| {
        let part = Path::<256>::new().with(dev).with(b"1");
        let p = sys_open(&part, O_RDWR, 0);
        check(b"open the partition", p >= 0, p)?;
        let root = sends(p);
        let bad = as_nobody(&[(p, [ENOTTY; 3])]);
        sys_close(p as u64);
        check(b"root on the partition", root == [0; 3], root[0])?;
        check(b"nobody on the partition", bad == 0, bad)
    });
    let back = put_mbr(fd, &old);
    sys_close(fd as u64);
    r.and(back)
}

/// Write sector 0 and read the partitions again
fn put_mbr(fd: i64, sector: &[u8; 512]) -> R {
    let n = sys_pwrite64(fd as i32, sector, 0);
    check(b"write sector 0", n == 512, n)?;
    let r = sys_fsync(fd as i32);
    check(b"fsync", r == 0, r)?;
    let r = sys_ioctl(fd as i32, BLKRRPART, 0);
    check(b"BLKRRPART", r == 0, r)
}

/// `p` reads `want`, and the first byte of what it read if not
fn reads(what: &'static [u8], p: &CStr, want: &[u8]) -> R {
    let mut b = [0u8; 64];
    let n = read_file(p, &mut b).max(0) as usize;
    check(what, &b[..n] == want, i64::from(b[0]))
}

/// The 0 or 1 in the file `p`
fn flag(what: &'static [u8], p: &CStr) -> Result<i64, (&'static [u8], i64)> {
    let mut b = [0u8; 8];
    match read_file(p, &mut b) {
        2 if b[1] == b'\n' && matches!(b[0], b'0' | b'1') => Ok(i64::from(b[0] - b'0')),
        n => Err((what, n)),
    }
}

/// QEMU's disks all have a volatile write cache. Whether its USB disks do
/// FUA depends on its version, so the disks and their queues must agree
/// on how many do.
fn cache_type() -> R {
    ahci_disk().ok_or((&b"no ahci disk"[..], 0))?;
    let (mut r, mut disks, mut disk_fua) = (Ok(()), 0, 0);
    each_entry(c"/sys/class/scsi_disk", &mut |name, _| {
        if r.is_ok() && !name.starts_with(b".") {
            let file = |f| path(&[b"/sys/class/scsi_disk/", name, f]);
            disks += 1;
            r = reads(b"cache_type", &file(b"/cache_type"), b"write back\n")
                .and_then(|()| flag(b"FUA", &file(b"/FUA")))
                .map(|n| disk_fua += n);
        }
    });
    r?;
    check(b"scsi_disk devices", disks > 0, disks)?;
    let (mut r, mut queues, mut queue_fua) = (Ok(()), 0, 0);
    each_entry(c"/sys/block", &mut |name, _| {
        if r.is_ok() && name.starts_with(b"sd") {
            let file = |f| path(&[b"/sys/block/", name, b"/queue/", f]);
            queues += 1;
            r = reads(b"write_cache", &file(b"write_cache"), b"write back\n")
                .and_then(|()| flag(b"fua", &file(b"fua")))
                .map(|n| queue_fua += n);
        }
    });
    r?;
    check(b"as many disks", queues == disks, queues)?;
    check(b"as many with FUA", queue_fua == disk_fua, queue_fua)
}

/// Write `mark` to the kernel's log and run `f`: whether the log after it
/// has a disk's last flush, and one that failed
fn flushes(mark: &[u8], f: impl FnOnce() -> R) -> Result<(bool, bool), (&'static [u8], i64)> {
    let has = |hay: &[u8], s: &[u8]| hay.windows(s.len()).rposition(|w| w == s);
    let w = store(c"/dev/kmsg", mark);
    check(b"write kmsg", w == mark.len() as i64, w)?;
    f()?;
    let mut mem = Anon::new(1 << 17).map_err(|e| (&b"mmap"[..], e))?;
    let log = mem.bytes_mut(0, 1 << 17);
    let n = sys_syslog(SYSLOG_ACTION_READ_ALL, &mut *log);
    check(b"read the log", n > 0, n)?;
    let log = &log[..n as usize];
    let at = has(log, mark.trim_ascii_end()).ok_or((&b"mark not in the log"[..], n))?;
    let log = &log[at..];
    Ok((
        has(log, b"Synchronizing SCSI cache").is_some(),
        has(log, b"Synchronize Cache(10) failed").is_some(),
    ))
}

fn remove_flush() -> R {
    let d = ahci_disk().ok_or((&b"no ahci disk"[..], 0))?;
    let attr = path(&[b"/sys/block/", d.sd.bytes(), b"/device/delete"]);
    let (sent, failed) = flushes(b"hk scsi delete\n", || {
        let r = store(&attr, b"1\n");
        check(b"delete", r == 2, r)
    })?;
    check(b"flush at delete", sent && !failed, i64::from(failed))?;
    if host_mode() {
        // Linux's libata detaches the disk before its module goes, and the
        // flush fails
        return Ok(());
    }
    let scan = path(&[b"/sys/class/scsi_host/", d.host.bytes(), b"/scan"]);
    check(b"a disk after a rescan", rescan(&scan).is_some(), 0)?;
    let (sent, failed) = flushes(b"hk scsi unload\n", || {
        let r = unload_ahci();
        check(b"unload ahci", r == 0, r)
    })?;
    check(b"flush at unload", sent && !failed, i64::from(failed))
}

/// A test's name, and what it does with ahci loaded
type Test = (&'static [u8], fn() -> R);

const TESTS: [Test; 4] = [
    (b"SCSI_DELETE_RACE", delete_race),
    (b"SCSI_CMD_ALLOWED", cmd_allowed),
    (b"SCSI_CACHE_TYPE", cache_type),
    (b"SCSI_REMOVE_FLUSH", remove_flush),
];

pub fn run_tests() {
    for (name, f) in TESTS {
        with_ahci(name, f);
    }
}
