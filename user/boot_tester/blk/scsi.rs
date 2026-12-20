//! The SCSI midlayer and its disk and generic drivers (Linux
//! `drivers/scsi/{scsi_sysfs,sd,sg,scsi_ioctl}.c`), on the AHCI disk, which
//! no other test has at the same time:
//! - SCSI_DELETE_RACE: stores to `delete` that run at once, also with the
//!   transport's module on its way out, all end

use core::ffi::CStr;
use hk_syscall::{
    O_WRONLY, sys_close, sys_delete_module, sys_exit, sys_fork, sys_open, sys_pipe, sys_read,
    sys_wait4, sys_write,
};

use super::ahci::{ahci_disk, load_ahci, path, unload_ahci};
use crate::harness::{R, check, fail_why, report_r};
use crate::helpers::{host_mode, msleep, skip};
use crate::path::Path;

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
                msleep(10);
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
        unload_ahci();
        check(b"load ahci again", load_ahci(), round)?;
        sd = ahci_disk()
            .ok_or((&b"no disk after a reload"[..], round))?
            .sd;
    }
    Ok(())
}

/// A test's name, and what it does with ahci loaded
type Test = (&'static [u8], fn() -> R);

const TESTS: [Test; 1] = [(b"SCSI_DELETE_RACE", delete_race)];

pub fn run_tests() {
    for (name, f) in TESTS {
        if load_ahci() {
            report_r(name, f());
        } else if host_mode() {
            skip(name, b"no ahci module");
        } else {
            fail_why(name, b"modprobe ahci", -1);
        }
        unload_ahci();
    }
}
