//! Who accepts O_DIRECT (Linux do_dentry_open, fs/fcntl.c setfl): a
//! file whose mapping has ->direct_IO or whose ->open sets
//! FMODE_CAN_ODIRECT (tmpfs regular files, block devices, vfat regular
//! files). Opening anything else O_DIRECT is EINVAL after ->open (an
//! O_CREAT file stays created); F_SETFL O_DIRECT has the same rule
//! (pipes aside: packet mode). A memfd is made without ->open, so it
//! cannot take O_DIRECT, but a reopen of it through /proc can.

use crate::harness::{R, check, report_r};
use crate::helpers::find_blkdev;
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::{
    AF_UNIX, O_CREAT, O_DIRECT, O_DIRECTORY, O_NONBLOCK, O_RDONLY, O_RDWR, SOCK_STREAM, Stat,
    sys_close, sys_fcntl, sys_memfd_create, sys_mkdir, sys_mknod, sys_mount, sys_open, sys_rmdir,
    sys_socket, sys_stat, sys_umount2, sys_unlink,
};

const EINVAL: i64 = -22;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const S_IFIFO: u32 = 0o010000;
const O_TMPFILE: u32 = 0o20000000 | O_DIRECTORY;

const RAMFS: &CStr = c"/tmp/odir_ram";
const TMPFS: &CStr = c"/tmp/odir_tmp";
const VFAT: &CStr = c"/tmp/odir_fat";

pub fn run_tests() {
    sys_mkdir(RAMFS, 0o755);
    sys_mkdir(TMPFS, 0o755);
    let r = mnt(RAMFS, c"ramfs");
    let t = mnt(TMPFS, c"tmpfs");
    report_r(b"ODIRECT_OPEN", open_rules(r, t));
    report_r(b"ODIRECT_SETFL", setfl_rules(r, t));
    report_r(b"ODIRECT_DEV", dev_rules());
    report_r(b"ODIRECT_VFAT", vfat_rules());
    sys_umount2(RAMFS, 0);
    sys_umount2(TMPFS, 0);
    sys_rmdir(RAMFS);
    sys_rmdir(TMPFS);
}

fn mnt(dir: &CStr, fstype: &CStr) -> i64 {
    sys_mount(Some(fstype), dir, Some(fstype), 0, 0)
}

/// open(path, flags) closed again: 0 or the errno
fn try_open(path: &CStr, flags: u32) -> i64 {
    let fd = sys_open(path, flags, 0o644);
    if fd < 0 {
        return fd;
    }
    sys_close(fd as u64);
    0
}

fn exists(path: &CStr) -> bool {
    let mut st = Stat::default();
    sys_stat(path, &mut st) == 0
}

/// ramfs refuses, also after creating the file; tmpfs regular files and
/// tmpfiles accept, tmpfs directories and FIFOs refuse
fn open_rules(ram: i64, tmp: i64) -> R {
    check(b"mount ramfs", ram == 0, ram)?;
    check(b"mount tmpfs", tmp == 0, tmp)?;
    let rf = c"/tmp/odir_ram/f";
    let r = try_open(rf, O_RDWR | O_CREAT | O_DIRECT);
    check(b"ramfs create", r == EINVAL, r)?;
    check(b"ramfs created", exists(rf), 0)?;
    let r = try_open(rf, O_RDONLY | O_DIRECT);
    check(b"ramfs open", r == EINVAL, r)?;
    sys_unlink(rf);
    let tf = c"/tmp/odir_tmp/f";
    let r = try_open(tf, O_RDWR | O_CREAT | O_DIRECT);
    check(b"tmpfs create", r == 0, r)?;
    let fd = sys_open(tf, O_RDONLY | O_DIRECT, 0);
    check(b"tmpfs open", fd >= 0, fd)?;
    let fl = sys_fcntl(fd as i32, F_GETFL, 0);
    sys_close(fd as u64);
    check(b"tmpfs GETFL", fl >= 0 && fl & i64::from(O_DIRECT) != 0, fl)?;
    sys_unlink(tf);
    let r = try_open(TMPFS, O_RDONLY | O_DIRECTORY | O_DIRECT);
    check(b"tmpfs dir", r == EINVAL, r)?;
    let r = try_open(TMPFS, O_RDWR | O_TMPFILE | O_DIRECT);
    check(b"tmpfs tmpfile", r == 0, r)?;
    let ff = c"/tmp/odir_tmp/fifo";
    let m = sys_mknod(ff, S_IFIFO | 0o644, 0);
    check(b"mkfifo", m == 0, m)?;
    let r = try_open(ff, O_RDONLY | O_NONBLOCK | O_DIRECT);
    sys_unlink(ff);
    check(b"fifo", r == EINVAL, r)
}

/// F_SETFL O_DIRECT, then F_GETFL: Ok(flags) or the setfl errno
fn setfl_direct(fd: i64) -> Result<i64, i64> {
    let fl = sys_fcntl(fd as i32, F_GETFL, 0);
    let r = sys_fcntl(fd as i32, F_SETFL, (fl as u64) | u64::from(O_DIRECT));
    if r < 0 {
        return Err(r);
    }
    Ok(sys_fcntl(fd as i32, F_GETFL, 0))
}

/// F_SETFL turns O_DIRECT on and off where open could have, and
/// refuses it (EINVAL) elsewhere, leaving the flags unchanged
fn setfl_rules(ram: i64, tmp: i64) -> R {
    check(b"mounts", ram == 0 && tmp == 0, ram | tmp)?;
    let tf = c"/tmp/odir_tmp/s";
    let fd = sys_open(tf, O_RDWR | O_CREAT, 0o644);
    check(b"tmpfs open", fd >= 0, fd)?;
    let on = setfl_direct(fd);
    let off = sys_fcntl(fd as i32, F_SETFL, 0);
    let fl = sys_fcntl(fd as i32, F_GETFL, 0);
    sys_close(fd as u64);
    sys_unlink(tf);
    let on = on.unwrap_or_else(|e| e);
    check(b"tmpfs on", on >= 0 && on & i64::from(O_DIRECT) != 0, on)?;
    check(b"tmpfs off", off == 0 && fl & i64::from(O_DIRECT) == 0, fl)?;
    for (what, path) in [
        (&b"ramfs"[..], c"/tmp/odir_ram/s"),
        (b"devnull", c"/dev/null"),
    ] {
        let fd = sys_open(path, O_RDWR | O_CREAT, 0o644);
        check(b"open", fd >= 0, fd)?;
        let r = setfl_direct(fd);
        let fl = sys_fcntl(fd as i32, F_GETFL, 0);
        sys_close(fd as u64);
        check(what, r == Err(EINVAL), r.unwrap_or_else(|e| e))?;
        check(b"flags kept", fl & i64::from(O_DIRECT) == 0, fl)?;
    }
    sys_unlink(c"/tmp/odir_ram/s");
    let s = sys_socket(AF_UNIX, SOCK_STREAM, 0);
    check(b"socket", s >= 0, s)?;
    let r = setfl_direct(s);
    sys_close(s as u64);
    check(b"socket setfl", r == Err(EINVAL), r.unwrap_or_else(|e| e))?;
    memfd_rules()
}

/// A memfd has no FMODE_CAN_ODIRECT; its /proc reopen (shmem ->open)
/// has
fn memfd_rules() -> R {
    let m = sys_memfd_create(c"odir", 0);
    check(b"memfd", m >= 0, m)?;
    let r = setfl_direct(m);
    let p: Path = Path::new().add(b"/proc/self/fd/").add(m);
    let re = try_open(&p, O_RDWR | O_DIRECT);
    sys_close(m as u64);
    check(b"memfd setfl", r == Err(EINVAL), r.unwrap_or_else(|e| e))?;
    check(b"memfd reopen", re == 0, re)
}

/// Block devices accept O_DIRECT; character devices, procfs and sysfs
/// refuse it
fn dev_rules() -> R {
    let Some(d) = find_blkdev(b"vd", 131072) else {
        return check(b"no vda", false, 0);
    };
    let r = try_open(&d.path(), O_RDONLY | O_DIRECT);
    check(b"blkdev", r == 0, r)?;
    let r = try_open(c"/dev/null", O_RDWR | O_DIRECT);
    check(b"chrdev", r == EINVAL, r)?;
    let r = try_open(c"/proc/self/status", O_RDONLY | O_DIRECT);
    check(b"procfs", r == EINVAL, r)?;
    let r = try_open(c"/sys/class", O_RDONLY | O_DIRECTORY | O_DIRECT);
    check(b"sysfs", r == EINVAL, r)
}

/// vfat: regular files have fat_aops' ->direct_IO, directories none
fn vfat_rules() -> R {
    let Some(p1) = find_blkdev(b"vd", 32768) else {
        return check(b"no vda1", false, 0);
    };
    sys_mkdir(VFAT, 0o755);
    let m = sys_mount(
        Some(&p1.path()),
        VFAT,
        Some(c"vfat"),
        0,
        b"iocharset=cp437\0".as_ptr() as u64,
    );
    check(b"mount", m == 0, m)?;
    let f = try_open(c"/tmp/odir_fat/HKDISK.TXT", O_RDONLY | O_DIRECT);
    let d = try_open(VFAT, O_RDONLY | O_DIRECTORY | O_DIRECT);
    sys_umount2(VFAT, 0);
    sys_rmdir(VFAT);
    check(b"file", f == 0, f)?;
    check(b"dir", d == EINVAL, d)
}
