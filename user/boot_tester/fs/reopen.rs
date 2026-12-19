//! Pipes, sockets and anonymous-inode files live on pseudo filesystems
//! (Linux pipefs, sockfs, anon_inodefs: init_pseudo, kern_mount): fstatfs
//! names each, and opening one again through its path (a /proc/self/fd
//! link, or O_EMPTYPATH since Linux 7.2) goes by its inode's rules: a
//! pipe end joins the same pipe (fifo_open on i_pipe), a socket or an
//! anonymous inode (eventfd) is ENXIO (sock_no_open, no_open_fops).
//! The /proc links jump to their objects (Linux nd_jump_link), also as
//! an O_CREAT open's last component, and cwd/root/exe too: a deleted
//! file or directory opens through them.

use crate::harness::{R, check, report_r};
use crate::helpers::linux_at_least;
use hk_syscall::{
    AF_UNIX, ITimerVal, LinuxStatFs, O_CREAT, O_DIRECTORY, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY,
    SIG_BLOCK, SIGPIPE, SOCK_STREAM, Stat, sys_chdir, sys_close, sys_eventfd2, sys_exit, sys_fork,
    sys_fstat, sys_fstatfs, sys_lstat, sys_mkdir, sys_open, sys_openat, sys_pipe2, sys_read,
    sys_rmdir, sys_rt_sigprocmask, sys_setitimer, sys_socketpair, sys_unlink, sys_wait4, sys_write,
};

const ENXIO: i64 = -6;
const EPIPE: i64 = -32;
const ENOENT: i64 = -2;
const O_EMPTYPATH: u32 = 1 << 26;
const PIPEFS_MAGIC: i64 = 0x5049_5045;
const SOCKFS_MAGIC: i64 = 0x534F_434B;
const ANON_INODE_FS_MAGIC: i64 = 0x0904_1934;

pub fn run_tests() {
    report_r(b"PSEUDO_FSTATFS", fstatfs());
    report_r(b"REOPEN_ANON", anon());
    report_r(b"REOPEN_SOCKET", socket());
    report_r(b"REOPEN_PIPE_PROC", pipe_proc());
    report_r(b"REOPEN_PIPE_ALONE", child(pipe_alone));
    report_r(b"REOPEN_PIPE_EMPTYPATH", pipe_emptypath());
    report_r(b"REOPEN_CREAT_DELETED", creat_deleted());
    report_r(b"REOPEN_CWD_DELETED", child(cwd_deleted));
}

/// Opening a pipe end whose other end is closed never waits for a
/// partner, as a FIFO would (Linux fifo_open's is_pipe): a reader gets
/// what is left, then EOF, which is how `cat <(cmd)` reads a command that
/// has already exited; a writer opens, nonblocking or not, and its write
/// is EPIPE. In a child, which a wait leaves to SIGALRM
fn pipe_alone() -> u64 {
    let mut p = [0i32; 2];
    let blocked = 1u64 << (SIGPIPE - 1);
    sys_rt_sigprocmask(SIG_BLOCK, &raw const blocked as u64, 0, 8);
    let mut it = ITimerVal::default();
    it.it_value.tv_sec = 5;
    if sys_setitimer(0, &raw const it, core::ptr::null_mut()) != 0
        || sys_pipe2(p.as_mut_ptr(), 0) != 0
    {
        return 1;
    }
    sys_write(p[1] as u64, b"left".as_ptr(), 4);
    sys_close(p[1] as u64);
    let r = proc_reopen(p[0], O_RDONLY);
    if r < 0 {
        return 2;
    }
    let mut b = [0u8; 8];
    if sys_read(r as u64, b.as_mut_ptr(), 8) != 4 {
        return 3;
    }
    if sys_read(r as u64, b.as_mut_ptr(), 8) != 0 {
        return 4;
    }
    if sys_pipe2(p.as_mut_ptr(), 0) != 0 {
        return 5;
    }
    sys_close(p[0] as u64);
    if proc_reopen(p[1], O_WRONLY | O_NONBLOCK) < 0 {
        return 6;
    }
    let w = proc_reopen(p[1], O_WRONLY);
    if w < 0 {
        return 7;
    }
    if sys_write(w as u64, b"x".as_ptr(), 1) != EPIPE {
        return 8;
    }
    0
}

const DIR: &[u8] = b"/tmp/ro\0";
const F: &[u8] = b"/tmp/ro/f\0";
const GHOST: &[u8] = b"/tmp/ro/f (deleted)\0";
const D: &[u8] = b"/tmp/ro/d\0";

/// O_CREAT through /proc/self/fd of an unlinked file opens that file
/// (the link jumps), making no "f (deleted)"
fn creat_deleted() -> R {
    sys_mkdir(DIR.as_ptr(), 0o755);
    let fd = sys_open(F.as_ptr(), O_CREAT | O_RDWR, 0o644);
    check(b"create", fd >= 0, fd)?;
    sys_unlink(F.as_ptr());
    let fd = fd as i32;
    let r = proc_reopen(fd, O_RDWR | O_CREAT);
    let (mut a, mut b) = (Stat::default(), Stat::default());
    sys_fstat(fd, &mut a);
    if r >= 0 {
        sys_fstat(r as i32, &mut b);
        sys_close(r as u64);
    }
    sys_close(fd as u64);
    let ghost = sys_lstat(GHOST.as_ptr(), &mut Stat::default());
    sys_unlink(GHOST.as_ptr());
    sys_rmdir(DIR.as_ptr());
    check(b"reopen", r >= 0, r)?;
    check(b"same file", a.st_ino == b.st_ino, b.st_ino as i64)?;
    check(b"no ghost", ghost == ENOENT, ghost)
}

/// Run `f` in a child: exit 0 passes, else the failed step
fn child(f: fn() -> u64) -> R {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(f());
    }
    let mut st = 0i32;
    sys_wait4(pid, &mut st, 0, 0);
    check(b"child step", st == 0, i64::from(st >> 8))
}

/// /proc/self/cwd of a removed directory still opens (Linux
/// proc_cwd_link + nd_jump_link; its text ends in " (deleted)")
fn cwd_deleted() -> u64 {
    sys_mkdir(DIR.as_ptr(), 0o755);
    if sys_mkdir(D.as_ptr(), 0o755) != 0 || sys_chdir(D.as_ptr()) != 0 {
        return 1;
    }
    if sys_rmdir(D.as_ptr()) != 0 {
        return 2;
    }
    let fd = sys_open(b"/proc/self/cwd\0".as_ptr(), O_RDONLY | O_DIRECTORY, 0);
    sys_chdir(b"/\0".as_ptr());
    sys_rmdir(DIR.as_ptr());
    if fd < 0 {
        return 3;
    }
    sys_close(fd as u64);
    0
}

/// "/proc/self/fd/<fd>\0" in `b`
fn fd_path(b: &mut [u8; 32], fd: i32) -> &[u8] {
    let pre = b"/proc/self/fd/";
    b[..pre.len()].copy_from_slice(pre);
    let mut d = [0u8; 10];
    let (mut v, mut k) = (fd as u32, 0);
    loop {
        d[k] = b'0' + (v % 10) as u8;
        k += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in 0..k {
        b[pre.len() + i] = d[k - 1 - i];
    }
    b[pre.len() + k] = 0;
    &b[..=pre.len() + k]
}

/// Open `fd` again through /proc/self/fd with `flags`
fn proc_reopen(fd: i32, flags: u32) -> i64 {
    let mut b = [0u8; 32];
    sys_open(fd_path(&mut b, fd).as_ptr(), flags, 0)
}

fn magic(fd: i32) -> i64 {
    let mut st = LinuxStatFs::default();
    let r = sys_fstatfs(fd, &mut st);
    if r < 0 { r } else { st.f_type }
}

/// fstatfs of each names its pseudo filesystem
fn fstatfs() -> R {
    let mut p = [0i32; 2];
    let r = sys_pipe2(p.as_mut_ptr(), 0);
    check(b"pipe", r == 0, r)?;
    let pm = magic(p[0]);
    sys_close(p[0] as u64);
    sys_close(p[1] as u64);
    check(b"pipefs", pm == PIPEFS_MAGIC, pm)?;
    let e = sys_eventfd2(0, 0);
    check(b"eventfd", e >= 0, e)?;
    let am = magic(e as i32);
    sys_close(e as u64);
    check(b"anon_inodefs", am == ANON_INODE_FS_MAGIC, am)?;
    let mut sv = [0i32; 2];
    let r = sys_socketpair(AF_UNIX, SOCK_STREAM, 0, &mut sv);
    check(b"socketpair", r == 0, r)?;
    let sm = magic(sv[0]);
    sys_close(sv[0] as u64);
    sys_close(sv[1] as u64);
    check(b"sockfs", sm == SOCKFS_MAGIC, sm)
}

/// An eventfd does not open again: ENXIO through /proc, and through
/// O_EMPTYPATH since 7.2 (ENOENT before: the empty path)
fn anon() -> R {
    let e = sys_eventfd2(0, 0);
    check(b"eventfd", e >= 0, e)?;
    let e = e as i32;
    let r1 = proc_reopen(e, O_RDWR);
    let r2 = sys_openat(e, b"\0".as_ptr(), O_RDWR | O_EMPTYPATH, 0);
    sys_close(e as u64);
    for r in [r1, r2] {
        if r >= 0 {
            sys_close(r as u64);
        }
    }
    check(b"/proc", r1 == ENXIO, r1)?;
    let want = if linux_at_least(7, 2) { ENXIO } else { ENOENT };
    check(b"O_EMPTYPATH", r2 == want, r2)
}

/// A socket does not open again through /proc: ENXIO
fn socket() -> R {
    let mut sv = [0i32; 2];
    let r = sys_socketpair(AF_UNIX, SOCK_STREAM, 0, &mut sv);
    check(b"socketpair", r == 0, r)?;
    let r = proc_reopen(sv[0], O_RDWR);
    if r >= 0 {
        sys_close(r as u64);
    }
    sys_close(sv[0] as u64);
    sys_close(sv[1] as u64);
    check(b"/proc", r == ENXIO, r)
}

/// `w` writes into the pipe whose read end is `rd`: one byte arrives
fn flows(w: i64, rd: i32, c: u8) -> R {
    let n = sys_write(w as u64, [c].as_ptr(), 1);
    check(b"write", n == 1, n)?;
    let mut b = [0u8; 1];
    let n = sys_read(rd as u64, b.as_mut_ptr(), 1);
    check(b"same pipe", n == 1 && b[0] == c, n)
}

/// Each end of a pipe opened again through /proc joins the same pipe
fn pipe_proc() -> R {
    let mut p = [0i32; 2];
    let r = sys_pipe2(p.as_mut_ptr(), 0);
    check(b"pipe", r == 0, r)?;
    let w = proc_reopen(p[1], O_WRONLY);
    let rd = proc_reopen(p[0], O_RDONLY);
    let r = check(b"reopen write end", w >= 0, w)
        .and_then(|()| check(b"reopen read end", rd >= 0, rd))
        .and_then(|()| flows(w, p[0], b'x'))
        .and_then(|()| flows(i64::from(p[1]), rd as i32, b'y'));
    for fd in [w, rd, i64::from(p[0]), i64::from(p[1])] {
        if fd >= 0 {
            sys_close(fd as u64);
        }
    }
    r
}

/// The write end opened again with O_EMPTYPATH (Linux 7.2) joins it
fn pipe_emptypath() -> R {
    let mut p = [0i32; 2];
    let r = sys_pipe2(p.as_mut_ptr(), 0);
    check(b"pipe", r == 0, r)?;
    let w = sys_openat(p[1], b"\0".as_ptr(), O_WRONLY | O_EMPTYPATH, 0);
    let r = if linux_at_least(7, 2) {
        check(b"reopen", w >= 0, w).and_then(|()| flows(w, p[0], b'z'))
    } else {
        check(b"before 7.2", w == ENOENT, w)
    };
    for fd in [w, i64::from(p[0]), i64::from(p[1])] {
        if fd >= 0 {
            sys_close(fd as u64);
        }
    }
    r
}
