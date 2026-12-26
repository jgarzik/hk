//! io-wq: requests that would block run in io worker threads of the
//! submitter's process (Linux io_uring/io-wq.c, create_io_thread):
//! - IO_URING_PUNT_PIPE: a read of an empty pipe does not block
//!   io_uring_enter; it completes, into the submitter's buffer, once
//!   data is written
//! - IO_URING_ASYNC_WORKER: an IOSQE_ASYNC request runs in an io worker,
//!   a thread of the process (/proc/self/status Threads)
//! - IO_URING_PUNT_EXIT: a process exiting with a read blocked in a
//!   worker is reaped
//! - IO_URING_DRAIN: an IOSQE_IO_DRAIN request waits for the one before
//!   it without blocking io_uring_enter; the CQEs come in order
//! - IO_URING_DRAIN_ORDER: over many rounds, the CQE of a request a
//!   worker ends is never behind that of the drain its end lets go
//!   (which another worker runs)
//! - IO_URING_LINK: a chain behind a blocked read does not block
//!   io_uring_enter and runs in order
//! - IO_URING_FIXED_PAGES: READ_FIXED of a buffered file fills the
//!   registered buffer's pinned pages, not whatever is mapped at its
//!   address now (Linux ITER_BVEC)
//! - IO_URING_WORKER_CRED: a request punted to a worker made while the
//!   submitter was root runs with the submitter's credentials at
//!   submission (Linux io_prep_async_work's req->creds): after a drop to
//!   an unprivileged uid, an openat of a 0600 root file is EACCES

use super::Ring;
use super::dio::Buf;
use super::wait::now_ms;
use crate::harness::{R, check, report_r};
use crate::helpers::{read_file, sleep_ms};
use core::ffi::CStr;
use hk_syscall::GeteventsArg;
use hk_syscall::Space;
use hk_syscall::{
    AT_FDCWD, IORING_ENTER_GETEVENTS, IORING_OP_NOP, IORING_OP_OPENAT, IORING_OP_READ,
    IORING_OP_READ_FIXED, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, O_CREAT, O_RDONLY, O_WRONLY,
    PROT_READ, PROT_WRITE, sys_close, sys_exit, sys_fchmod, sys_fork, sys_kill, sys_memfd_create,
    sys_openat, sys_pipe2, sys_setresuid, sys_unlink, sys_wait4, sys_write,
};
use hk_syscall::{IoUringSqe, RegBuf, sys_io_uring_register_buffers};

const IOSQE_IO_DRAIN: u8 = 1 << 1;
const IOSQE_IO_LINK: u8 = 1 << 2;
const IOSQE_ASYNC: u8 = 1 << 4;
const EACCES: i64 = -13;

/// A test and its name
type Case = (&'static [u8], fn() -> R);

pub fn run_tests() {
    let cases: [Case; 8] = [
        (b"IO_URING_PUNT_PIPE", punt_pipe),
        (b"IO_URING_ASYNC_WORKER", async_worker),
        (b"IO_URING_PUNT_EXIT", punt_exit),
        (b"IO_URING_DRAIN", drain),
        (b"IO_URING_DRAIN_ORDER", drain_order),
        (b"IO_URING_LINK", link),
        (b"IO_URING_FIXED_PAGES", fixed_pages),
        (b"IO_URING_WORKER_CRED", worker_cred),
    ];
    for (name, t) in cases {
        report_r(name, t());
    }
}

/// A pipe: (read end, write end)
fn pipe() -> Result<(i32, i32), (&'static [u8], i64)> {
    let mut p = [0i32; 2];
    let n = sys_pipe2(&mut p, 0);
    check(b"pipe2", n == 0, n)?;
    Ok((p[0], p[1]))
}

/// A child that writes `data` to `fd` after `ms` ms, then exits; its pid
fn writer(fd: i32, ms: u64, data: &'static [u8]) -> Result<i64, (&'static [u8], i64)> {
    let pid = sys_fork();
    if pid == 0 {
        sleep_ms(ms);
        sys_write(fd as u64, data);
        sys_exit(0);
    }
    check(b"fork", pid > 0, pid)?;
    Ok(pid)
}

use crate::helpers::wait_child;

/// Wait up to 2 s for `n` CQEs
fn wait(r: &Ring, n: u32) -> i64 {
    let ts = hk_syscall::Timespec {
        tv_sec: 2,
        tv_nsec: 0,
    };
    let arg = GeteventsArg {
        ts: Some(&ts),
        ..GeteventsArg::default()
    };
    r.enter_arg(0, n, IORING_ENTER_GETEVENTS, Some(&arg))
}

/// Submit what is queued; how long io_uring_enter took (ms)
fn submit_timed(r: &Ring, n: u32) -> Result<i64, (&'static [u8], i64)> {
    let t = now_ms();
    let k = r.enter(n, 0, 0);
    let dt = now_ms() - t;
    check(b"submit", k == i64::from(n), k)?;
    Ok(dt)
}

fn punt_pipe() -> R {
    let (rd, wr) = pipe()?;
    let res = (|| {
        let mut r = Ring::simple(4).map_err(|e| (&b"ring"[..], e))?;
        let mut buf = [0u8; 16];
        // SAFETY: `buf` outlives the request, awaited below
        r.push(unsafe {
            IoUringSqe::mem(IORING_OP_READ, rd, buf.as_mut_ptr() as u64, 16, u64::MAX, 1)
        });
        let pid = writer(wr, 300, b"hello")?;
        let dt = submit_timed(&r, 1)?;
        let early = r.pop();
        let n = wait(&r, 1);
        let c = r.pop();
        wait_child(pid);
        check(b"enter blocked (ms)", dt < 200, dt)?;
        check(b"cqe before the write", early.is_none(), 0)?;
        check(b"wait", n == 0, n)?;
        let c = c.ok_or((&b"no cqe"[..], 0))?;
        check(b"res", c.res == 5, i64::from(c.res))?;
        check(b"data", &buf[..5] == b"hello", 0)
    })();
    sys_close(rd as u64);
    sys_close(wr as u64);
    res
}

/// This process's threads (/proc/self/status Threads)
fn threads() -> i64 {
    let mut b = [0u8; 2048];
    let n = read_file(c"/proc/self/status", &mut b);
    let s = &b[..n.max(0) as usize];
    s.split(|&c| c == b'\n')
        .find(|l| l.starts_with(b"Threads:"))
        .map(|l| {
            l[8..]
                .iter()
                .filter(|c| c.is_ascii_digit())
                .fold(0i64, |v, &c| v * 10 + i64::from(c - b'0'))
        })
        .unwrap_or(-1)
}

/// In a fresh child (no workers yet): an IOSQE_ASYNC read of an empty
/// pipe runs in a new thread; exit code 0 if so
fn async_child(rd: i32, wr: i32) -> u64 {
    let Ok(mut r) = Ring::simple(4) else { return 1 };
    let before = threads();
    let mut buf = [0u8; 8];
    // SAFETY: `buf` outlives the request, awaited below
    let mut s =
        unsafe { IoUringSqe::mem(IORING_OP_READ, rd, buf.as_mut_ptr() as u64, 8, u64::MAX, 1) };
    s.flags = IOSQE_ASYNC;
    r.push(s);
    if r.enter(1, 0, 0) != 1 {
        return 2;
    }
    sleep_ms(100);
    let during = threads();
    sys_write(wr as u64, b"x");
    if wait(&r, 1) != 0 {
        return 3;
    }
    match r.pop() {
        Some(c) if c.res == 1 => {}
        _ => return 4,
    }
    if during <= before {
        return 5;
    }
    0
}

fn async_worker() -> R {
    let (rd, wr) = pipe()?;
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(async_child(rd, wr));
    }
    let mut st = 0;
    let w = sys_wait4(pid, Some(&mut st), 0, None);
    sys_close(rd as u64);
    sys_close(wr as u64);
    check(b"fork", pid > 0 && w == pid, pid)?;
    check(b"child", st >> 8 == 0, i64::from(st >> 8))
}

/// In a child: a read of an empty pipe goes to a worker, then exit
fn exit_child(rd: i32) -> u64 {
    let Ok(mut r) = Ring::simple(4) else { return 1 };
    let mut buf = [0u8; 8];
    // SAFETY: `buf` outlives the request: the process exits from here
    r.push(unsafe { IoUringSqe::mem(IORING_OP_READ, rd, buf.as_mut_ptr() as u64, 8, u64::MAX, 1) });
    if r.enter(1, 0, 0) != 1 {
        return 2;
    }
    core::mem::forget(r);
    0
}

fn punt_exit() -> R {
    let (rd, wr) = pipe()?;
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(exit_child(rd));
    }
    let res = (|| {
        check(b"fork", pid > 0, pid)?;
        let mut st = 0;
        for _ in 0..300 {
            if sys_wait4(pid, Some(&mut st), 1, None) == pid {
                return check(b"child status", st >> 8 == 0, i64::from(st >> 8));
            }
            sleep_ms(10);
        }
        sys_kill(pid, 9);
        wait_child(pid);
        check(b"child never exited", false, 0)
    })();
    sys_close(rd as u64);
    sys_close(wr as u64);
    res
}

fn drain() -> R {
    let (rd, wr) = pipe()?;
    let res = (|| {
        let mut r = Ring::simple(4).map_err(|e| (&b"ring"[..], e))?;
        let mut buf = [0u8; 8];
        // SAFETY: `buf` outlives the request, awaited below
        r.push(unsafe {
            IoUringSqe::mem(IORING_OP_READ, rd, buf.as_mut_ptr() as u64, 8, u64::MAX, 1)
        });
        let mut d = IoUringSqe::new(IORING_OP_NOP, -1, 2);
        d.flags = IOSQE_IO_DRAIN;
        r.push(d);
        let pid = writer(wr, 300, b"y")?;
        let dt = submit_timed(&r, 2)?;
        let early = r.pop();
        let n = wait(&r, 2);
        wait_child(pid);
        check(b"enter blocked (ms)", dt < 200, dt)?;
        check(b"cqe before the write", early.is_none(), 0)?;
        check(b"wait", n == 0, n)?;
        let a = r.pop().ok_or((&b"no first cqe"[..], 0))?;
        let b = r.pop().ok_or((&b"no second cqe"[..], 0))?;
        check(
            b"read first",
            a.user_data == 1 && a.res == 1,
            a.user_data as i64,
        )?;
        check(
            b"drain second",
            b.user_data == 2 && b.res == 0,
            b.user_data as i64,
        )
    })();
    sys_close(rd as u64);
    sys_close(wr as u64);
    res
}

/// Rounds of an IOSQE_ASYNC NOP, which a worker ends, and a drain NOP
/// behind it, which that end hands to another worker: the CQEs come in
/// the order of the SQEs every time. Across CPUs (the other worker
/// starts while the first is still in its wakeup), then in a child on
/// one CPU (the worker woken may run before the one that woke it goes
/// on).
fn drain_order() -> R {
    const ROUNDS: u32 = 500;
    const WHAT: &[u8] = b"rounds (1 ring, 2 submit, 3 wait, 4 order)";
    let n = drain_rounds(ROUNDS);
    check(WHAT, n == 0, n as i64)?;
    let pid = sys_fork();
    if pid == 0 {
        // Its io workers, made later, inherit the one CPU
        hk_syscall::sys_sched_setaffinity(0, &1u64);
        sys_exit(drain_rounds(ROUNDS));
    }
    check(b"fork", pid > 0, pid)?;
    let mut st = 0;
    while sys_wait4(pid, Some(&mut st), 0, None) == -4 {}
    check(WHAT, st == 0, i64::from(st >> 8))
}

/// `rounds` of the two requests on a ring of its own: 0, or what failed
fn drain_rounds(rounds: u32) -> u64 {
    let Ok(mut r) = Ring::simple(4) else {
        return 1;
    };
    for _ in 0..rounds {
        let mut a = IoUringSqe::new(IORING_OP_NOP, -1, 1);
        a.flags = IOSQE_ASYNC;
        r.push(a);
        let mut d = IoUringSqe::new(IORING_OP_NOP, -1, 2);
        d.flags = IOSQE_IO_DRAIN;
        r.push(d);
        if r.enter(2, 0, 0) != 2 {
            return 2;
        }
        if wait(&r, 2) != 0 {
            return 3;
        }
        let (Some(a), Some(b)) = (r.pop(), r.pop()) else {
            return 3;
        };
        if (a.user_data, a.res, b.user_data, b.res) != (1, 0, 2, 0) {
            return 4;
        }
    }
    0
}

fn link() -> R {
    let (rd, wr) = pipe()?;
    let res = (|| {
        let mut r = Ring::simple(4).map_err(|e| (&b"ring"[..], e))?;
        let mut buf = [0u8; 8];
        // One byte asked: not short (a short read breaks the chain)
        // SAFETY: `buf` outlives the request, awaited below
        let mut a =
            unsafe { IoUringSqe::mem(IORING_OP_READ, rd, buf.as_mut_ptr() as u64, 1, u64::MAX, 1) };
        a.flags = IOSQE_IO_LINK;
        r.push(a);
        r.push(IoUringSqe::new(IORING_OP_NOP, -1, 2));
        let pid = writer(wr, 300, b"z")?;
        let dt = submit_timed(&r, 2)?;
        let n = wait(&r, 2);
        wait_child(pid);
        check(b"enter blocked (ms)", dt < 200, dt)?;
        check(b"wait", n == 0, n)?;
        let a = r.pop().ok_or((&b"no first cqe"[..], 0))?;
        let b = r.pop().ok_or((&b"no second cqe"[..], 0))?;
        check(
            b"read first",
            a.user_data == 1 && a.res == 1,
            a.user_data as i64,
        )?;
        check(
            b"nop second",
            b.user_data == 2 && b.res == 0,
            b.user_data as i64,
        )
    })();
    sys_close(rd as u64);
    sys_close(wr as u64);
    res
}

fn fixed_pages() -> R {
    let mut vm = Space::new();
    let fd = sys_memfd_create(c"fx", 0);
    check(b"memfd", fd >= 0, fd)?;
    let fd = fd as i32;
    let res = (|| {
        let data = [0x5au8; 4096];
        let w = sys_write(fd as u64, &data);
        check(b"write", w == 4096, w)?;
        let mut r = Ring::simple(4).map_err(|e| (&b"ring"[..], e))?;
        let mut b = Buf::new(4096)?;
        b.bytes_mut(0, 4096).fill(1);
        let b = vm.take(b.into_map());
        let all = RegBuf { base: b, len: 4096 };
        let n = sys_io_uring_register_buffers(r.fd as u32, &[all]);
        check(b"register", n == 0, n)?;
        // New pages at the buffer's address; the registered ones stay
        // pinned, unmapped
        let p = vm.mmap(
            b,
            4096,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
            -1,
            0,
        );
        check(b"remap", p as u64 == b, p)?;
        // SAFETY: mapped until after the request, awaited below
        r.push(unsafe { IoUringSqe::mem(IORING_OP_READ_FIXED, fd, b, 4096, 0, 1) });
        let k = r.submit_wait(1, 1);
        check(b"enter", k == 1, k)?;
        let c = r.pop().ok_or((&b"no cqe"[..], 0))?;
        check(b"res", c.res == 4096, i64::from(c.res))?;
        check(
            b"new pages untouched",
            vm.differs(b, 4096, |_| 0).is_none(),
            0,
        )
    })();
    sys_close(fd as u64);
    res
}

const CRED_OPEN: &CStr = c"/tmp/uring_cred_open";
const CRED_ROOT: &CStr = c"/tmp/uring_cred_root";

/// An IOSQE_ASYNC openat of `path` read-only through `r`: its result
fn async_open(r: &mut Ring, path: &CStr, ud: u64) -> i64 {
    // SAFETY: `path` outlives the request, awaited below
    let mut s =
        unsafe { IoUringSqe::mem(IORING_OP_OPENAT, AT_FDCWD, path.as_ptr() as u64, 0, 0, ud) };
    s.op_flags = O_RDONLY;
    s.flags = IOSQE_ASYNC;
    r.push(s);
    if r.enter(1, 0, 0) != 1 || wait(r, 1) != 0 {
        return -1000;
    }
    r.pop().map_or(-1001, |c| i64::from(c.res))
}

/// In a root child: a worker made by an openat as root, then a drop to
/// uid 65534; exit code 0 if the punted openat of the root file is
/// EACCES
fn cred_child() -> u64 {
    let Ok(mut r) = Ring::simple(4) else { return 1 };
    let fd = async_open(&mut r, CRED_OPEN, 1);
    if fd < 0 {
        return 2;
    }
    sys_close(fd as u64);
    if sys_setresuid(65534, 65534, 65534) != 0 {
        return 3;
    }
    // The submitter itself is refused
    let d = sys_openat(AT_FDCWD, CRED_ROOT, O_RDONLY, 0);
    if d != EACCES {
        return 4;
    }
    match async_open(&mut r, CRED_ROOT, 2) {
        EACCES => 0,
        n if n >= 0 => 5,
        _ => 6,
    }
}

/// A file at `path` with `mode`, made as root
fn make_file(path: &CStr, mode: u32) -> R {
    let fd = sys_openat(AT_FDCWD, path, O_CREAT | O_WRONLY, mode);
    check(b"create", fd >= 0, fd)?;
    sys_fchmod(fd as i32, mode);
    sys_close(fd as u64);
    Ok(())
}

fn worker_cred() -> R {
    let res = (|| {
        make_file(CRED_OPEN, 0o644)?;
        make_file(CRED_ROOT, 0o600)?;
        let pid = sys_fork();
        if pid == 0 {
            sys_exit(cred_child());
        }
        check(b"fork", pid > 0, pid)?;
        let mut st = 0;
        sys_wait4(pid, Some(&mut st), 0, None);
        check(b"child", st >> 8 == 0, i64::from(st >> 8))
    })();
    sys_unlink(CRED_OPEN);
    sys_unlink(CRED_ROOT);
    res
}
