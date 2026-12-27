//! splice, sendfile, vmsplice and copy_file_range limits (Linux
//! fs/splice.c, fs/read_write.c)
//!
//! Tests:
//! - SPLICE_PIPE_FILE_SHORT: a pipe-to-file splice shorter than the pipe
//!   buffer leaves the rest in the pipe (iter_file_splice_write)
//! - SPLICE_ARGS: unknown flags are EINVAL, an offset on a pipe-to-pipe
//!   splice is ESPIPE, an O_APPEND output is EINVAL, a file offset the
//!   splice would carry past the largest offset is EINVAL
//! - SENDFILE_ARGS: a zero count still checks the fds (EBADF), an
//!   offset the transfer would carry past the largest offset is EINVAL
//! - SENDFILE_SHORT: a transfer the output takes only a part of moves the
//!   input's position by that part (splice_direct_to_actor)
//! - VMSPLICE_IOV: more than IOV_MAX segments and a length negative as
//!   ssize_t are EINVAL (import_iovec)
//! - COPY_FILE_RANGE_ARGS: a zero length still checks the fds (EBADF),
//!   a negative offset is EINVAL, an O_APPEND output is EBADF, an
//!   overlapping range of one file is EINVAL
//! - SPLICE_WAIT: a blocking splice (pipe to file, pipe to pipe) or tee
//!   on an empty pipe with a writer waits for data, and a blocking file
//!   to pipe splice on a full pipe waits for room (Linux
//!   splice_from_pipe_next, ipipe_prep, wait_for_space); to a pipe with
//!   no reader it is EPIPE (SIGPIPE ignored); nonblocking, tee on an
//!   empty pipe with a writer is EAGAIN and pipe to pipe from one with
//!   no writer is 0
//! - VMSPLICE_WAIT: vmsplice into a full pipe waits for room, into one
//!   with no reader is EPIPE (Linux wait_for_space), takes a segment
//!   longer than a page whole, and one buffer per page touched: a short
//!   segment across a page boundary into one free slot is partial,
//!   and a later write does not merge into its buffer (iter_to_pipe)
//! - TEE_FLAGS: tee with an unknown flag is EINVAL, also for a zero
//!   length and bad descriptors (the flags come first)
//! - SENDFILE_APPEND: sendfile to an O_APPEND file is EINVAL, whatever
//!   the count, and appends nothing (do_splice_direct)
//! - SENDFILE_STREAM_IN: sendfile from an input that cannot seek (a
//!   socket) to a file is EINVAL, whatever the count, and takes nothing
//!   from it; with an offset it is ESPIPE; to a pipe it goes
//!   (splice_direct_to_actor, splice_file_to_pipe)
//! - SENDFILE_PIPE_ROOM: sendfile to a pipe waits for room before it
//!   looks at the count: no reader is EPIPE and a full nonblocking pipe
//!   EAGAIN for a count of 0 too (splice_file_to_pipe's wait_for_space)
//! - VMSPLICE_EMPTY: vmsplice of no bytes is 0 without looking at the
//!   pipe: one with no reader is no EPIPE, a file is no EBADF
//! - SPLICE_MERGE: only write() makes a mergeable buffer (Linux
//!   pipe_write): a write after a file-to-pipe splice, a tee or a
//!   partial pipe-to-pipe move takes its own buffer, one after a whole
//!   buffer's pipe-to-pipe move merges into it (splice_pipe_to_pipe)

use crate::harness::T;
use core::ffi::CStr;
use hk_syscall::SigAction;
use hk_syscall::{
    CLOCK_MONOTONIC, EFD_NONBLOCK, F_SETFL, IoIn, O_APPEND, O_CREAT, O_NONBLOCK, O_RDWR, O_TRUNC,
    SEEK_SET, SIGPIPE, SYS_VMSPLICE, Span, Timespec, sys_close, sys_copy_file_range, sys_eventfd2,
    sys_exit, sys_fcntl, sys_fork, sys_getpid, sys_inotify_init1, sys_lseek, sys_memfd_create,
    sys_mq_open, sys_mq_unlink, sys_nanosleep, sys_open, sys_pidfd_open, sys_pipe2, sys_pread64,
    sys_pwrite64, sys_read, sys_rt_sigaction, sys_sendfile, sys_signalfd4, sys_socketpair,
    sys_splice, sys_tee, sys_timerfd_create, sys_unlink, sys_vmsplice, sys_write, syscall6,
};

const SRC: &CStr = c"/splice_src";
const DST: &CStr = c"/splice_dst";
const EBADF: i64 = -9;
const EINVAL: i64 = -22;
const ESPIPE: i64 = -29;
const EAGAIN: i64 = -11;
const EPIPE: i64 = -32;
const SPLICE_F_NONBLOCK: u32 = 2;

pub fn run_tests() {
    pipe_file_short();
    splice_args();
    sendfile_args();
    sendfile_short();
    vmsplice_iov();
    copy_file_range_args();
    splice_wait();
    vmsplice_wait();
    splice_merge();
    tee_flags();
    sendfile_append();
    sendfile_stream_in();
    sendfile_pipe_room();
    sendfile_memfd();
    sendfile_anon_inode();
    vmsplice_empty();
    sys_unlink(SRC);
    sys_unlink(DST);
}

/// A fresh file at `path` holding `data`, open read-write (plus `extra`
/// flags)
fn file(path: &CStr, data: &[u8], extra: u32) -> i32 {
    let fd = sys_open(path, O_RDWR | O_CREAT | O_TRUNC | extra, 0o600) as i32;
    if fd >= 0 && !data.is_empty() {
        sys_pwrite64(fd, data, 0);
    }
    fd
}

fn close(fd: i32) {
    sys_close(fd as u64);
}

fn pipe() -> [i32; 2] {
    let mut p = [-1i32; 2];
    sys_pipe2(&mut p, 0);
    p
}

fn pipe_file_short() {
    let mut t = T::new(b"SPLICE_PIPE_FILE_SHORT");
    let p = pipe();
    let out = file(DST, b"", 0);
    sys_write(p[1] as u64, b"ABCDEFGH");
    close(p[1]);
    t.eq(b"first", sys_splice(p[0], None, out, None, 3, 0), 3);
    // The writer is gone: the rest, then EOF
    t.eq(b"second", sys_splice(p[0], None, out, None, 100, 0), 5);
    let mut buf = [0u8; 16];
    let n = sys_pread64(out, &mut buf, 0);
    t.ok(b"file", n == 8 && &buf[..8] == b"ABCDEFGH", n);
    close(p[0]);
    close(out);
    t.done();
}

fn splice_args() {
    let mut t = T::new(b"SPLICE_ARGS");
    let a = pipe();
    let b = pipe();
    sys_write(a[1] as u64, b"xyz");
    t.eq(
        b"flags",
        sys_splice(a[0], None, b[1], None, 1, 0x10),
        EINVAL,
    );
    let mut off: i64 = 0;
    t.eq(
        b"p2p offset",
        sys_splice(a[0], Some(&mut off), b[1], None, 1, 0),
        ESPIPE,
    );
    let app = file(DST, b"", O_APPEND);
    t.eq(b"append", sys_splice(a[0], None, app, None, 1, 0), EINVAL);
    close(app);
    let out = file(DST, b"", 0);
    let mut far: i64 = i64::MAX - 1;
    t.eq(
        b"far out",
        sys_splice(a[0], None, out, Some(&mut far), 3, 0),
        EINVAL,
    );
    close(out);
    let src = file(SRC, b"data", 0);
    let mut far: i64 = i64::MAX - 1;
    t.eq(
        b"far in",
        sys_splice(src, Some(&mut far), b[1], None, 3, 0),
        EINVAL,
    );
    close(src);
    for fd in [a[0], a[1], b[0], b[1]] {
        close(fd);
    }
    t.done();
}

fn tee_flags() {
    let mut t = T::new(b"TEE_FLAGS");
    let a = pipe();
    let b = pipe();
    sys_write(a[1] as u64, b"xyz");
    t.eq(b"flags", sys_tee(a[0], b[1], 1, 0x10), EINVAL);
    t.eq(b"flags, no length", sys_tee(a[0], b[1], 0, 0x10), EINVAL);
    t.eq(b"flags, bad fds", sys_tee(-1, -1, 1, 0x10), EINVAL);
    t.eq(b"no length, bad fds", sys_tee(-1, -1, 0, 0), 0);
    t.eq(b"tee", sys_tee(a[0], b[1], 1, 0), 1);
    for fd in [a[0], a[1], b[0], b[1]] {
        close(fd);
    }
    t.done();
}

fn sendfile_append() {
    let mut t = T::new(b"SENDFILE_APPEND");
    let src = file(SRC, b"data", 0);
    let out = file(DST, b"12", O_APPEND);
    t.eq(b"append", sys_sendfile(out, src, None, 4), EINVAL);
    t.eq(b"append, no count", sys_sendfile(out, src, None, 0), EINVAL);
    t.eq(b"size", sys_lseek(out, 0, 2), 2);
    t.eq(b"input position", sys_lseek(src, 0, 1), 0);
    close(src);
    close(out);
    t.done();
}

fn sendfile_stream_in() {
    const AF_UNIX: i32 = 1;
    // Nonblocking: a read too many is an error, not a wait
    const STREAM: i32 = 1 | O_NONBLOCK as i32;
    let mut t = T::new(b"SENDFILE_STREAM_IN");
    let mut sv = [-1i32; 2];
    t.eq(b"pair", sys_socketpair(AF_UNIX, STREAM, 0, &mut sv), 0);
    t.eq(b"queued", sys_write(sv[0] as u64, b"ab"), 2);
    let out = file(DST, b"", 0);
    t.eq(b"to a file", sys_sendfile(out, sv[1], None, 1), EINVAL);
    t.eq(b"no count", sys_sendfile(out, sv[1], None, 0), EINVAL);
    let mut off: i64 = 0;
    let r = sys_sendfile(out, sv[1], Some(&mut off), 1);
    t.eq(b"at an offset", r, ESPIPE);
    t.eq(b"nothing written", sys_lseek(out, 0, 2), 0);
    // To a pipe the socket is read
    let p = pipe();
    t.eq(b"to a pipe", sys_sendfile(p[1], sv[1], None, 1), 1);
    let mut b = [0u8; 4];
    t.eq(b"piped", sys_read(p[0] as u64, &mut b), 1);
    t.eq(b"left", sys_read(sv[1] as u64, &mut b), 1);
    t.ok(b"in order", b[0] == b'b', b[0].into());
    for fd in [sv[0], sv[1], out, p[0], p[1]] {
        close(fd);
    }
    t.done();
}

fn sendfile_pipe_room() {
    let mut t = T::new(b"SENDFILE_PIPE_ROOM");
    let src = file(SRC, b"data", 0);
    // Room: nothing to send is 0
    let p = pipe();
    t.eq(b"room", sys_sendfile(p[1], src, None, 0), 0);
    close(p[0]);
    close(p[1]);
    // Full, and the output does not block
    let p = full_pipe();
    sys_fcntl(p[1], F_SETFL, u64::from(O_NONBLOCK));
    t.eq(b"full", sys_sendfile(p[1], src, None, 0), EAGAIN);
    t.eq(b"full, a byte", sys_sendfile(p[1], src, None, 1), EAGAIN);
    // No reader
    close(p[0]);
    sigpipe(SigAction::IGN);
    t.eq(b"no reader", sys_sendfile(p[1], src, None, 0), EPIPE);
    sigpipe(SigAction::DFL);
    t.eq(b"input position", sys_lseek(src, 0, 1), 0);
    close(p[1]);
    close(src);
    t.done();
}

fn vmsplice_empty() {
    let mut t = T::new(b"VMSPLICE_EMPTY");
    let p = pipe();
    close(p[0]);
    // No reader: a write would be EPIPE
    sigpipe(SigAction::IGN);
    let empty: [u8; 0] = [];
    t.eq(b"no segments", sys_vmsplice(p[1], &[], 0), 0);
    t.eq(
        b"empty segment",
        sys_vmsplice(p[1], &[IoIn::new(&empty)], 0),
        0,
    );
    let out = file(DST, b"", 0);
    t.eq(b"file", sys_vmsplice(out, &[IoIn::new(&empty)], 0), 0);
    t.eq(
        b"byte, no reader",
        sys_vmsplice(p[1], &[IoIn::new(b"x")], 0),
        -32,
    );
    sigpipe(SigAction::DFL);
    close(out);
    close(p[1]);
    t.done();
}

fn sendfile_args() {
    let mut t = T::new(b"SENDFILE_ARGS");
    t.eq(b"zero count", sys_sendfile(-1, -1, None, 0), EBADF);
    let src = file(SRC, b"data", 0);
    let out = file(DST, b"", 0);
    let mut far: i64 = i64::MAX - 1;
    t.eq(b"far", sys_sendfile(out, src, Some(&mut far), 10), EINVAL);
    let mut off: i64 = 1;
    t.eq(b"ok", sys_sendfile(out, src, Some(&mut off), 10), 3);
    t.eq(b"offset", off, 4);
    close(src);
    close(out);
    t.done();
}

/// 1MB from a file's own position to a nonblocking socket, drained only
/// when it is full: each call moves the position by what it sent, also
/// when that is part of a page or nothing, so every byte arrives once
fn sendfile_short() {
    const LEN: usize = 1 << 20;
    let mut t = T::new(b"SENDFILE_SHORT");
    let src = file(SRC, b"", 0);
    let mut page = [0u8; 4096];
    let byte = |at: usize| (at / 4096 + at % 251) as u8;
    for at in (0..LEN).step_by(page.len()) {
        page.iter_mut()
            .enumerate()
            .for_each(|(i, b)| *b = byte(at + i));
        sys_pwrite64(src, &page, at as i64);
    }
    let mut sv = [-1i32; 2];
    const AF_UNIX: i32 = 1;
    const STREAM_NONBLOCK: i32 = 1 | O_NONBLOCK as i32;
    t.eq(
        b"socketpair",
        sys_socketpair(AF_UNIX, STREAM_NONBLOCK, 0, &mut sv),
        0,
    );
    let (mut sent, mut seen, mut wrong, mut full) = (0usize, 0usize, 0i64, 0);
    while seen < LEN && wrong == 0 {
        // An odd length: the last part of a call is no whole page
        let n = sys_sendfile(sv[0], src, None, 100_001);
        if n > 0 {
            sent += n as usize;
            continue;
        }
        if n == EAGAIN {
            full += 1;
        } else if n != 0 {
            wrong = n;
        }
        if sys_lseek(src, 0, 1) != sent as i64 {
            wrong = 1;
        }
        let before = seen;
        loop {
            let n = sys_read(sv[1] as u64, &mut page[..1000]);
            if n <= 0 {
                break;
            }
            let got = &page[..n as usize];
            if got.iter().enumerate().any(|(i, &b)| b != byte(seen + i)) {
                wrong = 2;
            }
            seen += n as usize;
        }
        if seen == before {
            break;
        }
    }
    t.eq(b"position and data", wrong, 0);
    t.eq(b"received", seen as i64, LEN as i64);
    t.ok(b"socket was full", full > 0, full);
    for fd in [src, sv[0], sv[1]] {
        close(fd);
    }
    t.done();
}

fn vmsplice_iov() {
    let mut t = T::new(b"VMSPLICE_IOV");
    let p = pipe();
    let byte = 0u8;
    let iov = [IoIn::new(&byte); 2];
    // SAFETY: the kernel refuses the count before it looks at the vector
    let max = unsafe {
        syscall6(
            SYS_VMSPLICE,
            p[1] as u64,
            iov.as_ptr() as u64,
            1025,
            0,
            0,
            0,
        )
    };
    t.eq(b"iov_max", max, EINVAL);
    // SAFETY: the kernel refuses the length before it reads anything
    let neg = unsafe { Span::new((&raw const byte).cast_mut(), usize::MAX) };
    let neg = [IoIn::new(&byte), IoIn::new(neg)];
    t.eq(b"neg len", sys_vmsplice(p[1], &neg, 0), EINVAL);
    t.eq(b"ok", sys_vmsplice(p[1], &iov, 0), 2);
    close(p[0]);
    close(p[1]);
    t.done();
}

fn copy_file_range_args() {
    let mut t = T::new(b"COPY_FILE_RANGE_ARGS");
    t.eq(
        b"zero len",
        sys_copy_file_range(-1, None, -1, None, 0, 0),
        EBADF,
    );
    let src = file(SRC, b"0123456789", 0);
    let out = file(DST, b"", 0);
    let mut neg = (-100i64) as u64;
    t.eq(
        b"neg off",
        sys_copy_file_range(src, Some(&mut neg), out, None, 4, 0),
        EINVAL,
    );
    let app = file(DST, b"", O_APPEND);
    t.eq(
        b"append",
        sys_copy_file_range(src, None, app, None, 4, 0),
        EBADF,
    );
    close(app);
    let (mut i, mut o) = (0u64, 2u64);
    t.eq(
        b"overlap",
        sys_copy_file_range(src, Some(&mut i), src, Some(&mut o), 4, 0),
        EINVAL,
    );
    let (mut i, mut o) = (6u64, 0u64);
    t.eq(
        b"ok",
        sys_copy_file_range(src, Some(&mut i), out, Some(&mut o), 100, 0),
        4,
    );
    t.ok(b"offsets", i == 10 && o == 4, (i * 100 + o) as i64);
    close(src);
    close(out);
    t.done();
}

/// After 50 ms, in a child: write "XY" to `fd`, or read a page from it
/// if `drain`; the child's pid
fn later(fd: i32, drain: bool) -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        let ts = Timespec {
            tv_sec: 0,
            tv_nsec: 50_000_000,
        };
        sys_nanosleep(&ts, None);
        let mut buf = [0u8; 4096];
        if drain {
            sys_read(fd as u64, &mut buf);
        } else {
            sys_write(fd as u64, b"XY");
        }
        sys_exit(0);
    }
    pid
}

use crate::helpers::wait_child;

/// A pipe whose buffer is full (page writes until EAGAIN)
fn full_pipe() -> [i32; 2] {
    let p = pipe();
    let page = [b'p'; 4096];
    sys_fcntl(p[1], F_SETFL, u64::from(O_NONBLOCK));
    while sys_write(p[1] as u64, &page) > 0 {}
    sys_fcntl(p[1], F_SETFL, 0);
    p
}

/// Set SIGPIPE's disposition
fn sigpipe(a: SigAction) {
    sys_rt_sigaction(SIGPIPE, Some(&a), None);
}

fn splice_wait() {
    let mut t = T::new(b"SPLICE_WAIT");
    // Empty pipe, writer open: the data comes after the call started
    let p = pipe();
    let out = file(DST, b"", 0);
    let pid = later(p[1], false);
    t.eq(b"pipe->file", sys_splice(p[0], None, out, None, 16, 0), 2);
    wait_child(pid);
    let q = pipe();
    let pid = later(p[1], false);
    t.eq(b"pipe->pipe", sys_splice(p[0], None, q[1], None, 16, 0), 2);
    wait_child(pid);
    let pid = later(p[1], false);
    t.eq(b"tee", sys_tee(p[0], q[1], 16, 0), 2);
    wait_child(pid);
    // Nonblocking on the empty pipe (its writer still open): EAGAIN; the
    // other way round, from `q` with no writer once drained: 0
    let mut buf = [0u8; 16];
    sys_read(p[0] as u64, &mut buf);
    t.eq(
        b"tee nb",
        sys_tee(p[0], q[1], 16, SPLICE_F_NONBLOCK),
        EAGAIN,
    );
    sys_read(q[0] as u64, &mut buf);
    close(q[1]);
    t.eq(
        b"pipe->pipe nb eof",
        sys_splice(q[0], None, p[1], None, 16, SPLICE_F_NONBLOCK),
        0,
    );
    close(q[0]);
    // Full pipe: room comes after the call started
    let src = file(SRC, b"0123456789abcdef", 0);
    let f = full_pipe();
    let pid = later(f[0], true);
    t.eq(b"file->pipe", sys_splice(src, None, f[1], None, 16, 0), 16);
    wait_child(pid);
    // No reader: EPIPE
    close(f[0]);
    sigpipe(SigAction::IGN);
    let mut off = 0i64;
    t.eq(
        b"file->pipe epipe",
        sys_splice(src, Some(&mut off), f[1], None, 16, 0),
        EPIPE,
    );
    sys_write(p[1] as u64, b"Z");
    t.eq(
        b"pipe->pipe epipe",
        sys_splice(p[0], None, f[1], None, 16, SPLICE_F_NONBLOCK),
        EPIPE,
    );
    sigpipe(SigAction::DFL);
    for fd in [p[0], p[1], f[1], out, src] {
        close(fd);
    }
    t.done();
}

/// Page aligned: where a segment crosses a page boundary decides how
/// many pipe buffers it takes (16 bytes across one need two)
#[repr(C, align(4096))]
struct VBuf([u8; 8192]);

fn vmsplice_wait() {
    let mut t = T::new(b"VMSPLICE_WAIT");
    let buf = VBuf([b'v'; 8192]);
    let iov_at = |off: usize, len: usize| [IoIn::new(&buf.0[off..off + len])];
    let iov = |len| iov_at(0, len);
    let f = full_pipe();
    let pid = later(f[0], true);
    t.eq(b"full", sys_vmsplice(f[1], &iov(16), 0), 16);
    wait_child(pid);
    // Full again; one page read frees one buffer, too few for 16 bytes
    // on two pages
    let mut page = [0u8; 4096];
    sys_read(f[0] as u64, &mut page);
    t.eq(b"straddle", sys_vmsplice(f[1], &iov_at(4088, 16), 0), 8);
    close(f[0]);
    sigpipe(SigAction::IGN);
    t.eq(b"epipe", sys_vmsplice(f[1], &iov(16), 0), EPIPE);
    sigpipe(SigAction::DFL);
    close(f[1]);
    let p = pipe();
    t.eq(b"two pages", sys_vmsplice(p[1], &iov(8192), 0), 8192);
    close(p[0]);
    close(p[1]);
    // A write after it takes its own buffer, not the vmspliced one's
    // rest: 16 slots less those two leave 14 for pages
    let p = pipe();
    sys_vmsplice(p[1], &iov(16), 0);
    sys_write(p[1] as u64, b"w");
    let page = [b'p'; 4096];
    sys_fcntl(p[1], F_SETFL, u64::from(O_NONBLOCK));
    let mut pages = 0;
    while pages < 64 && sys_write(p[1] as u64, &page) == 4096 {
        pages += 1;
    }
    t.eq(b"no merge", pages, 14);
    close(p[0]);
    close(p[1]);
    t.done();
}

/// Pages a nonblocking write still fits into `p` after a 1-byte write
/// (closes `p`): 15 if that byte merged into the buffer at the head, 14
/// if it took its own
fn pages_after_write(p: [i32; 2]) -> i64 {
    sys_write(p[1] as u64, b"w");
    let page = [b'p'; 4096];
    sys_fcntl(p[1], F_SETFL, u64::from(O_NONBLOCK));
    let mut pages = 0;
    while pages < 64 && sys_write(p[1] as u64, &page) == 4096 {
        pages += 1;
    }
    close(p[0]);
    close(p[1]);
    pages
}

fn splice_merge() {
    let mut t = T::new(b"SPLICE_MERGE");
    let src = file(SRC, b"0123456789abcdef", 0);
    let p = pipe();
    let mut off = 0i64;
    sys_splice(src, Some(&mut off), p[1], None, 16, 0);
    t.eq(b"file->pipe", pages_after_write(p), 14);
    close(src);
    // Written (mergeable) buffers in `p`, moved or linked into `q`
    let (p, q) = (pipe(), pipe());
    sys_write(p[1] as u64, b"ab");
    sys_tee(p[0], q[1], 2, 0);
    t.eq(b"tee", pages_after_write(q), 14);
    let q = pipe();
    sys_splice(p[0], None, q[1], None, 1, 0);
    t.eq(b"partial move", pages_after_write(q), 14);
    let q = pipe();
    sys_splice(p[0], None, q[1], None, 1, 0);
    t.eq(b"whole move", pages_after_write(q), 15);
    close(p[0]);
    close(p[1]);
    t.done();
}

fn sendfile_memfd() {
    let mut t = T::new(b"SENDFILE_MEMFD");
    let mfd = sys_memfd_create(c"sf_memfd", 0) as i32;
    t.ok(b"memfd_create", mfd >= 0, mfd.into());
    if mfd < 0 {
        t.done();
        return;
    }
    t.eq(b"write", sys_write(mfd as u64, b"hello memfd"), 11);
    t.eq(b"lseek", sys_lseek(mfd, 0, SEEK_SET), 0);
    let out = file(DST, b"", 0);
    t.eq(b"null off", sys_sendfile(out, mfd, None, 5), 5);
    let mut off = 5i64;
    t.eq(
        b"explicit off",
        sys_sendfile(out, mfd, Some(&mut off), 6),
        6,
    );
    t.eq(b"off advanced", off, 11);
    let mut buf = [0u8; 16];
    t.eq(b"read back", sys_pread64(out, &mut buf[..11], 0), 11);
    t.ok(b"contents", &buf[..11] == b"hello memfd", 0);
    close(out);
    close(mfd);
    t.done();
}

fn sendfile_anon_inode() {
    let mut t = T::new(b"SENDFILE_ANON_INODE");
    let out = file(DST, b"", 0);
    let p = pipe();

    // eventfd: noop_llseek (LSEEK set), no PREAD/PWRITE, no splice_read
    let efd = sys_eventfd2(1, EFD_NONBLOCK) as i32;
    t.ok(b"eventfd", efd >= 0, efd.into());
    if efd >= 0 {
        let mut off = 0i64;
        t.eq(
            b"efd sendfile file",
            sys_sendfile(out, efd, None, 8),
            EINVAL,
        );
        t.eq(
            b"efd sendfile pipe",
            sys_sendfile(p[1], efd, None, 8),
            EINVAL,
        );
        t.eq(
            b"efd sendfile off",
            sys_sendfile(out, efd, Some(&mut off), 8),
            ESPIPE,
        );
        t.eq(b"efd sendfile zero", sys_sendfile(out, efd, None, 0), 0);
        t.eq(b"efd lseek noop", sys_lseek(efd, 10, SEEK_SET), 0);
        let mut b = [0u8; 8];
        t.eq(b"efd pread", sys_pread64(efd, &mut b, 0), ESPIPE);
        // Counter must not have been consumed by failed sendfile
        t.eq(b"efd read", sys_read(efd as u64, &mut b), 8);
        t.eq(b"efd counter", i64::from_ne_bytes(b), 1);
        close(efd);
    }

    // timerfd, signalfd, inotify: same anon_inode contract
    let tfd = sys_timerfd_create(CLOCK_MONOTONIC, 0) as i32;
    if tfd >= 0 {
        let mut off = 0i64;
        let mut b = [0u8; 8];
        t.eq(b"tfd sendfile", sys_sendfile(out, tfd, None, 8), EINVAL);
        t.eq(
            b"tfd sendfile off",
            sys_sendfile(out, tfd, Some(&mut off), 8),
            ESPIPE,
        );
        t.eq(b"tfd pread", sys_pread64(tfd, &mut b, 0), ESPIPE);
        close(tfd);
    }

    let mask = 0u64;
    let sfd = sys_signalfd4(-1, &mask, 8, 0) as i32;
    if sfd >= 0 {
        let mut off = 0i64;
        let mut b = [0u8; 8];
        t.eq(b"sfd sendfile", sys_sendfile(out, sfd, None, 8), EINVAL);
        t.eq(
            b"sfd sendfile off",
            sys_sendfile(out, sfd, Some(&mut off), 8),
            ESPIPE,
        );
        t.eq(b"sfd pread", sys_pread64(sfd, &mut b, 0), ESPIPE);
        close(sfd);
    }

    let ifd = sys_inotify_init1(0) as i32;
    if ifd >= 0 {
        let mut off = 0i64;
        let mut b = [0u8; 8];
        t.eq(b"ifd sendfile", sys_sendfile(out, ifd, None, 8), EINVAL);
        t.eq(
            b"ifd sendfile off",
            sys_sendfile(out, ifd, Some(&mut off), 8),
            ESPIPE,
        );
        t.eq(b"ifd pread", sys_pread64(ifd, &mut b, 0), ESPIPE);
        close(ifd);
    }

    // pidfd: non-seekable (no LSEEK)
    let pidfd = sys_pidfd_open(sys_getpid() as i32, 0) as i32;
    if pidfd >= 0 {
        t.eq(b"pidfd lseek", sys_lseek(pidfd, 0, SEEK_SET), ESPIPE);
        t.eq(
            b"pidfd sendfile zero",
            sys_sendfile(out, pidfd, None, 0),
            EINVAL,
        );
        close(pidfd);
    }

    // mqueue: seekable + positional (pread works), but no splice_read
    let mq = sys_mq_open(c"/sf_mq_test", (O_RDWR | O_CREAT) as i32, 0o600, None) as i32;
    if mq >= 0 {
        let mut off = 0i64;
        let mut b = [0u8; 64];
        t.eq(b"mq sendfile", sys_sendfile(out, mq, None, 8), EINVAL);
        t.eq(
            b"mq sendfile off",
            sys_sendfile(out, mq, Some(&mut off), 8),
            EINVAL,
        );
        t.ok(b"mq pread", sys_pread64(mq, &mut b, 0) > 0, 0);
        close(mq);
        let _ = sys_mq_unlink(c"/sf_mq_test");
    }

    close(p[0]);
    close(p[1]);
    close(out);
    t.done();
}
