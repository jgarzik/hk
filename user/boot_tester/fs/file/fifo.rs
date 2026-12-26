//! Named pipes (Linux fs/pipe.c fifo_open, pipe_poll)
//!
//! Tests:
//! - FIFO_NODE: mknod(S_IFIFO) makes a FIFO (stat S_IFIFO), not a
//!   regular file
//! - FIFO_NONBLOCK: a nonblocking reader opens without a writer; a
//!   nonblocking writer without a reader is ENXIO; with both, data goes
//!   through, and after the writer closes the reader sees EOF; lseek is
//!   ESPIPE
//! - FIFO_BLOCKING: a blocking reader waits in open until a writer
//!   opens, then both run
//! - FIFO_RDWR: O_RDWR never waits; data left when the last file closes
//!   is gone at the next open
//! - FIFO_POLLHUP: a reader that never had a writer gets no POLLHUP; it
//!   does once a writer came and went
//! - FIFO_POLLHUP_PRESENT: a reader that opened while a writer was
//!   there gets POLLHUP when that writer closes
//! - FIFO_POLLHUP_DATA: data left by a writer that closed reads POLLIN
//!   and POLLHUP together, POLLHUP alone once drained
//! - FIFO_SPLICE: a FIFO is a pipe to splice and tee (Linux
//!   get_pipe_info); splice into a FIFO open only for reading is EBADF;
//!   preadv2 RWF_NOWAIT of a FIFO is EOPNOTSUPP (no FMODE_NOWAIT), not a
//!   blocking read
//! - FIFO_RDONLY_INJECT: a FIFO open only for reading takes no data:
//!   sendfile into it is EBADF, vmsplice on it puts nothing in the FIFO

use crate::harness::report_step;
use core::ffi::CStr;
use hk_syscall::{
    IoIn, IoOut, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY, PollFd, Stat, Timespec, sys_close,
    sys_exit, sys_fork, sys_lseek, sys_mknod, sys_nanosleep, sys_open, sys_poll, sys_read,
    sys_stat, sys_unlink, sys_wait4, sys_write,
};

const PATH: &CStr = c"/fifo_test";
const S_IFMT: u32 = 0o170000;
const S_IFIFO: u32 = 0o010000;
const ENXIO: i64 = -6;
const EAGAIN: i64 = -11;
const ESPIPE: i64 = -29;
const POLLIN: i16 = 1;
const POLLHUP: i16 = 0x10;

pub fn run_tests() {
    sys_unlink(PATH);
    if sys_mknod(PATH, S_IFIFO | 0o666, 0) != 0 {
        report_step(b"FIFO_NODE", 1);
        return;
    }
    node();
    nonblock();
    blocking();
    rdwr();
    pollhup();
    pollhup_present();
    pollhup_data();
    splice();
    rdonly_inject();
    sys_unlink(PATH);
}

fn open(flags: u32) -> i64 {
    sys_open(PATH, flags, 0)
}

fn close(fd: i64) {
    sys_close(fd as u64);
}

fn node() {
    let mut st = Stat::default();
    let r = sys_stat(PATH, &mut st);
    report_step(
        b"FIFO_NODE",
        if r == 0 && st.st_mode & S_IFMT == S_IFIFO {
            0
        } else {
            2
        },
    );
}

fn nonblock() {
    let n = b"FIFO_NONBLOCK";
    if open(O_WRONLY | O_NONBLOCK) != ENXIO {
        return report_step(n, 1);
    }
    let r = open(O_RDONLY | O_NONBLOCK);
    if r < 0 {
        return report_step(n, 2);
    }
    let w = open(O_WRONLY | O_NONBLOCK);
    if w < 0 {
        close(r);
        return report_step(n, 3);
    }
    let mut buf = [0u8; 16];
    let ok = sys_write(w as u64, b"hello") == 5
        && sys_read(r as u64, &mut buf) == 5
        && &buf[..5] == b"hello";
    let seek = sys_lseek(r as i32, 0, 0);
    close(w);
    let eof = sys_read(r as u64, &mut buf);
    close(r);
    let step = if !ok {
        4
    } else if seek != ESPIPE {
        5
    } else if eof != 0 {
        6
    } else {
        0
    };
    report_step(n, step);
}

fn blocking() {
    let n = b"FIFO_BLOCKING";
    let pid = sys_fork();
    if pid == 0 {
        // Blocks until the parent opens for writing
        let r = open(O_RDONLY);
        let mut b = [0u8; 4];
        let got = sys_read(r as u64, &mut b);
        sys_exit(if got == 1 && b[0] == b'x' { 0 } else { 1 });
    }
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 50_000_000,
    };
    sys_nanosleep(&ts, None);
    let w = open(O_WRONLY);
    let wrote = sys_write(w as u64, b"x");
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    close(w);
    report_step(
        n,
        if w < 0 || wrote != 1 {
            1
        } else if st != 0 {
            2
        } else {
            0
        },
    );
}

fn rdwr() {
    let n = b"FIFO_RDWR";
    let fd = open(O_RDWR | O_NONBLOCK);
    if fd < 0 || sys_write(fd as u64, b"abc") != 3 {
        return report_step(n, 1);
    }
    close(fd);
    let fd = open(O_RDWR | O_NONBLOCK);
    let mut b = [0u8; 4];
    let r = sys_read(fd as u64, &mut b);
    close(fd);
    report_step(n, if r == EAGAIN { 0 } else { 2 });
}

fn pollhup() {
    let n = b"FIFO_POLLHUP";
    let r = open(O_RDONLY | O_NONBLOCK);
    if r < 0 {
        return report_step(n, 1);
    }
    let mut p = PollFd::new(r as i32, POLLIN);
    let before = sys_poll(core::slice::from_mut(&mut p), 0);
    let early = p.revents;
    let w = open(O_WRONLY | O_NONBLOCK);
    close(w);
    let mut p = PollFd::new(r as i32, POLLIN);
    sys_poll(core::slice::from_mut(&mut p), 0);
    close(r);
    let step = if before != 0 || early & POLLHUP != 0 {
        2
    } else if p.revents & POLLHUP == 0 {
        3
    } else {
        0
    };
    report_step(n, step);
}

fn pollhup_present() {
    let n = b"FIFO_POLLHUP_PRESENT";
    let r1 = open(O_RDONLY | O_NONBLOCK);
    let w = open(O_WRONLY | O_NONBLOCK);
    let r2 = open(O_RDONLY | O_NONBLOCK);
    if r1 < 0 || w < 0 || r2 < 0 {
        close(r1);
        close(w);
        close(r2);
        return report_step(n, 1);
    }
    close(w);
    let mut p = PollFd::new(r2 as i32, POLLIN);
    sys_poll(core::slice::from_mut(&mut p), 0);
    close(r1);
    close(r2);
    report_step(n, if p.revents & POLLHUP != 0 { 0 } else { 2 });
}

fn pollhup_data() {
    let n = b"FIFO_POLLHUP_DATA";
    let r = open(O_RDONLY | O_NONBLOCK);
    let w = open(O_WRONLY | O_NONBLOCK);
    if r < 0 || w < 0 || sys_write(w as u64, b"x") != 1 {
        close(r);
        close(w);
        return report_step(n, 1);
    }
    close(w);
    let poll = || {
        let mut p = PollFd::new(r as i32, POLLIN);
        sys_poll(core::slice::from_mut(&mut p), 0);
        p.revents
    };
    let full = poll();
    let mut b = [0u8; 4];
    let got = sys_read(r as u64, &mut b);
    let empty = poll();
    close(r);
    let step = if full != POLLIN | POLLHUP {
        2
    } else if got != 1 {
        3
    } else if empty != POLLHUP {
        4
    } else {
        0
    };
    report_step(n, step);
}

fn splice() {
    use hk_syscall::{sys_kill, sys_pipe2, sys_preadv2, sys_splice, sys_tee};
    const EBADF: i64 = -9;
    const RWF_NOWAIT: i32 = 8;
    let n = b"FIFO_SPLICE";
    let f = open(O_RDWR | O_NONBLOCK);
    let mut p = [0i32; 2];
    if f < 0 || sys_pipe2(&mut p, 0) != 0 {
        close(f);
        return report_step(n, 1);
    }
    let mut b = [0u8; 8];
    let mut step = 0;
    sys_write(f as u64, b"abc");
    if sys_splice(f as i32, None, p[1], None, 3, 0) != 3
        || sys_read(p[0] as u64, &mut b) != 3
        || &b[..3] != b"abc"
    {
        step = 2;
    }
    sys_write(p[1] as u64, b"xyz");
    if step == 0
        && (sys_tee(p[0], f as i32, 3, 0) != 3
            || sys_read(f as u64, &mut b) != 3
            || &b[..3] != b"xyz")
    {
        step = 3;
    }
    let r = open(O_RDONLY | O_NONBLOCK);
    if step == 0 && sys_splice(p[0], None, r as i32, None, 3, 0) != EBADF {
        step = 4;
    }
    close(r);
    close(f);
    sys_close(p[0] as u64);
    sys_close(p[1] as u64);
    // A blocking open (O_RDWR never waits): RWF_NOWAIT must not block
    let pid = sys_fork();
    if pid == 0 {
        let fd = open(O_RDWR);
        let mut c = [0u8; 4];
        let mut iov = [IoOut::new(&mut c)];
        let got = sys_preadv2(fd as i32, &mut iov, -1, RWF_NOWAIT);
        // EOPNOTSUPP
        sys_exit(if got == -95 { 0 } else { 1 });
    }
    let ts = Timespec {
        tv_sec: 2,
        tv_nsec: 0,
    };
    sys_nanosleep(&ts, None);
    let mut st = 0i32;
    if sys_wait4(pid, Some(&mut st), 1, None) != pid {
        sys_kill(pid, 9);
        sys_wait4(pid, Some(&mut st), 0, None);
        if step == 0 {
            step = 5;
        }
    } else if st != 0 && step == 0 {
        step = 6;
    }
    report_step(n, step);
}

fn rdonly_inject() {
    use hk_syscall::{sys_sendfile, sys_vmsplice};
    const EBADF: i64 = -9;
    const SPLICE_F_NONBLOCK: u32 = 2;
    let n = b"FIFO_RDONLY_INJECT";
    let rw = open(O_RDWR | O_NONBLOCK);
    let r = open(O_RDONLY | O_NONBLOCK);
    let src = sys_open(c"/test.txt", O_RDONLY, 0);
    if rw < 0 || r < 0 || src < 0 {
        close(rw);
        close(r);
        close(src);
        return report_step(n, 1);
    }
    let sf = sys_sendfile(r as i32, src as i32, None, 4);
    let data = b"evil";
    let iov = [IoIn::new(data)];
    sys_vmsplice(r as i32, &iov, SPLICE_F_NONBLOCK);
    let mut b = [0u8; 16];
    let got = sys_read(rw as u64, &mut b);
    close(src);
    close(r);
    close(rw);
    report_step(
        n,
        if sf != EBADF {
            2
        } else if got != EAGAIN {
            3
        } else {
            0
        },
    );
}
