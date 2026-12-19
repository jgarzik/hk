//! AF_UNIX options newer than the reference kernel (Linux 6.16 to 7.x;
//! ENOPROTOOPT there skips): SO_PASSRIGHTS, SO_INQ with SCM_INQ,
//! SO_RIGHTS_NOTRUNC.

use crate::harness::T;
use crate::helpers::{host_mode, println, skip};
use crate::net::sk::*;
use crate::net::unix::{pair, send_fds};
use hk_syscall::{SOCK_DGRAM, SOCK_STREAM};

const SOCK_SEQPACKET: i32 = 5;
const SO_PASSRIGHTS: i32 = 83;
const SO_INQ: i32 = 84;
const SCM_INQ: i32 = SO_INQ;
const SO_RIGHTS_NOTRUNC: i32 = 85;
const SCM_RIGHTS: i32 = 1;
const MSG_OOB: i32 = 1;

pub fn run_tests() {
    println(b"=== AF_UNIX newer option Tests ===");
    test_passrights();
    test_inq();
    test_notrunc();
}

/// The running kernel does not know `opt` (only a reference one may
/// not)
fn missing(name: &[u8], fd: i32, opt: i32) -> bool {
    let no = host_mode() && setint(fd, SOL_SOCKET, opt, 1) == ENOPROTOOPT;
    if no {
        skip(name, b"newer than this kernel");
    }
    no
}

/// SO_PASSRIGHTS, on at first: a receiver that cleared it gets no
/// files, the sender EPERM; plain data passes
fn test_passrights() {
    const N: &[u8] = b"UNIX_PASSRIGHTS";
    let (a, b) = pair(SOCK_STREAM);
    if missing(N, b, SO_PASSRIGHTS) {
        close(a);
        close(b);
        return;
    }
    close(a);
    close(b);
    let mut t = T::new(N);
    for ty in [SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET] {
        let (a, b) = pair(ty);
        let on = getint(b, SOL_SOCKET, SO_PASSRIGHTS);
        t.ok(b"on at first", on.0 == 0 && on.1 == 1, on.0);
        t.eq(b"off", setint(b, SOL_SOCKET, SO_PASSRIGHTS, 0), 0);
        t.eq(
            b"reads off",
            getint(b, SOL_SOCKET, SO_PASSRIGHTS).1.into(),
            0,
        );
        t.eq(b"refused", send_fds(a, b"x", &[0]), EPERM);
        t.eq(b"data", send(a, b"y", 0), 1);
        let mut buf = [0u8; 4];
        t.eq(b"only data", recv(b, &mut buf, 0), 1);
        t.eq(b"its byte", buf[0].into(), b'y'.into());
        // The other direction is the other end's option
        t.eq(b"back", send_fds(b, b"z", &[0]), 1);
        setint(b, SOL_SOCKET, SO_PASSRIGHTS, 7);
        t.eq(b"on again", send_fds(a, b"x", &[0]), 1);
        close(a);
        close(b);
    }
    let u = udp();
    t.eq(
        b"udp set",
        setint(u, SOL_SOCKET, SO_PASSRIGHTS, 1),
        EOPNOTSUPP,
    );
    t.eq(
        b"udp get",
        getint(u, SOL_SOCKET, SO_PASSRIGHTS).0,
        EOPNOTSUPP,
    );
    close(u);
    t.done();
}

/// The SCM_INQ of a read of `len` bytes (-1000 without one)
fn read_inq(fd: i32, len: usize, flags: i32) -> i64 {
    let mut buf = [0u8; 16];
    let mut ctl = [0u8; 64];
    let (r, _, clen) = recv_msg(fd, &mut buf[..len], &mut ctl, flags);
    if r < 0 {
        return r;
    }
    match cmsg_find(&ctl, clen, SOL_SOCKET, SCM_INQ) {
        Some(d) if d.len() == 4 => i32::from_ne_bytes([d[0], d[1], d[2], d[3]]).into(),
        _ => -1000,
    }
}

/// SO_INQ: each stream read tells what is left to read
fn test_inq() {
    const N: &[u8] = b"UNIX_INQ";
    let (a, b) = pair(SOCK_STREAM);
    if missing(N, b, SO_INQ) {
        close(a);
        close(b);
        return;
    }
    let mut t = T::new(N);
    setint(b, SOL_SOCKET, SO_INQ, 0);
    send(a, b"0123456789", 0);
    t.eq(b"unasked", read_inq(b, 1, 0), -1000);
    t.eq(b"set", setint(b, SOL_SOCKET, SO_INQ, 1), 0);
    t.eq(b"left", read_inq(b, 4, 0), 5);
    t.eq(b"peek", read_inq(b, 4, MSG_PEEK), 5);
    t.eq(b"nothing left", read_inq(b, 16, 0), 0);
    t.eq(b"empty", read_inq(b, 4, MSG_DONTWAIT), EAGAIN);
    send(a, b"abc", MSG_OOB);
    t.eq(b"out-of-band byte", read_inq(b, 1, MSG_OOB), -1000);
    close(a);
    t.eq(b"rest", read_inq(b, 4, 0), 0);
    t.eq(b"end", read_inq(b, 4, 0), 0);
    t.eq(b"bad value", setint(b, SOL_SOCKET, SO_INQ, 2), EINVAL);
    t.eq(b"write only", getint(b, SOL_SOCKET, SO_INQ).0, ENOPROTOOPT);
    close(b);
    let (a, b) = pair(SOCK_DGRAM);
    t.eq(b"datagrams", setint(b, SOL_SOCKET, SO_INQ, 1), ENOPROTOOPT);
    close(a);
    close(b);
    t.done();
}

/// SO_RIGHTS_NOTRUNC: a file an LSM refuses leaves its error in the
/// list, not the end of it; without an LSM all files come
fn test_notrunc() {
    const N: &[u8] = b"UNIX_RIGHTS_NOTRUNC";
    let (a, b) = pair(SOCK_DGRAM);
    if missing(N, b, SO_RIGHTS_NOTRUNC) {
        close(a);
        close(b);
        return;
    }
    let mut t = T::new(N);
    t.eq(b"set", setint(b, SOL_SOCKET, SO_RIGHTS_NOTRUNC, 1), 0);
    t.eq(b"send", send_fds(a, b"x", &[a, b]), 1);
    let mut buf = [0u8; 4];
    let mut ctl = [0u8; 64];
    let (_, _, clen) = recv_msg(b, &mut buf, &mut ctl, 0);
    let fds = cmsg_find(&ctl, clen, SOL_SOCKET, SCM_RIGHTS);
    t.eq(b"files", fds.map_or(0, |d| d.len() as i64), 8);
    for f in fds.unwrap_or_default().chunks_exact(4) {
        close(i32::from_ne_bytes([f[0], f[1], f[2], f[3]]));
    }
    t.eq(
        b"bad value",
        setint(b, SOL_SOCKET, SO_RIGHTS_NOTRUNC, -1),
        EINVAL,
    );
    t.eq(
        b"write only",
        getint(b, SOL_SOCKET, SO_RIGHTS_NOTRUNC).0,
        ENOPROTOOPT,
    );
    close(a);
    close(b);
    t.done();
}
