//! accept(2) short of memory (hk and Linux)
//!
//! - ACCEPT_NOMEM_TCP, ACCEPT_NOMEM_UNIX: with the call's 1st, 2nd, ...
//!   allocation failing (/proc/self/fail-nth) accept fails ENOMEM and
//!   the connection stays queued for the next one (Linux do_accept
//!   allocates the file before it takes a connection); skipped without
//!   fail-nth

use hk_syscall::{O_RDWR, SOCK_STREAM, sys_accept, sys_listen, sys_open, sys_socket};

use crate::harness::T;
use crate::helpers::skip;
use crate::io::fault_inject::{Reach, set};
use crate::net::sk::*;

/// Most failure points one call is tried with
const MAX_NTH: u32 = 100;

pub fn run_tests() {
    crate::helpers::println(b"=== accept Tests ===");
    let fd = sys_open(c"/proc/self/fail-nth", O_RDWR, 0) as i32;
    if fd < 0 {
        skip(b"ACCEPT_NOMEM", b"no /proc/self/fail-nth");
        return;
    }
    let reach = Reach::new(false);
    let l = tcp();
    bind(l, LO, 0);
    let a = sin(LO, port(l));
    nomem(T::new(b"ACCEPT_NOMEM_TCP"), fd, l, || {
        let c = tcp();
        (c, hk_syscall::sys_connect(c, sa(&a), 16))
    });
    // An abstract address: no file to remove
    let un = *b"\x01\x00\0hk-accept-nomem";
    let len = un.len() as u32;
    let l = sys_socket(1, SOCK_STREAM, 0) as i32;
    hk_syscall::sys_bind(l, un.as_ptr(), len);
    nomem(T::new(b"ACCEPT_NOMEM_UNIX"), fd, l, || {
        let c = sys_socket(1, SOCK_STREAM, 0) as i32;
        (c, hk_syscall::sys_connect(c, un.as_ptr(), len))
    });
    drop(reach);
    close(fd);
}

/// One connection waits on `l` (made by `dial`) while accept fails at
/// each of its allocations in turn; then it is accepted, its data there
fn nomem(mut t: T, fd: i32, l: i32, dial: impl Fn() -> (i32, i64)) {
    t.eq(b"listen", sys_listen(l, 4), 0);
    let (c, r) = dial();
    t.eq(b"connect", r, 0);
    t.eq(b"send", send(c, b"hi", 0), 2);
    let (mut nth, mut s) = (1, -1);
    while nth <= MAX_NTH && s < 0 {
        // A lost connection would leave accept waiting
        if !t.eq(b"still queued", poll1(l, 1, 2000).0, 1) {
            break;
        }
        set(fd, nth);
        s = sys_accept(l, core::ptr::null_mut(), core::ptr::null_mut());
        set(fd, 0);
        t.ok(b"accept", s >= 0 || s == -12, s);
        nth += 1;
    }
    t.ok(b"some failed", nth > 2, i64::from(nth));
    t.ok(b"accepted", s >= 0, s);
    let mut b = [0u8; 4];
    t.eq(b"its data", recv(s as i32, &mut b, MSG_DONTWAIT), 2);
    close(s as i32);
    close(c);
    close(l);
    t.done();
}
