//! Which ACKs wait for data to ride on (hk and Linux), seen by the
//! played peer of `tcp_synrecv`
//!
//! - TCP_FIN_DELACK: the ACK of a FIN received in ESTABLISHED is
//!   delayed (Linux tcp_fin: inet_csk_schedule_ack, pingpong mode), so
//!   a reply or our own FIN carries it
//! - TCP_WRITE_PENDING: a writer blocked on the handshake has its data
//!   carry the handshake's last ACK (Linux sk_write_pending in
//!   tcp_rcv_synsent_state_process: "Save one ACK")

use hk_syscall::{
    AF_INET, SOCK_NONBLOCK, SOCK_STREAM, sys_accept, sys_exit, sys_fcntl, sys_fork, sys_listen,
    sys_setsockopt, sys_socket, sys_wait4,
};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::sk::*;
use crate::net::tcp_synrecv::{ACK, FIN, PEER_PORT, Peer, SYN, VOID, got};

/// The least a delayed ACK waits (Linux TCP_DELACK_MIN 40 ms, less the
/// clocks' rounding)
const DELAY: core::ops::Range<u64> = 30..1000;
const PSH: u8 = 0x08;

pub fn run_tests() {
    crate::helpers::println(b"=== TCP ACK Tests ===");
    test_fin_delack();
    test_write_pending();
}

/// End `fd` with a RST: nothing is resent to the played peer later
fn abort(fd: i32) {
    let linger0 = [1i32, 0];
    sys_setsockopt(fd, SOL_SOCKET, SO_LINGER, linger0.as_ptr().cast(), 8);
    close(fd);
}

fn test_fin_delack() {
    const Y: u32 = 0x7b00_0000;
    let mut t = T::new(b"TCP_FIN_DELACK");
    let Some(peer) = Peer::new(&mut t) else {
        return t.done();
    };
    let l = tcp();
    bind(l, LO, 0);
    let pl = port(l);
    sys_listen(l, 8);
    t.eq(b"syn", peer.send(pl, Y, 0, SYN), 40);
    let (f, s, _) = got(peer.from(pl, 1000));
    t.eq(b"syn-ack", f, i64::from(SYN | ACK));
    t.eq(b"ack", peer.send(pl, Y + 1, s + 1, ACK), 40);
    t.eq(b"ready", poll1(l, 1, 1000).0, 1);
    let a = sys_accept(l, core::ptr::null_mut(), core::ptr::null_mut()) as i32;
    // The first data is ACKed at once, and sets the delay
    peer.send_full(PEER_PORT, pl, Y + 1, s + 1, ACK | PSH, &[], b"hi");
    let (f, _, ack) = got(peer.from(pl, 1000));
    t.ok(b"data ack", f == i64::from(ACK) && ack == Y + 3, f);
    // The FIN's ACK waits for something to carry it
    let start = now_ms();
    t.eq(b"fin", peer.send(pl, Y + 3, s + 1, FIN | ACK), 40);
    let (f, _, ack) = got(peer.from(pl, 1000));
    let waited = now_ms() - start;
    t.ok(b"fin ack", f == i64::from(ACK) && ack == Y + 4, f);
    t.ok(b"delayed", DELAY.contains(&waited), waited as i64);
    abort(a);
    close(l);
    t.done();
}

fn test_write_pending() {
    const S: u32 = 0x7c00_0000;
    const F_SETFL: i32 = 4;
    let mut t = T::new(b"TCP_WRITE_PENDING");
    let Some(peer) = Peer::new(&mut t) else {
        return t.done();
    };
    let c = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    bind(c, LO, 0);
    let pc = port(c);
    t.eq(b"connect", connect(c, VOID, PEER_PORT), EINPROGRESS);
    let (f, iss, _) = got(peer.from(pc, 1000));
    t.eq(b"syn", f, i64::from(SYN));
    // A writer waits for the connection
    sys_fcntl(c, F_SETFL, 0);
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(u64::from(send(c, b"hi", 0) != 2));
    }
    // It sleeps by now; the SYN goes again only after a second
    sleep_ms(200);
    t.eq(b"syn-ack", peer.send(pc, S, iss + 1, SYN | ACK), 40);
    let first = peer.from(pc, 1000).unwrap_or_default();
    t.ok(
        b"data carries the ack",
        first.len == 2 && first.seq == iss + 1 && first.ack == S + 1,
        first.len as i64,
    );
    peer.send(pc, S + 1, iss + 3, ACK);
    let mut st = -1;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"sent", st.into(), 0);
    abort(c);
    t.done();
}
