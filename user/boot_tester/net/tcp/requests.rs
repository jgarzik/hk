//! A listener's requests before their connection exists (hk and Linux):
//! the played peer of `tcp_synrecv` sends a SYN and no ACK
//!
//! - TCP_REQ_SHOWN: /proc/net/tcp lists a request in SYN_RECV with its
//!   SYN-ACK timer running, no inode and no queues (Linux get_openreq4)
//! - TCP_REQ_CHECK: the SYN again gets the same SYN-ACK, a segment out
//!   of window a bare ACK, a RST out of window nothing, one at the
//!   window's start ends the request, whose ACK then gets a RST (Linux
//!   tcp_check_req)
//! - TCP_REQ_LOAD: requests past half of the backlog that were not
//!   answered lose SYN-ACK retransmissions: they are gone after the
//!   third timeout, until half of the backlog is left, while another
//!   listener's single request stays (Linux reqsk_timer_handler)
//! - TCP_REQ_FULL: without SYN cookies a listener takes one request more
//!   than its backlog, and drops the next SYN (Linux
//!   inet_csk_reqsk_queue_is_full since 6.13; before, none more)

use hk_syscall::{sys_close, sys_listen, sys_open, sys_read};

use crate::harness::T;
use crate::helpers::{linux_at_least, sleep_ms};
use crate::net::sk::*;
use crate::net::tcp::synrecv::{ACK, Peer, RST, SYN, got};
use crate::proc::sysctl::write_file;

const Y: u32 = 0x7d00_0000;

pub fn run_tests() {
    crate::helpers::println(b"=== TCP Request Tests ===");
    test_shown();
    test_check();
    test_load();
    test_full();
}

/// A listener on 127.0.0.1 and its port
fn listener(backlog: i32) -> (i32, u16) {
    let l = tcp();
    bind(l, LO, 0);
    sys_listen(l, backlog);
    (l, port(l))
}

/// What /proc/net/tcp says of a port's requests
struct Shown {
    n: i64,
    /// The last one's line
    line: [u8; 160],
}

impl Shown {
    const NONE: Self = Self {
        n: 0,
        line: [0; 160],
    };

    /// Column `i` of the line
    fn col(&self, i: usize) -> &[u8] {
        self.line
            .split(|&c| c == b' ' || c == 0)
            .filter(|f| !f.is_empty())
            .nth(i)
            .unwrap_or(b"")
    }
}

/// The SYN_RECV lines of 127.0.0.1:`port`, read a piece at a time (the
/// file may list thousands of TIME_WAIT entries)
fn requests(port: u16) -> Shown {
    let mut s = Shown::NONE;
    let mut local = *b"0100007F:0000";
    for (i, c) in local[9..].iter_mut().enumerate() {
        *c = b"0123456789ABCDEF"[usize::from(port >> (12 - 4 * i)) & 15];
    }
    let fd = sys_open(c"/proc/net/tcp", 0, 0);
    if fd < 0 {
        s.n = fd;
        return s;
    }
    let mut line = [0u8; 160];
    let mut len = 0;
    let mut b = [0u8; 4096];
    loop {
        let n = sys_read(fd as u64, &mut b);
        if n <= 0 {
            break;
        }
        for &c in &b[..n as usize] {
            if c != b'\n' {
                if len < line.len() {
                    line[len] = c;
                    len += 1;
                }
                continue;
            }
            let l = Shown { n: 1, line };
            if l.col(1) == local && l.col(3) == b"03" {
                s = Shown { n: s.n + 1, ..l };
            }
            line = [0; 160];
            len = 0;
        }
    }
    sys_close(fd as u64);
    s
}

/// A SYN from `sport`; the ISN of the SYN-ACK, or None
fn syn(t: &mut T, peer: &Peer, sport: u16, pl: u16) -> Option<u32> {
    peer.send_full((sport, pl), Y, 0, SYN, &[], &[]);
    let (f, s, a) = got(peer.next_from_to(pl, sport, 1000));
    t.ok(b"syn-ack", f == i64::from(SYN | ACK) && a == Y + 1, f)
        .then_some(s)
}

fn test_shown() {
    const P: u16 = 7841;
    let mut t = T::new(b"TCP_REQ_SHOWN");
    let Some(peer) = Peer::new(&mut t) else {
        return t.done();
    };
    let (l, pl) = listener(8);
    t.eq(b"none yet", requests(pl).n, 0);
    syn(&mut t, &peer, P, pl);
    let s = requests(pl);
    t.eq(b"one", s.n, 1);
    t.ok(b"queues", s.col(4) == b"00000000:00000000", 0);
    t.ok(b"timer", s.col(5).starts_with(b"01:"), 0);
    t.ok(b"inode", s.col(9) == b"0", 0);
    t.eq(b"nothing to accept", poll1(l, 1, 0).0, 0);
    peer.send_full((P, pl), Y + 1, 0, RST, &[], &[]);
    t.eq(b"gone", requests(pl).n, 0);
    close(l);
    t.done();
}

fn test_check() {
    const P: u16 = 7842;
    let mut t = T::new(b"TCP_REQ_CHECK");
    let Some(peer) = Peer::new(&mut t) else {
        return t.done();
    };
    let (l, pl) = listener(8);
    let Some(s) = syn(&mut t, &peer, P, pl) else {
        close(l);
        return t.done();
    };
    let next = || got(peer.next_from_to(pl, P, 400));
    // A RST far out of window is ignored
    peer.send_full((P, pl), Y - 5, 0, RST, &[], &[]);
    t.eq(b"still there", requests(pl).n, 1);
    // The SYN again
    peer.send_full((P, pl), Y, 0, SYN, &[], &[]);
    let (f, s2, _) = next();
    t.ok(b"same syn-ack", f == i64::from(SYN | ACK) && s2 == s, f);
    // Data before the window (data is never rate limited)
    peer.send_full((P, pl), Y - 100, s + 1, ACK, &[], b"old");
    let (f, seq, ack) = next();
    t.ok(
        b"bare ack",
        f == i64::from(ACK) && seq == s + 1 && ack == Y + 1,
        f,
    );
    // The right RST, then the ACK finds only the listener
    peer.send_full((P, pl), Y + 1, 0, RST, &[], &[]);
    t.eq(b"reset", requests(pl).n, 0);
    peer.send_full((P, pl), Y + 1, s + 1, ACK, &[], &[]);
    let (f, seq, _) = next();
    t.ok(b"rst", f == i64::from(RST) && seq == s + 1, f);
    t.eq(b"nothing to accept", poll1(l, 1, 0).0, 0);
    close(l);
    t.done();
}

fn test_load() {
    const P: u16 = 7850;
    const N: u16 = 12;
    const BACKLOG: i32 = 16;
    let mut t = T::new(b"TCP_REQ_LOAD");
    let Some(peer) = Peer::new(&mut t) else {
        return t.done();
    };
    let (busy, pb) = listener(BACKLOG);
    let (idle, pi) = listener(BACKLOG);
    for i in 0..N {
        syn(&mut t, &peer, P + i, pb);
    }
    syn(&mut t, &peer, P, pi);
    t.eq(b"queued", requests(pb).n, i64::from(N));
    // Timeouts at 1, 3 and 7 s: with five retransmissions, the sysctl's
    // default, all would stay a minute
    let start = now_ms();
    while requests(pb).n > i64::from(BACKLOG / 2) && now_ms() - start < 12_000 {
        sleep_ms(100);
    }
    let took = now_ms() - start;
    t.eq(b"half of the backlog stays", requests(pb).n, 8);
    t.ok(
        b"third timeout",
        (5_000..12_000).contains(&took),
        took as i64,
    );
    t.eq(b"idle listener's stays", requests(pi).n, 1);
    for i in 0..N {
        peer.send_full((P + i, pb), Y + 1, 0, RST, &[], &[]);
    }
    peer.send_full((P, pi), Y + 1, 0, RST, &[], &[]);
    t.eq(b"ended", requests(pb).n + requests(pi).n, 0);
    close(busy);
    close(idle);
    t.done();
}

fn test_full() {
    const P: u16 = 7870;
    const COOKIES: &core::ffi::CStr = c"/proc/sys/net/ipv4/tcp_syncookies";
    let mut t = T::new(b"TCP_REQ_FULL");
    let Some(peer) = Peer::new(&mut t) else {
        return t.done();
    };
    t.eq(b"no cookies", write_file(COOKIES, b"0"), 1);
    for backlog in [0u16, 3] {
        let (l, pl) = listener(i32::from(backlog));
        let ports = P..P + backlog + 3;
        for p in ports.clone() {
            peer.send_full((p, pl), Y, 0, SYN, &[], &[]);
        }
        let n = requests(pl).n;
        // An older Linux may have the change, and may take a SYN for one
        // out of TIME_WAIT, which has no limit (BUGS.md, tcp_tw_isn)
        let want = i64::from(backlog) + 1;
        let old = !linux_at_least(6, 13) && n >= want - 1;
        t.ok(b"requests", n == want || old, n);
        for p in ports {
            peer.send_full((p, pl), Y + 1, 0, RST, &[], &[]);
        }
        t.eq(b"ended", requests(pl).n, 0);
        close(l);
    }
    t.eq(b"cookies", write_file(COOKIES, b"1"), 1);
    t.done();
}
