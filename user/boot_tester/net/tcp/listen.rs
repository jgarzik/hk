//! TCP listener paths (hk and Linux), seen on the wire through the
//! played peer of `tcp_synrecv` (raw segments from an address routed out
//! lo, captured on lo).
//!
//! - TCP_TW_ISN: a SYN taking over a TIME_WAIT tuple opens with ISN =
//!   the old connection's snd_nxt + 65535 + 2 (Linux
//!   tcp_timewait_state_process TCP_TW_SYN, tcp_conn_request's
//!   tcp_tw_isn). The value is not checked on the reference kernel:
//!   Ubuntu's 6.8 keeps tcp_tw_isn per CPU without 1bbf0ced1d9d, so a
//!   stale value is used (BUGS.md)
//! - TCP_SYNCOOKIE: with the SYN queue full a SYN gets a cookie SYN-ACK
//!   (timestamp and window scale kept); its ACK makes an accepted
//!   connection with the cookie's MSS and the ACK's data; a forged
//!   cookie gets a RST, and so does a valid one whose timestamp names
//!   SACK once tcp_sack is off; the Syncookies* and TCPReqQFullDoCookies
//!   counters (Linux tcp_conn_request want_cookie, cookie_v4_check)
//! - TCP_MAX_SYN_BACKLOG: without SYN cookies a listener keeps the last
//!   quarter of tcp_max_syn_backlog requests for proven peers: past it
//!   a SYN from a new peer is dropped (ListenDrops), however large the
//!   listen backlog (Linux tcp_conn_request)
//! - TCP_DEFER_ACCEPT: a listener's request drops the bare ACK
//!   (TCPDeferAcceptDrop) and is accepted once data comes (Linux
//!   tcp_check_req); a connecting socket with it saves the handshake's
//!   last ACK for the delayed ACK timer (tcp_rcv_synsent_state_process)
//! - TCP_FASTOPEN_SERVER: with tcp_fastopen 3 and TCP_FASTOPEN on the
//!   listener a cookie request gets a cookie; a SYN with that cookie and
//!   data is accepted at once, its data readable and acknowledged by the
//!   SYN-ACK, the child sending before the handshake completes, its
//!   send buffer tuned at creation as a plain child's is; a wrong
//!   cookie gets the SYN only acknowledged and the right cookie
//!   (TCPFastOpenCookieReqd, TCPFastOpenPassive, TCPFastOpenPassiveFail;
//!   Linux tcp_try_fastopen)
//! - TCP_FASTOPEN_KEYS: TCP_FASTOPEN_KEY takes a primary and backup key
//!   and returns them; net.ipv4.tcp_fastopen_key reads back as
//!   "%08x-%08x-%08x-%08x" words (tcp_fastopen_reset_cipher,
//!   proc_tcp_fastopen_key)
//! - TCP_FASTOPEN_CLIENT: over loopback, a first MSG_FASTOPEN sendto
//!   asks for a cookie and sends its data after the handshake; the next
//!   carries the data in the SYN (TCPFastOpenActive, the server's
//!   TCPFastOpenPassive); TCP_FASTOPEN_CONNECT defers the SYN to the
//!   first write, polling writable meanwhile (tcp_sendmsg_fastopen,
//!   tcp_fastopen_defer_connect, the cookie cache)
//! - TCP_FASTOPEN_DEFERRED: until that write no segment belongs to the
//!   connection: a SYN, SYN-ACK or RST from the peer's address and port
//!   is dropped without an answer, and the write then connects (Linux
//!   DEFER_CONNECT in tcp_rcv_state_process; CVE-2026-143199: 6.8 takes
//!   the SYN, so it may)
//! - TCP_REUSEPORT: listeners sharing an address and port with
//!   SO_REUSEPORT each get some of many connections, and one that
//!   closes gets no more; one bound to the address wins over a wildcard
//!   group (Linux inet_lhash2_lookup, inet_lookup_reuseport)
//! - TCP_REUSEPORT_CPU: of such listeners the one whose SO_INCOMING_CPU
//!   is the receiving CPU gets the connection (Linux
//!   reuseport_select_sock_by_hash)
//! - TCP_CHALLENGE_ACCEPTED: tcp_challenge_ack_limit bounds the
//!   challenge ACKs of accepted connections too (Linux
//!   tcp_send_challenge_ack)

use core::ffi::CStr;
use hk_syscall::{
    AF_INET, IPPROTO_TCP, SO_INCOMING_CPU, SO_LINGER, SO_RCVTIMEO, SO_REUSEPORT, SO_SNDBUF,
    SOCK_NONBLOCK, SOCK_RAW, SOCK_STREAM, TCP_DEFER_ACCEPT, TCP_FASTOPEN, TCP_FASTOPEN_CONNECT,
    TCP_FASTOPEN_KEY, TCP_INFO, TCP_MAXSEG, sys_accept, sys_getsockopt, sys_listen, sys_setsockopt,
    sys_socket,
};

use crate::arch::fpu::{cpus, pin};
use crate::harness::T;
use crate::helpers::{host_mode, skip};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::sk::*;
use crate::net::tcp::snmp::Mib;
use crate::net::tcp::synrecv::{ACK, FIN, PEER_PORT, Peer, RST, SYN, VOID, got};
use crate::proc::sysctl::{read_file, reads, write_file};

const NETSTAT: &CStr = c"/proc/net/netstat";

pub fn run_tests() {
    crate::helpers::println(b"=== TCP Listener Tests ===");
    test_accept_emfile();
    test_tw_isn();
    test_syncookie();
    test_max_syn_backlog();
    test_defer_accept();
    test_fastopen_server();
    test_fastopen_keys();
    test_fastopen_client();
    test_fastopen_deferred();
    test_reuseport();
    test_reuseport_cpu();
    in_netns(b"TCP_CHALLENGE_ACCEPTED", challenge_accepted);
}

/// SYN options: MSS 1460, SACK permitted, timestamps (`tsval`, 0),
/// window scale 7
fn syn_opts(tsval: u32) -> [u8; 20] {
    let mut o = [0u8; 20];
    o[..8].copy_from_slice(&[2, 4, 0x05, 0xb4, 4, 2, 8, 10]);
    o[8..12].copy_from_slice(&tsval.to_be_bytes());
    o[16..].copy_from_slice(&[1, 3, 3, 7]);
    o
}

/// A timestamps option (`v`, `e`)
fn ts_opt(v: u32, e: u32) -> [u8; 12] {
    let mut o = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    o[4..8].copy_from_slice(&v.to_be_bytes());
    o[8..].copy_from_slice(&e.to_be_bytes());
    o
}

/// TcpExt counter `name` from /proc/net/netstat
fn tcpext(name: &[u8]) -> i64 {
    Mib::read(NETSTAT).map_or(-1, |m| m.val(b"TcpExt", name))
}

/// Abort `fd` with a RST (SO_LINGER 0): no orphan resends to the played
/// peer after its route is gone
fn abort(fd: i32) {
    let linger0 = [1i32, 0];
    sys_setsockopt(fd, SO_LINGER, &linger0);
    close(fd);
}

/// A listener on 127.0.0.1 and its port
fn listener(backlog: i32) -> (i32, u16) {
    let l = tcp();
    bind(l, LO, 0);
    sys_listen(l, backlog);
    (l, port(l))
}

/// The peer completes a handshake with `pl` from `y`: the server's ISN,
/// or None
fn handshake(t: &mut T, peer: &Peer, pl: u16, y: u32) -> Option<u32> {
    t.eq(b"peer syn", peer.send(pl, y, 0, SYN), 40);
    let (f, s, a) = got(peer.next_from(pl, 1000));
    if !t.ok(b"syn-ack", f == i64::from(SYN | ACK) && a == y + 1, f) {
        return None;
    }
    t.eq(b"peer ack", peer.send(pl, y + 1, s + 1, ACK), 40);
    Some(s)
}

/// Accept one connection within `ms`
fn accept_in(l: i32, ms: i32) -> i32 {
    if poll1(l, 1, ms).0 != 1 {
        return -1;
    }
    sys_accept(l) as i32
}

/// The descriptor comes first (Linux __sys_accept4_file): at the limit
/// accept fails EMFILE, also with nothing queued, and the connection
/// stays for the next accept
fn test_accept_emfile() {
    const RLIMIT_NOFILE: u32 = 7;
    let mut t = T::new(b"ACCEPT_EMFILE");
    let (l, p) = listener(4);
    let c = tcp();
    let next = udp();
    close(next);
    let mut old = hk_syscall::RLimit::new(0, 0);
    hk_syscall::sys_getrlimit(RLIMIT_NOFILE, &mut old);
    let low = hk_syscall::RLimit::new(next as u64, old.rlim_max);
    let acc = || sys_accept(l);
    t.eq(b"limit", hk_syscall::sys_setrlimit(RLIMIT_NOFILE, &low), 0);
    // Nothing is queued: without the limit this would block
    let tv = [1i64, 0];
    hk_syscall::sys_setsockopt(l, SO_RCVTIMEO, &tv);
    t.eq(b"empty", acc(), -24);
    t.eq(b"connect", connect(c, LO, p), 0);
    t.eq(b"send", send(c, b"hi", 0), 2);
    t.eq(b"queued", poll1(l, 1, 2000).0, 1);
    t.eq(b"at the limit", acc(), -24);
    hk_syscall::sys_setrlimit(RLIMIT_NOFILE, &old);
    let s = accept_in(l, 2000);
    t.ok(b"accept", s >= 0, i64::from(s));
    let mut b = [0u8; 4];
    t.eq(b"its data", recv(s, &mut b, 0), 2);
    close(s);
    close(c);
    close(l);
    t.done();
}

fn test_tw_isn() {
    const Y: u32 = 0x5000_0000;
    let mut t = T::new(b"TCP_TW_ISN");
    let Some(peer) = Peer::new(&mut t) else {
        return t.done();
    };
    let (l, pl) = listener(8);
    let Some(s) = handshake(&mut t, &peer, pl, Y) else {
        close(l);
        return t.done();
    };
    let a = accept_in(l, 1000);
    t.ok(b"accept", a >= 0, i64::from(a));
    // The server closes first: FIN, ACKed; the peer's FIN takes it to
    // TIME_WAIT
    close(a);
    let (f, seq, _) = got(peer.next_from(pl, 1000));
    t.ok(b"fin", f == i64::from(FIN | ACK) && seq == s + 1, f);
    t.eq(b"peer ack", peer.send(pl, Y + 1, s + 2, ACK), 40);
    t.eq(b"peer fin", peer.send(pl, Y + 1, s + 2, FIN | ACK), 40);
    let (f, _, ack) = got(peer.next_from(pl, 1000));
    t.ok(b"time_wait ack", f == i64::from(ACK) && ack == Y + 2, f);
    // A new SYN beyond the old sequence space takes the tuple over
    let y2 = Y + 100_000;
    t.eq(b"takeover syn", peer.send(pl, y2, 0, SYN), 40);
    let (f, seq, ack) = got(peer.next_from(pl, 1000));
    t.ok(b"syn-ack", f == i64::from(SYN | ACK) && ack == y2 + 1, f);
    let isn = (s + 2).wrapping_add(65535 + 2);
    if !host_mode() {
        t.ok(b"isn", seq == isn, i64::from(seq.wrapping_sub(isn) as i32));
    }
    // The request goes with a reset
    peer.send(pl, y2 + 1, 0, RST);
    close(l);
    t.done();
}

fn test_syncookie() {
    const Y: u32 = 0x6000_0000;
    const P1: u16 = 7791;
    const P2: u16 = 7792;
    const P3: u16 = 7793;
    const P4: u16 = 7794;
    const SACK: &CStr = c"/proc/sys/net/ipv4/tcp_sack";
    if host_mode() {
        // Ubuntu's 6.8: a stale per-CPU tcp_tw_isn makes a SYN look
        // like a TIME_WAIT takeover, never a cookie (BUGS.md)
        return skip(b"TCP_SYNCOOKIE", b"reference tcp_tw_isn leak");
    }
    let mut t = T::new(b"TCP_SYNCOOKIE");
    let on = reads(c"/proc/sys/net/ipv4/tcp_syncookies", b"1\n");
    if !t.ok(b"tcp_syncookies 1", on, 0) {
        return t.done();
    }
    let Some(peer) = Peer::new(&mut t) else {
        return t.done();
    };
    let names: [&[u8]; 4] = [
        b"SyncookiesSent",
        b"SyncookiesRecv",
        b"SyncookiesFailed",
        b"TCPReqQFullDoCookies",
    ];
    let before = names.map(tcpext);
    let (l, pl) = listener(0);
    // One request fills the SYN queue of backlog 0
    t.eq(b"syn", peer.send_full((P1, pl), Y, 0, SYN, &[], &[]), 40);
    let (f, _, _) = got(peer.next_from_to(pl, P1, 1000));
    t.eq(b"syn-ack", f, i64::from(SYN | ACK));
    // The next SYN gets a cookie
    let r = peer.send_full((P2, pl), Y, 0, SYN, &syn_opts(100), &[]);
    t.eq(b"cookie syn", r, 60);
    let sa = peer.next_from_to(pl, P2, 1000).unwrap_or_default();
    t.ok(
        b"cookie syn-ack",
        sa.flags == SYN | ACK && sa.ack == Y + 1,
        i64::from(sa.flags),
    );
    let (tsval, tsecr) = sa.ts.unwrap_or((0, 0));
    t.ok(
        b"cookie ts",
        sa.ts.is_some() && tsecr == 100,
        i64::from(tsecr),
    );
    t.ok(b"cookie wscale", sa.ws.is_some(), 0);
    // Its ACK, with data, makes the connection
    let ack = ts_opt(101, tsval);
    let r = peer.send_full((P2, pl), Y + 1, sa.seq + 1, ACK, &ack, b"hello");
    t.eq(b"cookie ack", r, 57);
    let a = accept_in(l, 1000);
    t.ok(b"accept", a >= 0, i64::from(a));
    // The cookie's MSS (1460) less the timestamp option
    t.eq(b"mss", getint(a, TCP_MAXSEG).1.into(), 1448);
    let mut b = [0u8; 8];
    t.eq(b"data", recv(a, &mut b, MSG_DONTWAIT), 5);
    t.ok(b"data bytes", &b[..5] == b"hello", 0);
    // A forged cookie: RST
    let r = peer.send_full((P3, pl), Y + 1, 0x1234_5678, ACK, &[], &[]);
    t.eq(b"forged ack", r, 40);
    let (f, seq, _) = got(peer.next_from_to(pl, P3, 1000));
    t.ok(b"reset", f == i64::from(RST) && seq == 0x1234_5678, f);
    // A valid cookie whose timestamp names an option turned off since:
    // the listener answers the ACK with a RST (cookie_timestamp_decode
    // fails, cookie_v4_check returns the listener)
    peer.send_full((P4, pl), Y, 0, SYN, &syn_opts(200), &[]);
    let sa = peer.next_from_to(pl, P4, 1000).unwrap_or_default();
    t.ok(
        b"sack cookie",
        sa.flags == SYN | ACK && sa.ts.is_some(),
        i64::from(sa.flags),
    );
    let (tsval, _) = sa.ts.unwrap_or((0, 0));
    t.eq(b"sack off", write_file(SACK, b"0"), 1);
    let ack = ts_opt(201, tsval);
    peer.send_full((P4, pl), Y + 1, sa.seq + 1, ACK, &ack, &[]);
    let (f, seq, _) = got(peer.next_from_to(pl, P4, 1000));
    t.eq(b"sack on", write_file(SACK, b"1"), 1);
    t.ok(
        b"decode reset",
        f == i64::from(RST) && seq == sa.seq.wrapping_add(1),
        f,
    );
    let after = names.map(tcpext);
    for (i, n) in names.iter().enumerate() {
        let want = [2, 2, 1, 2][i];
        t.ok(n, after[i] == before[i] + want, after[i] - before[i]);
    }
    abort(a);
    peer.send_full((P1, pl), Y + 1, 0, RST, &[], &[]);
    close(l);
    t.done();
}

fn test_max_syn_backlog() {
    const Y: u32 = 0x7000_0000;
    const MAXSYN: &CStr = c"/proc/sys/net/ipv4/tcp_max_syn_backlog";
    const COOKIES: &CStr = c"/proc/sys/net/ipv4/tcp_syncookies";
    let mut t = T::new(b"TCP_MAX_SYN_BACKLOG");
    // A peer address no earlier test used (no tcp_metrics: unproven)
    let Some(peer) = Peer::at(&mut t, [192, 0, 2, 79]) else {
        return t.done();
    };
    let mut old = [0u8; 16];
    let n = read_file(MAXSYN, &mut old);
    if !t.ok(b"read", n > 0, n) {
        return t.done();
    }
    t.eq(b"set max", write_file(MAXSYN, b"4"), 1);
    t.eq(b"no cookies", write_file(COOKIES, b"0"), 1);
    let drops = tcpext(b"ListenDrops");
    let (l, pl) = listener(100);
    // Four requests fit: 4 - qlen < 4 / 4 only at qlen 4
    for i in 0..4u16 {
        peer.send_full((7801 + i, pl), Y, 0, SYN, &[], &[]);
        let (f, _, _) = got(peer.next_from_to(pl, 7801 + i, 1000));
        t.eq(b"syn-ack", f, i64::from(SYN | ACK));
    }
    peer.send_full((7805, pl), Y, 0, SYN, &[], &[]);
    t.eq(b"dropped", got(peer.next_from_to(pl, 7805, 500)).0, -1);
    t.eq(b"ListenDrops", tcpext(b"ListenDrops") - drops, 1);
    for i in 0..4u16 {
        peer.send_full((7801 + i, pl), Y + 1, 0, RST, &[], &[]);
    }
    close(l);
    write_file(COOKIES, b"1");
    write_file(MAXSYN, &old[..n as usize - 1]);
    t.ok(b"restored", reads(MAXSYN, &old[..n as usize]), 0);
    t.done();
}

fn test_defer_accept() {
    const Y: u32 = 0x7800_0000;
    const S: u32 = 0x7900_0000;
    let mut t = T::new(b"TCP_DEFER_ACCEPT");
    let Some(peer) = Peer::new(&mut t) else {
        return t.done();
    };
    let l = tcp();
    bind(l, LO, 0);
    let pl = port(l);
    t.eq(b"defer", setint(l, TCP_DEFER_ACCEPT, 5), 0);
    sys_listen(l, 8);
    let drops = tcpext(b"TCPDeferAcceptDrop");
    t.eq(b"syn", peer.send(pl, Y, 0, SYN), 40);
    let (f, s, _) = got(peer.next_from(pl, 1000));
    t.eq(b"syn-ack", f, i64::from(SYN | ACK));
    // The bare ACK is dropped: nothing to accept
    t.eq(b"bare ack", peer.send(pl, Y + 1, s + 1, ACK), 40);
    t.eq(b"not ready", poll1(l, 1, 300).0, 0);
    t.eq(
        b"TCPDeferAcceptDrop",
        tcpext(b"TCPDeferAcceptDrop") - drops,
        1,
    );
    // Data completes it
    let r = peer.send_full((PEER_PORT, pl), Y + 1, s + 1, ACK, &[], b"hi");
    t.eq(b"data", r, 42);
    let a = accept_in(l, 1000);
    t.ok(b"accept", a >= 0, i64::from(a));
    let mut b = [0u8; 4];
    t.eq(b"recv", recv(a, &mut b, MSG_DONTWAIT), 2);
    abort(a);
    close(l);
    // A connecting socket with it delays the handshake's last ACK
    let c = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    t.eq(b"client defer", setint(c, TCP_DEFER_ACCEPT, 1), 0);
    bind(c, LO, 0);
    t.eq(b"connect", connect(c, VOID, PEER_PORT), EINPROGRESS);
    let pc = port(c);
    let (f, iss, _) = got(peer.next_from(pc, 1000));
    t.eq(b"client syn", f, i64::from(SYN));
    let start = now_ms();
    t.eq(b"peer syn-ack", peer.send(pc, S, iss + 1, SYN | ACK), 40);
    let (f, _, ack) = got(peer.next_from(pc, 1000));
    let waited = now_ms() - start;
    t.ok(b"ack", f == i64::from(ACK) && ack == S + 1, f);
    t.ok(b"delayed", (150..1000).contains(&waited), waited as i64);
    abort(c);
    t.done();
}

fn test_fastopen_server() {
    const Y: u32 = 0x7a00_0000;
    const P1: u16 = 7821;
    const P2: u16 = 7822;
    const P3: u16 = 7823;
    const TFO: &CStr = c"/proc/sys/net/ipv4/tcp_fastopen";
    let mut t = T::new(b"TCP_FASTOPEN_SERVER");
    let Some(peer) = Peer::new(&mut t) else {
        return t.done();
    };
    let mut old = [0u8; 16];
    let n = read_file(TFO, &mut old);
    if !t.ok(b"read", n > 0, n) {
        return t.done();
    }
    t.eq(b"enable", write_file(TFO, b"3"), 1);
    let names: [&[u8]; 3] = [
        b"TCPFastOpenCookieReqd",
        b"TCPFastOpenPassive",
        b"TCPFastOpenPassiveFail",
    ];
    let before = names.map(tcpext);
    let l = tcp();
    bind(l, LO, 0);
    let pl = port(l);
    t.eq(b"TCP_FASTOPEN", setint(l, TCP_FASTOPEN, 5), 0);
    sys_listen(l, 8);
    // A cookie request
    peer.send_full((P1, pl), Y, 0, SYN, &[34, 2, 1, 1], &[]);
    let sa = peer.next_from_to(pl, P1, 1000).unwrap_or_default();
    t.ok(
        b"syn-ack",
        sa.flags == SYN | ACK && sa.ack == Y + 1,
        i64::from(sa.flags),
    );
    let (clen, cookie) = sa.foc.unwrap_or_default();
    t.eq(b"cookie", clen as i64, 8);
    peer.send_full((P1, pl), Y + 1, 0, RST, &[], &[]);
    // The cookie with data: accepted at once
    let mut opt = [0u8; 12];
    opt[..2].copy_from_slice(&[34, 10]);
    opt[2..10].copy_from_slice(&cookie[..8]);
    opt[10..].copy_from_slice(&[1, 1]);
    peer.send_full((P2, pl), Y, 0, SYN, &opt, b"hello");
    let sa = peer.next_from_to(pl, P2, 1000).unwrap_or_default();
    t.ok(
        b"data acked",
        sa.flags == SYN | ACK && sa.ack == Y + 6,
        i64::from(sa.ack.wrapping_sub(Y)),
    );
    let a = accept_in(l, 1000);
    t.ok(b"accept", a >= 0, i64::from(a));
    // Its send buffer as tcp_init_transfer tuned it at creation
    let tfo_snd = getint(a, SO_SNDBUF).1;
    let mut b = [0u8; 8];
    t.eq(b"recv", recv(a, &mut b, MSG_DONTWAIT), 5);
    t.ok(b"bytes", &b[..5] == b"hello", 0);
    t.eq(b"send", send(a, b"ok", MSG_DONTWAIT), 2);
    let d = peer.next_from_to(pl, P2, 1000).unwrap_or_default();
    t.ok(
        b"sent early",
        d.len == 2 && d.seq == sa.seq + 1,
        d.len as i64,
    );
    peer.send_full((P2, pl), Y + 6, sa.seq + 3, ACK, &[], &[]);
    // A wrong cookie: the SYN alone is acknowledged, with the cookie
    let mut bad = opt;
    bad[2..10].fill(0);
    peer.send_full((P3, pl), Y, 0, SYN, &bad, b"hello");
    let sa = peer.next_from_to(pl, P3, 1000).unwrap_or_default();
    t.ok(
        b"syn only",
        sa.flags == SYN | ACK && sa.ack == Y + 1,
        i64::from(sa.ack.wrapping_sub(Y)),
    );
    t.ok(
        b"right cookie",
        sa.foc.is_some_and(|(n, c)| n == 8 && c == cookie),
        0,
    );
    peer.send_full((P3, pl), Y + 1, 0, RST, &[], &[]);
    // A plain child's buffer, tuned as its handshake completes, is the
    // Fast Open child's (same MSS and window)
    if handshake(&mut t, &peer, pl, Y + 100).is_some() {
        let c = accept_in(l, 1000);
        let snd = getint(c, SO_SNDBUF).1;
        t.ok(b"tuned sndbuf", snd == tfo_snd, i64::from(tfo_snd));
        abort(c);
    }
    let after = names.map(tcpext);
    for (i, n) in names.iter().enumerate() {
        t.ok(n, after[i] == before[i] + 1, after[i] - before[i]);
    }
    abort(a);
    close(l);
    write_file(TFO, &old[..n as usize - 1]);
    t.done();
}

fn test_fastopen_keys() {
    const KEY: &CStr = c"/proc/sys/net/ipv4/tcp_fastopen_key";
    let mut t = T::new(b"TCP_FASTOPEN_KEYS");
    let s = tcp();
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    let r = sys_setsockopt(s, TCP_FASTOPEN_KEY, &k);
    t.eq(b"set", r, 0);
    t.eq(
        b"bad len",
        sys_setsockopt(s, TCP_FASTOPEN_KEY, &k[..20]),
        EINVAL,
    );
    let mut g = [0u8; 40];
    let mut len = g.len() as u32;
    let r = sys_getsockopt(s, TCP_FASTOPEN_KEY, &mut g, &mut len);
    t.ok(b"get", r == 0 && len == 32 && g[..32] == k, i64::from(len));
    close(s);
    // A socket without keys reads none, never its namespace's (Linux
    // tcp_fastopen_get_cipher with the socket)
    let s = tcp();
    let mut len = g.len() as u32;
    let r = sys_getsockopt(s, TCP_FASTOPEN_KEY, &mut g, &mut len);
    t.ok(b"no keys", r == 0 && len == 0, i64::from(len));
    close(s);
    let mut old = [0u8; 128];
    let n = read_file(KEY, &mut old);
    t.ok(b"read", n > 0, n);
    t.eq(b"write", write_file(KEY, b"1-2-3-4,a-b-c-d"), 15);
    let want = b"00000001-00000002-00000003-00000004,0000000a-0000000b-0000000c-0000000d\n";
    t.ok(b"format", reads(KEY, want), 0);
    t.ok(b"bad key", write_file(KEY, b"1-2-3") < 0, 0);
    if n > 0 {
        write_file(KEY, &old[..n as usize - 1]);
    }
    t.done();
}

fn test_fastopen_client() {
    const TFO: &CStr = c"/proc/sys/net/ipv4/tcp_fastopen";
    const MSG_FASTOPEN: i32 = 0x2000_0000;
    let mut t = T::new(b"TCP_FASTOPEN_CLIENT");
    t.ok(
        b"blackhole default",
        reads(
            c"/proc/sys/net/ipv4/tcp_fastopen_blackhole_timeout_sec",
            b"0\n",
        ),
        0,
    );
    let mut old = [0u8; 16];
    let n = read_file(TFO, &mut old);
    if !t.ok(b"read", n > 0, n) {
        return t.done();
    }
    t.eq(b"enable", write_file(TFO, b"3"), 1);
    let names: [&[u8]; 3] = [
        b"TCPFastOpenCookieReqd",
        b"TCPFastOpenActive",
        b"TCPFastOpenPassive",
    ];
    let l = tcp();
    bind(l, LO, 0);
    let pl = port(l);
    setint(l, TCP_FASTOPEN, 5);
    sys_listen(l, 8);
    let mut b = [0u8; 8];
    // First: a cookie request, the data after the handshake
    let before = names.map(tcpext);
    let c = tcp();
    t.eq(b"sendto 1", send_to(c, b"hello", LO, pl, MSG_FASTOPEN), 5);
    let a = accept_in(l, 1000);
    t.ok(b"accept 1", a >= 0, i64::from(a));
    t.eq(b"recv 1", recv(a, &mut b, 0), 5);
    let mid = names.map(tcpext);
    t.eq(b"cookie requested", mid[0] - before[0], 1);
    t.eq(b"no active yet", mid[1] - before[1], 0);
    close(a);
    close(c);
    // Second: the data in the SYN
    let c = tcp();
    t.eq(b"sendto 2", send_to(c, b"world", LO, pl, MSG_FASTOPEN), 5);
    let a = accept_in(l, 1000);
    t.ok(b"accept 2", a >= 0, i64::from(a));
    t.eq(b"recv 2", recv(a, &mut b, 0), 5);
    t.ok(b"bytes 2", &b[..5] == b"world", 0);
    let after = names.map(tcpext);
    t.eq(b"active", after[1] - mid[1], 1);
    t.eq(b"passive", after[2] - mid[2], 1);
    close(a);
    close(c);
    // TCP_FASTOPEN_CONNECT: connect returns at once, the write sends
    // the SYN with its data
    let c = tcp();
    t.eq(b"fastopen_connect", setint(c, TCP_FASTOPEN_CONNECT, 1), 0);
    t.eq(b"connect", connect(c, LO, pl), 0);
    t.ok(b"writable", poll1(c, 4, 0).1 & 4 != 0, 0);
    t.eq(b"write", send(c, b"x", 0), 1);
    let a = accept_in(l, 1000);
    t.eq(b"recv 3", recv(a, &mut b, 0), 1);
    t.eq(b"active 3", tcpext(b"TCPFastOpenActive") - after[1], 1);
    close(a);
    close(c);
    close(l);
    write_file(TFO, &old[..n as usize - 1]);
    t.done();
}

/// A TCP segment LO:`sport` -> LO:`dport` without data, checksummed
fn forged_seg(sport: u16, dport: u16, ack: u32, flags: u8) -> [u8; 20] {
    let mut p = [0u8; 32];
    // Pseudo header, then the segment
    p[..4].copy_from_slice(&LO);
    p[4..8].copy_from_slice(&LO);
    p[8..12].copy_from_slice(&[0, 6, 0, 20]);
    p[12..14].copy_from_slice(&sport.to_be_bytes());
    p[14..16].copy_from_slice(&dport.to_be_bytes());
    p[16..20].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    p[20..24].copy_from_slice(&ack.to_be_bytes());
    p[24..28].copy_from_slice(&[5 << 4, flags, 0xff, 0xff]);
    let c = crate::net::ipv4::raw::csum(&p);
    p[28..30].copy_from_slice(&c.to_be_bytes());
    let mut s = [0u8; 20];
    s.copy_from_slice(&p[12..]);
    s
}

/// Segments from LO:`port` that raw socket `r` got
fn answers(r: i32, port: u16) -> i64 {
    let (mut n, mut b) = (0, [0u8; 128]);
    while recv(r, &mut b, MSG_DONTWAIT) >= 40 {
        n += i64::from(b[20..22] == port.to_be_bytes());
    }
    n
}

fn test_fastopen_deferred() {
    const TFO: &CStr = c"/proc/sys/net/ipv4/tcp_fastopen";
    const SYN_SENT: i64 = 2;
    let mut t = T::new(b"TCP_FASTOPEN_DEFERRED");
    let mut old = [0u8; 16];
    let n = read_file(TFO, &mut old);
    if !t.ok(b"read", n > 0, n) {
        return t.done();
    }
    // Client and server, neither asking for a cookie
    t.eq(b"enable", write_file(TFO, b"519"), 3);
    let l = tcp();
    bind(l, LO, 0);
    let pl = port(l);
    setint(l, TCP_FASTOPEN, 5);
    sys_listen(l, 8);
    let c = tcp();
    setint(c, TCP_FASTOPEN_CONNECT, 1);
    t.eq(b"connect", connect(c, LO, pl), 0);
    let pc = port(c);
    let state = || {
        let mut b = [0u8; 8];
        let mut len = 8u32;
        sys_getsockopt(c, TCP_INFO, &mut b, &mut len);
        i64::from(b[0])
    };
    t.eq(b"deferred", state(), SYN_SENT);
    let r = sys_socket(AF_INET, SOCK_RAW, IPPROTO_TCP) as i32;
    for (ack, flags) in [(77, SYN | ACK), (77, ACK), (0, RST), (0, SYN)] {
        let s = forged_seg(pl, pc, ack, flags);
        t.eq(b"forge", send_to(r, &s, LO, 0, 0), 20);
    }
    crate::helpers::sleep_ms(50);
    let (st, ans) = (state(), answers(r, pc));
    if st == SYN_SENT || !host_mode() {
        t.eq(b"still deferred", st, SYN_SENT);
        if !host_mode() {
            t.eq(b"answers", ans, 0);
        }
        t.eq(b"write", send(c, b"later", 0), 5);
        let a = accept_in(l, 1000);
        t.ok(b"accept", a >= 0, i64::from(a));
        let mut b = [0u8; 8];
        t.eq(b"recv", recv(a, &mut b, 0), 5);
        close(a);
    }
    close(r);
    close(c);
    close(l);
    write_file(TFO, &old[..n as usize - 1]);
    t.done();
}

/// A nonblocking listener on `ip`:`p` (0: any port) with SO_REUSEPORT
fn shared(t: &mut T, ip: [u8; 4], p: u16) -> i32 {
    let l = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    t.eq(b"reuseport", setint(l, SO_REUSEPORT, 1), 0);
    t.eq(b"bind", bind(l, ip, p), 0);
    t.eq(b"listen", sys_listen(l, 128), 0);
    l
}

/// Open and drop `n` connections to 127.0.0.1:`p`: how many each of
/// `ls` gets
fn spread<const N: usize>(ls: [i32; N], p: u16, n: i64) -> [i64; N] {
    let mut c = [-1i32; 64];
    for fd in c.iter_mut().take(n as usize) {
        *fd = tcp();
        connect(*fd, LO, p);
    }
    let mut got = [0i64; N];
    let t0 = now_ms();
    while got.iter().sum::<i64>() < n && now_ms() - t0 < 5000 {
        for (k, &l) in ls.iter().enumerate() {
            poll1(l, 1, 10);
            loop {
                let a = sys_accept(l) as i32;
                if a < 0 {
                    break;
                }
                got[k] += 1;
                abort(a);
            }
        }
    }
    for fd in c.into_iter().take(n as usize) {
        abort(fd);
    }
    got
}

fn test_reuseport() {
    let mut t = T::new(b"TCP_REUSEPORT");
    let a = shared(&mut t, LO, 0);
    let p = port(a);
    let [b, c, d] = [p; 3].map(|p| shared(&mut t, LO, p));
    let got = spread([a, b, c, d], p, 64);
    t.eq(b"all came", got.iter().sum(), 64);
    let least = got.into_iter().min().unwrap_or(0);
    t.ok(b"each got some", least > 0, least);
    close(b);
    let got = spread([a, c, d], p, 64);
    t.eq(b"all came to the others", got.iter().sum(), 64);
    let least = got.into_iter().min().unwrap_or(0);
    t.ok(b"each other got some", least > 0, least);
    // The last to listen, which a lookup meets first
    let w = shared(&mut t, ANY, p);
    let x = shared(&mut t, ANY, p);
    let got = spread([a, c, d, w, x], p, 32);
    t.eq(b"none to a wildcard", got[3] + got[4], 0);
    for fd in [a, c, d] {
        close(fd);
    }
    let got = spread([w, x], p, 64);
    t.eq(b"all came to the wildcards", got.iter().sum(), 64);
    t.ok(b"both got some", got[0] > 0 && got[1] > 0, got[0]);
    close(w);
    close(x);
    t.done();
}

/// Loopback receives on the sender's CPU
fn test_reuseport_cpu() {
    let mut t = T::new(b"TCP_REUSEPORT_CPU");
    let all = cpus();
    let a = shared(&mut t, LO, 0);
    let p = port(a);
    let b = shared(&mut t, LO, p);
    let cpu = all.trailing_zeros() as i32;
    t.ok(b"pin", pin(1 << cpu), 0);
    for (on, off) in [(a, b), (b, a)] {
        t.eq(b"name this CPU", setint(on, SO_INCOMING_CPU, cpu), 0);
        t.eq(b"name another", setint(off, SO_INCOMING_CPU, cpu + 1), 0);
        let got = spread([on, off], p, 16);
        t.eq(b"its listener", got[0], 16);
    }
    for fd in [a, b] {
        t.eq(b"name none", setint(fd, SO_INCOMING_CPU, -1), 0);
    }
    let got = spread([a, b], p, 64);
    t.ok(b"spread", got[0] > 0 && got[1] > 0, got[0]);
    pin(all);
    close(a);
    close(b);
    t.done();
}

/// With a limit of 1 a second's budget is one challenge ACK; the SYNs
/// come within a second, so in two of them at most
fn challenge_accepted(name: &'static [u8]) -> bool {
    const Y: u32 = 0x7e00_0000;
    const P: u16 = 7880;
    const LIMIT: &CStr = c"/proc/sys/net/ipv4/tcp_challenge_ack_limit";
    let mut t = T::new(name);
    crate::helpers::loopback_up();
    t.eq(b"limit", write_file(LIMIT, b"1"), 1);
    let Some(peer) = Peer::new(&mut t) else {
        return false;
    };
    let (l, pl) = listener(8);
    let fds = [0u16, 1, 2, 3, 4, 5].map(|i| {
        let ports = (P + i, pl);
        peer.send_full(ports, Y, 0, SYN, &[], &[]);
        let (f, s, _) = got(peer.next_from_to(pl, P + i, 1000));
        t.eq(b"syn-ack", f, i64::from(SYN | ACK));
        peer.send_full(ports, Y + 1, s.wrapping_add(1), ACK, &[], &[]);
        let a = accept_in(l, 1000);
        t.ok(b"accept", a >= 0, i64::from(a));
        a
    });
    let sent = || tcpext(b"TCPChallengeACK");
    t.eq(b"none yet", sent(), 0);
    for i in 0..fds.len() as u16 {
        peer.send_full((P + i, pl), Y + 1, 0, SYN, &[], &[]);
    }
    let t0 = now_ms();
    while sent() == 0 && now_ms() - t0 < 1000 {
        crate::helpers::sleep_ms(5);
    }
    crate::helpers::sleep_ms(50);
    let n = sent();
    t.ok(b"within the limit", n == 1 || n == 2, n);
    for fd in fds {
        abort(fd);
    }
    close(l);
    !t.failed()
}
