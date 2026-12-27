//! What a TCP socket has in this host's queues (hk and Linux). The peer,
//! in another network namespace behind a veth pair, stops answering ARP
//! and its neighbour entry goes, so segments wait on the entry's queue
//!
//! - TCP_TSQ: past net.ipv4.tcp_limit_output_bytes, here 100 bytes, only
//!   two segments go there and the rest stays unsent; when they leave,
//!   the rest follows though no ACK came (Linux tcp_small_queue_check,
//!   tcp_wfree)
//! - TCP_AUTOCORK: a small send waits too while another segment is
//!   there, despite TCP_NODELAY, and TCPAutoCorking counts it (Linux
//!   tcp_should_autocork; off for TCP_TSQ)
//! - TCP_HOST_QUEUE: a segment still there is not retransmitted, which
//!   TCPSpuriousRtxHostQueues counts (Linux skb_still_in_host_queue);
//!   the peer gets it once it answers

use core::ffi::CStr;

use hk_syscall::{
    AF_INET, CLONE_NEWNET, TCP_INFO, TCP_NODELAY, sys_exit, sys_fork, sys_getsockopt, sys_kill,
    sys_listen, sys_pipe, sys_read, sys_unshare, sys_write,
};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::bench::set_up;
use crate::net::device::vdev::{create_veth_req, get_link_by_name};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::packet::raw::ifindex;
use crate::net::routing::neigh::{NDA_DST, NDA_LLADDR, del_neigh, ndmsg, neigh_state};
use crate::net::sk::*;
use crate::net::tcp::snmp::Mib;
use crate::net::tcp::xfer::accept;
use crate::proc::sysctl::write_file;

const A: [u8; 4] = [10, 77, 9, 1];
pub(crate) const B: [u8; 4] = [10, 77, 9, 2];
const PORT: u16 = 7790;
const NLM_F_REPLACE: u16 = 0x100;
const NUD_PERMANENT: u16 = 0x80;
const CORK: &CStr = c"/proc/sys/net/ipv4/tcp_autocorking";
const LIMIT: &CStr = c"/proc/sys/net/ipv4/tcp_limit_output_bytes";
/// struct tcp_info: tcpi_unacked, tcpi_total_retrans, tcpi_notsent_bytes
const UNACKED: usize = 24;
const TOTAL_RETRANS: usize = 100;
const NOTSENT: usize = 144;

pub fn run_tests() {
    crate::helpers::println(b"=== TCP Small Queue Tests ===");
    in_netns(b"TCP_TSQ", tsq);
    in_netns(b"TCP_AUTOCORK", autocork);
    in_netns(b"TCP_HOST_QUEUE", host_queue);
}

/// The u32 at `off` of TCP_INFO
pub(crate) fn info(fd: i32, off: usize) -> i64 {
    let mut b = [0u8; 232];
    let mut len = b.len() as u32;
    sys_getsockopt(fd, TCP_INFO, &mut b, &mut len);
    i64::from(u32::from_ne_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
    ]))
}

/// One byte through a pipe each way: the two processes take turns
struct Turns {
    rx: i32,
    tx: i32,
}

impl Turns {
    fn pair() -> Option<(Self, Self)> {
        let (mut a, mut b) = ([0i32; 2], [0i32; 2]);
        if sys_pipe(&mut a) != 0 || sys_pipe(&mut b) != 0 {
            return None;
        }
        Some((Self { rx: a[0], tx: b[1] }, Self { rx: b[0], tx: a[1] }))
    }

    fn give(&self) {
        sys_write(self.tx as u64, &1u8);
    }

    /// The other's byte came (not its end)
    fn wait(&self) -> bool {
        let mut b = 0u8;
        sys_read(self.rx as u64, &mut b) == 1
    }
}

/// Wait until frames sent on the link `name` leave: its carrier is put
/// into effect by a work item, until when they are dropped (Linux
/// linkwatch). A dropped ARP request or SYN is sent again only after a
/// second, and TCP then starts from a timeout of 3 s
fn link_ready(nl: &mut Nl, name: &[u8]) -> bool {
    let end = now_ms() + 5000;
    while !get_link_by_name(nl, name).is_ok_and(|q| q.operstate == IF_OPER_UP) {
        if now_ms() > end {
            return false;
        }
        sleep_ms(1);
    }
    true
}

/// What the peer does with its device or its socket `c` at its turn
/// `n`, from 0
pub(crate) type OnTurn = fn(nl: &mut Nl, dev: u32, c: i32, n: u32);

/// Stop answering ARP, the address gone, then start again
fn mute(nl: &mut Nl, dev: u32, _c: i32, n: u32) {
    addr(nl, !n.is_multiple_of(2), dev, B, 24, NLM_F_CREATE);
}

/// The peer: takes one connection, echoes a byte, then does `act` at
/// each turn; with `drain` it reads all after the second
fn peer(p: &Turns, act: OnTurn, drain: bool) -> ! {
    sys_unshare(CLONE_NEWNET);
    p.give();
    let ok = p.wait()
        && set_up(b"tq1\0", B)
        && Nl::open().is_some_and(|mut nl| link_ready(&mut nl, b"tq1\0"));
    let l = tcp();
    bind(l, B, PORT);
    sys_listen(l, 1);
    if !ok {
        sys_exit(1);
    }
    p.give();
    let c = accept(l);
    let mut b = [0u8; 1];
    recv(c, &mut b, 0);
    send(c, &b, 0);
    let dev = ifindex(b"tq1") as u32;
    let mut n = 0;
    while p.wait() {
        if let Some(mut nl) = Nl::open() {
            act(&mut nl, dev, c, n);
        }
        n += 1;
        p.give();
        if drain && n == 2 {
            let mut b = [0u8; 4096];
            while recv(c, &mut b, 0) > 0 {}
            break;
        }
    }
    sys_exit(0);
}

/// A connection to the peer; by `new`, one that just stopped answering
/// ARP, its neighbour entry deleted
pub(crate) struct Net {
    nl: Nl,
    dev: u32,
    /// The peer's link address
    mac: [u8; 6],
    pub(crate) fd: i32,
    turns: Turns,
    pid: i64,
}

impl Net {
    fn new(t: &mut T) -> Option<Self> {
        let mut net = Self::with(t, mute, false)?;
        net.turn(t);
        del_neigh(&mut net.nl, net.dev, B);
        (!t.failed()).then_some(net)
    }

    /// A connection to a peer that does `act` at its turns, `drain` as
    /// [`peer`] says
    pub(crate) fn with(t: &mut T, act: OnTurn, drain: bool) -> Option<Self> {
        let (turns, theirs) = Turns::pair()?;
        let pid = sys_fork();
        if pid == 0 {
            peer(&theirs, act, drain);
        }
        close(theirs.rx);
        close(theirs.tx);
        let mut nl = Nl::open()?;
        turns.wait();
        let r = create_veth_req(&mut nl, b"tq0\0", b"tq1\0", Some(pid as u32));
        t.eq(b"veth", r, 0);
        t.ok(b"up", set_up(b"tq0\0", A), 0);
        turns.give();
        t.ok(b"peer up", turns.wait(), 0);
        t.ok(b"link ready", link_ready(&mut nl, b"tq0\0"), 0);
        let fd = tcp();
        t.eq(b"connect", connect(fd, B, PORT), 0);
        setint(fd, TCP_NODELAY, 1);
        let mut b = [0u8; 1];
        send(fd, b"x", 0);
        t.eq(b"echo", recv(fd, &mut b, 0), 1);
        let dev = ifindex(b"tq0") as u32;
        let mac = neigh_state(&mut nl, dev, B).and_then(|(_, m)| m);
        t.ok(b"peer's address", mac.is_some(), 0);
        let net = Self {
            nl,
            dev,
            mac: mac.unwrap_or_default(),
            fd,
            turns,
            pid,
        };
        (!t.failed()).then_some(net)
    }

    /// A route to `dst/plen` through the peer
    pub(crate) fn via(&mut self, dst: [u8; 4], plen: u8) -> i64 {
        route(&mut self.nl, true, dst, plen, B, self.dev, NLM_F_CREATE).into()
    }

    /// The peer's turn
    pub(crate) fn turn(&self, t: &mut T) {
        self.turns.give();
        t.ok(b"turn", self.turns.wait(), 0);
    }

    /// The peer's address becomes known: what waits for it leaves
    fn resolve(&mut self) -> i64 {
        let f = NLM_F_CREATE | NLM_F_REPLACE;
        let h = ndmsg(AF_INET as u8, self.dev, NUD_PERMANENT);
        let mut r = Req::new(RTM_NEWNEIGH, f, &h);
        r.attr(NDA_DST, &B).attr(NDA_LLADDR, &self.mac);
        i64::from(self.nl.ack(&mut r))
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        close(self.fd);
        sys_kill(self.pid, 9);
        crate::net::tcp::xfer::wait_child(self.pid);
    }
}

/// Wait up to `ms` until `f` holds
pub(crate) fn until(ms: u64, f: impl Fn() -> bool) -> bool {
    let end = now_ms() + ms;
    while !f() {
        if now_ms() > end {
            return false;
        }
        sleep_ms(5);
    }
    true
}

fn tsq(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    t.eq(b"limit", write_file(LIMIT, b"100"), 3);
    t.eq(b"no corking", write_file(CORK, b"0"), 1);
    let Some(mut n) = Net::new(&mut t) else {
        return false;
    };
    for _ in 0..6 {
        t.eq(b"send", send(n.fd, &[7; 100], 0), 100);
    }
    let (out, left) = (info(n.fd, UNACKED), info(n.fd, NOTSENT));
    // The peer still has no address for us that it may use: no ACK
    t.eq(b"resolve", n.resolve(), 0);
    let all = until(1000, || info(n.fd, NOTSENT) == 0);
    t.eq(b"two went", out, 2);
    t.eq(b"the rest waited", left, 400);
    t.ok(b"then followed", all, info(n.fd, NOTSENT));
    !t.failed()
}

/// A TcpExt counter of this namespace
fn tcpext(name: &[u8]) -> i64 {
    Mib::read(c"/proc/net/netstat").map_or(-1, |m| m.val(b"TcpExt", name))
}

fn autocork(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut n) = Net::new(&mut t) else {
        return false;
    };
    let before = tcpext(b"TCPAutoCorking");
    for _ in 0..2 {
        t.eq(b"send", send(n.fd, &[7; 100], 0), 100);
    }
    let (out, left) = (info(n.fd, UNACKED), info(n.fd, NOTSENT));
    let corked = tcpext(b"TCPAutoCorking") - before;
    t.eq(b"resolve", n.resolve(), 0);
    let all = until(1000, || info(n.fd, NOTSENT) == 0);
    t.eq(b"one went", out, 1);
    t.eq(b"one waited", left, 100);
    t.eq(b"counted", corked, 1);
    t.ok(b"then followed", all, info(n.fd, NOTSENT));
    !t.failed()
}

fn host_queue(name: &'static [u8]) -> bool {
    let spurious = || tcpext(b"TCPSpuriousRtxHostQueues");
    let mut t = T::new(name);
    let Some(n) = Net::new(&mut t) else {
        return false;
    };
    let before = spurious();
    t.eq(b"send", send(n.fd, b"y", 0), 1);
    // Its retransmission timeout passes; ARP gives up after 3 s
    t.ok(b"counted", until(1500, || spurious() > before), spurious());
    t.eq(b"unacked", info(n.fd, UNACKED), 1);
    t.eq(b"not retransmitted", info(n.fd, TOTAL_RETRANS), 0);
    n.turn(&mut t);
    let gone = until(5000, || info(n.fd, UNACKED) == 0);
    t.ok(b"arrived", gone, info(n.fd, UNACKED));
    !t.failed()
}
