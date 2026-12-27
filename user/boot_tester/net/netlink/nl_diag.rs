//! What `ss` asks NETLINK_SOCK_DIAG for (Linux inet_diag, unix_diag,
//! af_packet_diag, netlink_diag), the same on hk and Linux:
//!
//! - DIAG_BYTECODE: the filter programs of a dump, and refused ones
//! - DIAG_AUTO: INET_DIAG_BC_AUTO keeps the sockets whose port no
//!   bind() asked for, UDP's as TCP's
//! - DIAG_TCP_ONE: one connection by its addresses and cookie, with
//!   INET_DIAG_INFO, CONG, SKMEMINFO, TOS and MARK
//! - DIAG_TCP_LISTEN: a listener's accept queue in its numbers
//! - DIAG_UDP_ONE: a UDP socket by the packet that reaches it
//! - DIAG_UNIX_ONE: one AF_UNIX socket with its name, peer, file,
//!   queues and waiting connections
//! - DIAG_PACKET: rings, memberships, fanout and filter of a socket
//! - DIAG_NETLINK: groups and flags, a member without a port id too
//! - DIAG_MANY: a dump of several parts shows every socket once

use core::ffi::CStr;
use hk_syscall::{
    AF_UNIX, IP_TOS, NETLINK_ADD_MEMBERSHIP, NETLINK_PKTINFO, O_RDONLY, PACKET_ADD_MEMBERSHIP,
    PACKET_AUXDATA, PACKET_RX_RING, SO_REUSEADDR, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM, Stat,
    sys_bind, sys_close, sys_connect, sys_finit_module, sys_fstat, sys_listen, sys_open,
    sys_setsockopt, sys_socket, sys_stat, sys_unlink,
};
use hk_syscall::{BPF_K, BPF_RET, bpf_stmt, sys_attach_filter};

use crate::harness::T;
use crate::helpers::{host_mode, println, skip};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::sk::{self, LO};
use crate::net::unix::stream;

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const AF_PACKET: i32 = 17;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ESTABLISHED: u8 = 1;
const LISTEN: u8 = 10;
const ALL: u32 = u32::MAX;
const ANY_COOKIE: [u8; 8] = [0xff; 8];

const ENOENT: i32 = -2;
const EINVAL: i32 = -22;
const EOPNOTSUPP: i32 = -95;
const ESTALE: i32 = -116;

// struct inet_diag_msg and its attributes
const INET_MSG: usize = 72;
const INFO: u16 = 2;
const CONG: u16 = 4;
const TOS: u16 = 5;
const SKMEMINFO: u16 = 7;
const SHUTDOWN: u16 = 8;
const MARK: u16 = 15;
const BYTECODE: u16 = 1;

/// Load the handlers the reference kernel has as modules
fn load_handlers() {
    for m in [
        c"/lib/modules/inet_diag.ko",
        c"/lib/modules/tcp_diag.ko",
        c"/lib/modules/udp_diag.ko",
        c"/lib/modules/raw_diag.ko",
        c"/lib/modules/unix_diag.ko",
        c"/lib/modules/af_packet_diag.ko",
        c"/lib/modules/netlink_diag.ko",
    ] {
        let fd = sys_open(m, O_RDONLY, 0);
        if fd >= 0 {
            sys_finit_module(fd as i32, c"", 0);
            sys_close(fd as u64);
        }
    }
}

pub fn run_tests() {
    println(b"=== sock_diag Request Tests ===");
    if host_mode() {
        load_handlers();
        let Some(mut nl) = open() else {
            return;
        };
        if nl.dump(&mut inet(TCP, ALL, 0), &mut |_| {}) == ENOENT {
            return skip(b"DIAG_*", b"no tcp_diag module");
        }
    }
    in_netns(b"DIAG_BYTECODE", bytecode);
    in_netns(b"DIAG_AUTO", auto);
    in_netns(b"DIAG_TCP_ONE", tcp_one);
    in_netns(b"DIAG_TCP_LISTEN", tcp_listen);
    in_netns(b"DIAG_UDP_ONE", udp_one);
    in_netns(b"DIAG_UNIX_ONE", unix_one);
    in_netns(b"DIAG_PACKET", packet);
    in_netns(b"DIAG_NETLINK", netlink);
    in_netns(b"DIAG_MANY", many);
}

fn open() -> Option<Nl> {
    let fd = sys_socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG) as i32;
    (fd >= 0).then(|| Nl::from_fd(fd))
}

/// Loopback up and a diag socket
fn setup() -> Option<Nl> {
    let mut rt = Nl::open()?;
    if set_link_up(&mut rt, 1, true) == 0 {
        open()
    } else {
        None
    }
}

fn inet(proto: u8, states: u32, ext: u8) -> Req {
    inet_id(proto, states, ext, (0, LO), (0, LO), ANY_COOKIE)
}

/// struct inet_diag_req_v2 for the socket of `src` and `dst`
fn inet_id(
    proto: u8,
    states: u32,
    ext: u8,
    src: (u16, [u8; 4]),
    dst: (u16, [u8; 4]),
    cookie: [u8; 8],
) -> Req {
    let mut r = [0u8; 56];
    r[..3].copy_from_slice(&[AF_INET, proto, ext]);
    r[4..8].copy_from_slice(&states.to_ne_bytes());
    r[8..10].copy_from_slice(&src.0.to_be_bytes());
    r[10..12].copy_from_slice(&dst.0.to_be_bytes());
    r[12..16].copy_from_slice(&src.1);
    r[28..32].copy_from_slice(&dst.1);
    r[48..56].copy_from_slice(&cookie);
    Req::new(SOCK_DIAG_BY_FAMILY, 0, &r)
}

/// A request without NLM_F_DUMP: `f` on its answer; 0 or the error
fn one(nl: &mut Nl, r: &mut Req, f: &mut dyn FnMut(&Msg<'_>)) -> i32 {
    let seq = nl.send(r);
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0);
    let mut code = -10000;
    each_msg(&buf[..n.max(0) as usize], &mut |m| {
        if m.seq != seq {
            return;
        }
        if m.ty == NLMSG_ERROR {
            code = m.error();
        } else {
            code = 0;
            f(m);
        }
    });
    code
}

fn sport(m: &Msg<'_>) -> u16 {
    u16::from_be_bytes([m.body[4], m.body[5]])
}

fn u32s(b: Option<&[u8]>, i: usize) -> u32 {
    b.and_then(|b| b.get(i * 4..i * 4 + 4))
        .map_or(u32::MAX, |b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

/// Listeners on loopback with queues of 4
fn listener() -> (i32, u16) {
    let s = sk::tcp();
    sk::bind(s, LO, 0);
    sys_listen(s, 4);
    (s, sk::port(s))
}

// Operations of a program: code, yes, no
fn op(code: u8, yes: u8, no: u16) -> [u8; 4] {
    let n = no.to_ne_bytes();
    [code, yes, n[0], n[1]]
}

const S_EQ: u8 = 11;
const AUTO: u8 = 6;
const S_COND: u8 = 7;
const MARK_COND: u8 = 10;

fn port_is(p: u16) -> [u8; 8] {
    let mut b = [0; 8];
    b[..4].copy_from_slice(&op(S_EQ, 8, 12));
    b[4..].copy_from_slice(&op(0, 0, p));
    b
}

fn host_is(plen: u8, port: i32, a: [u8; 4]) -> [u8; 16] {
    let mut b = [0; 16];
    b[..4].copy_from_slice(&op(S_COND, 16, 20));
    b[4..8].copy_from_slice(&[AF_INET, plen, 0, 0]);
    b[8..12].copy_from_slice(&port.to_ne_bytes());
    b[12..].copy_from_slice(&a);
    b
}

fn bytecode(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = setup() else {
        return false;
    };
    let ((a, pa), (b, pb)) = (listener(), listener());
    let mut run = |bc: &[u8]| {
        let mut r = inet(TCP, 1 << LISTEN, 0);
        r.attr(BYTECODE, bc);
        let mut p = 0;
        let n = nl.dump(&mut r, &mut |m| p = sport(m));
        (i64::from(n), i64::from(p))
    };
    t.ok(
        b"port",
        run(&port_is(pa)) == (1, i64::from(pa)),
        run(&port_is(pa)).0,
    );
    t.ok(
        b"other port",
        run(&port_is(pb)) == (1, i64::from(pb)),
        run(&port_is(pb)).0,
    );
    // pa or pb, as ss compiles "sport = :a or sport = :b"
    let mut either = [0u8; 20];
    either[..4].copy_from_slice(&op(S_EQ, 8, 12));
    either[4..8].copy_from_slice(&op(0, 0, pa));
    either[8..12].copy_from_slice(&op(1, 4, 12));
    either[12..].copy_from_slice(&port_is(pb));
    t.eq(b"either", run(&either).0, 2);
    t.eq(b"host", run(&host_is(8, -1, [127, 9, 9, 9])).0, 2);
    t.eq(b"host and port", run(&host_is(32, pa.into(), LO)).0, 1);
    t.eq(b"other host", run(&host_is(32, -1, [127, 0, 0, 2])).0, 0);
    let mut mark = [0u8; 12];
    mark[..4].copy_from_slice(&op(MARK_COND, 12, 16));
    mark[4..8].copy_from_slice(&1u32.to_ne_bytes());
    mark[8..].copy_from_slice(&1u32.to_ne_bytes());
    t.eq(b"mark", run(&mark).0, 0);
    let bad = i64::from(EINVAL);
    t.eq(b"cut off", run(&op(S_EQ, 8, 12)).0, bad);
    t.eq(b"unknown", run(&op(99, 4, 8)).0, bad);
    t.eq(b"no progress", run(&op(0, 0, 0)).0, bad);
    t.eq(b"prefix", run(&host_is(33, -1, LO)).0, bad);
    sk::close(a);
    sk::close(b);
    end(t)
}

/// A port nothing is bound to: one the kernel just gave out
fn free_port(udp: bool) -> u16 {
    let s = if udp { sk::udp() } else { sk::tcp() };
    sk::bind(s, LO, 0);
    let p = sk::port(s);
    sk::close(s);
    p
}

/// The local ports an AUTO dump of `proto` shows, and how many
fn auto_ports(nl: &mut Nl, proto: u8, states: u32) -> ([u16; 4], i64) {
    let mut r = inet(proto, states, 0);
    r.attr(BYTECODE, &op(AUTO, 4, 8));
    let (mut seen, mut n) = ([0u16; 4], 0);
    let shown = nl.dump(&mut r, &mut |m| {
        if n < seen.len() {
            seen[n] = sport(m);
            n += 1;
        }
    });
    (seen, shown.into())
}

/// Linux inet_diag_bc_run INET_DIAG_BC_AUTO: SOCK_BINDPORT_LOCK is set
/// by a bind() to a port other than 0, and by nothing else
fn auto(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = setup() else {
        return false;
    };
    // UDP: a port by bind(0), one by connect(), one asked for
    let (a, pa) = sk::udp_lo();
    let c = sk::udp();
    t.eq(b"udp connect", sk::connect(c, LO, 9), 0);
    let pc = sk::port(c);
    let pf = free_port(true);
    let x = sk::udp();
    t.eq(b"udp bind", sk::bind(x, LO, pf), 0);
    let (seen, n) = auto_ports(&mut nl, UDP, ALL);
    t.eq(b"udp shown", n, 2);
    t.ok(b"udp bind(0)", seen.contains(&pa), pa.into());
    t.ok(b"udp connect()", seen.contains(&pc), pc.into());
    t.ok(b"udp asked for", !seen.contains(&pf), pf.into());
    // TCP: a listener on a port by bind(0), one on a port asked for
    let (l, pl) = listener();
    let pf = free_port(false);
    let y = sk::tcp();
    t.eq(b"tcp bind", sk::bind(y, LO, pf), 0);
    sys_listen(y, 4);
    let (seen, n) = auto_ports(&mut nl, TCP, 1 << LISTEN);
    t.eq(b"tcp shown", n, 1);
    t.ok(b"tcp bind(0)", seen.contains(&pl), pl.into());
    for fd in [a, c, x, l, y] {
        sk::close(fd);
    }
    end(t)
}

/// Report in the child only what failed
fn end(t: T) -> bool {
    let ok = !t.failed();
    if !ok {
        t.done();
    }
    ok
}

fn tcp_one(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = setup() else {
        return false;
    };
    let (l, lp) = listener();
    let c = sk::tcp();
    sk::setint(c, IP_TOS, 0x10);
    t.eq(b"connect", sk::connect(c, LO, lp), 0);
    let cp = sk::port(c);
    let bit = |a: u16| 1u8 << (a - 1);
    let ext = bit(INFO) | bit(CONG) | bit(TOS) | bit(SKMEMINFO);
    let mut cookie = [0; 8];
    let ask = |cookie| inet_id(TCP, ALL, ext, (cp, LO), (lp, LO), cookie);
    let e = one(&mut nl, &mut ask(ANY_COOKIE), &mut |m| {
        let h = INET_MSG;
        t.eq(b"state", m.body[1].into(), ESTABLISHED.into());
        t.eq(b"sport", sport(m).into(), cp.into());
        cookie.copy_from_slice(&m.body[44..52]);
        let info = m.attr(h, INFO);
        t.ok(
            b"info",
            info.is_some_and(|b| b.len() >= 104 && b[0] == ESTABLISHED),
            0,
        );
        let cong = m.attr_str(h, CONG);
        t.ok(b"cong", cong.is_some_and(|c| !c.is_empty()), 0);
        t.eq(b"tos", m.attr(h, TOS).map_or(-1, |b| b[0].into()), 0x10);
        t.ok(
            b"skmem",
            m.attr(h, SKMEMINFO).is_some_and(|b| b.len() == 36),
            0,
        );
        t.eq(
            b"shutdown",
            m.attr(h, SHUTDOWN).map_or(-1, |b| b[0].into()),
            0,
        );
        t.eq(b"mark", m.attr_u32(h, MARK).map_or(-1, i64::from), 0);
    });
    t.eq(b"one", e.into(), 0);
    let e = one(&mut nl, &mut ask(cookie), &mut |_| {});
    t.eq(b"its cookie", e.into(), 0);
    cookie[0] ^= 1;
    let e = one(&mut nl, &mut ask(cookie), &mut |_| {});
    t.eq(b"wrong cookie", e.into(), ENOENT.into());
    let mut r = inet_id(TCP, ALL, 0, (1, LO), (1, LO), ANY_COOKIE);
    t.eq(
        b"none",
        one(&mut nl, &mut r, &mut |_| {}).into(),
        ENOENT.into(),
    );
    sk::close(c);
    sk::close(l);
    end(t)
}

fn tcp_listen(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = setup() else {
        return false;
    };
    let (l, lp) = listener();
    let c = sk::tcp();
    t.eq(b"connect", sk::connect(c, LO, lp), 0);
    // The connection is queued when the last ACK has arrived
    sk::poll1(l, 1, 2000);
    let mut r = inet(TCP, 1 << LISTEN, 1 << (INFO - 1));
    let n = nl.dump(&mut r, &mut |m| {
        let info = m.attr(INET_MSG, INFO);
        t.eq(b"rqueue", m.u32_at(56).into(), 1);
        t.eq(b"wqueue", m.u32_at(60).into(), 4);
        t.eq(b"unacked", u32s(info, 6).into(), 1);
        t.eq(b"sacked", u32s(info, 7).into(), 4);
    });
    t.eq(b"listeners", n.into(), 1);
    // Both ends, but not the listener
    let n = nl.dump(&mut inet(TCP, 1 << ESTABLISHED, 0), &mut |_| {});
    t.eq(b"established", n.into(), 2);
    sk::close(c);
    sk::close(l);
    end(t)
}

fn udp_one(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = setup() else {
        return false;
    };
    let (s, p) = sk::udp_lo();
    let ask = |c| inet_id(UDP, ALL, 0, (9, LO), (p, LO), c);
    let mut got = 0;
    let e = one(&mut nl, &mut ask(ANY_COOKIE), &mut |m| got = sport(m));
    t.eq(b"one", e.into(), 0);
    t.eq(b"port", got.into(), p.into());
    let e = one(&mut nl, &mut ask([3; 8]), &mut |_| {});
    t.eq(b"wrong cookie", e.into(), ESTALE.into());
    let mut r = inet_id(UDP, ALL, 0, (p, LO), (9, LO), ANY_COOKIE);
    t.eq(
        b"swapped",
        one(&mut nl, &mut r, &mut |_| {}).into(),
        ENOENT.into(),
    );
    sk::close(s);
    end(t)
}

/// struct unix_diag_req
fn unix_req(ino: u32, show: u32, cookie: [u8; 8]) -> Req {
    let mut r = [0u8; 24];
    r[0] = AF_UNIX as u8;
    r[4..8].copy_from_slice(&ALL.to_ne_bytes());
    r[8..12].copy_from_slice(&ino.to_ne_bytes());
    r[12..16].copy_from_slice(&show.to_ne_bytes());
    r[16..].copy_from_slice(&cookie);
    Req::new(SOCK_DIAG_BY_FAMILY, 0, &r)
}

fn ino(fd: i32) -> u32 {
    let mut st = Stat::default();
    sys_fstat(fd, &mut st);
    st.st_ino as u32
}

fn unix_one(name: &'static [u8]) -> bool {
    const HDR: usize = 16;
    const NAME: u16 = 0;
    const VFS: u16 = 1;
    const PEER: u16 = 2;
    const ICONS: u16 = 3;
    const RQLEN: u16 = 4;
    const PATH: &CStr = c"/tmp/hk-diag-sock";
    let mut t = T::new(name);
    let Some(mut nl) = setup() else {
        return false;
    };
    let (a, b) = stream::pair(SOCK_STREAM);
    sk::send(b, b"hello", 0);
    let show = 0x7f;
    let mut cookie = [0; 8];
    let e = one(&mut nl, &mut unix_req(ino(a), show, ANY_COOKIE), &mut |m| {
        cookie.copy_from_slice(&m.body[8..16]);
        t.eq(b"ino", m.u32_at(4).into(), ino(a).into());
        t.eq(
            b"peer",
            m.attr_u32(HDR, PEER).map_or(-1, i64::from),
            ino(b).into(),
        );
        t.eq(b"to read", u32s(m.attr(HDR, RQLEN), 0).into(), 5);
        t.ok(b"unnamed", m.attr(HDR, NAME).is_none(), 0);
    });
    t.eq(b"one", e.into(), 0);
    let e = one(&mut nl, &mut unix_req(ino(a), 0, cookie), &mut |_| {});
    t.eq(b"its cookie", e.into(), 0);
    cookie[0] ^= 1;
    let e = one(&mut nl, &mut unix_req(ino(a), 0, cookie), &mut |_| {});
    t.eq(b"wrong cookie", e.into(), ESTALE.into());
    let e = one(&mut nl, &mut unix_req(0, 0, ANY_COOKIE), &mut |_| {});
    t.eq(b"no ino", e.into(), EINVAL.into());
    let e = one(&mut nl, &mut unix_req(u32::MAX, 0, ANY_COOKIE), &mut |_| {});
    t.eq(b"none", e.into(), ENOENT.into());

    sys_unlink(PATH);
    const NAME_NUL: &[u8] = PATH.to_bytes_with_nul();
    let mut sa = [0u8; 2 + NAME_NUL.len()];
    sa[..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    sa[2..].copy_from_slice(NAME_NUL);
    let l = sys_socket(AF_UNIX, SOCK_STREAM, 0) as i32;
    let c = sys_socket(AF_UNIX, SOCK_STREAM, 0) as i32;
    t.eq(b"bind", sys_bind(l, &sa), 0);
    sys_listen(l, 5);
    t.eq(b"connect", sys_connect(c, &sa), 0);
    let mut st = Stat::default();
    sys_stat(PATH, &mut st);
    let e = one(&mut nl, &mut unix_req(ino(l), show, ANY_COOKIE), &mut |m| {
        t.eq(b"listens", m.body[2].into(), LISTEN.into());
        let vfs = m.attr(HDR, VFS);
        t.eq(b"file", u32s(vfs, 0).into(), (st.st_ino as u32).into());
        t.eq(b"waits", u32s(m.attr(HDR, ICONS), 0).into(), ino(c).into());
        t.eq(b"queued", u32s(m.attr(HDR, RQLEN), 0).into(), 1);
        t.eq(b"backlog", u32s(m.attr(HDR, RQLEN), 1).into(), 5);
        t.ok(
            b"name",
            m.attr(HDR, NAME)
                .is_some_and(|n| n.starts_with(PATH.to_bytes())),
            0,
        );
    });
    t.eq(b"listener", e.into(), 0);
    sys_unlink(PATH);
    for fd in [a, b, c, l] {
        sk::close(fd);
    }
    end(t)
}

/// struct packet_diag_req, struct netlink_diag_req
fn show_req(family: i32, protocol: u8, show: u32) -> Req {
    let mut r = [0u8; 20];
    r[..2].copy_from_slice(&[family as u8, protocol]);
    r[8..12].copy_from_slice(&show.to_ne_bytes());
    Req::new(SOCK_DIAG_BY_FAMILY, 0, &r)
}

fn packet(name: &'static [u8]) -> bool {
    const HDR: usize = 16;
    let mut t = T::new(name);
    let Some(mut nl) = setup() else {
        return false;
    };
    let s = sys_socket(AF_PACKET, SOCK_DGRAM, 0x0008) as i32;
    sk::setint(s, PACKET_AUXDATA, 1);
    // ifindex 1, PACKET_MR_PROMISC
    let mreq: [u32; 4] = [1, 1, 0, 0];

    t.eq(
        b"member",
        sys_setsockopt(s, PACKET_ADD_MEMBERSHIP, &mreq),
        0,
    );
    // Two blocks of two frames
    let ring: [u32; 4] = [4096, 2, 2048, 4];

    t.eq(b"ring", sys_setsockopt(s, PACKET_RX_RING, &ring), 0);
    // ret #77
    let prog = [bpf_stmt(BPF_RET | BPF_K, 77)];
    t.eq(b"filter", sys_attach_filter(s, &prog), 0);
    let n = nl.dump(&mut show_req(AF_PACKET, 0, 0x3f), &mut |m| {
        t.eq(b"type", m.body[1].into(), SOCK_DGRAM.into());
        t.eq(
            b"num",
            u16::from_ne_bytes([m.body[2], m.body[3]]).into(),
            0x800,
        );
        t.ok(
            b"aux",
            u32s(m.attr(HDR, 0), 5) & 3 == 3,
            u32s(m.attr(HDR, 0), 5).into(),
        );
        let mc = m.attr(HDR, 1);
        t.ok(b"mclist", mc.is_some_and(|b| b.len() == 44), 0);
        t.eq(b"mc index", u32s(mc, 0).into(), 1);
        t.eq(b"mc count", u32s(mc, 1).into(), 1);
        let rx = m.attr(HDR, 2);
        for (i, v) in ring.iter().enumerate() {
            t.eq(b"rx ring", u32s(rx, i).into(), i64::from(*v));
        }
        t.ok(b"no tx ring", m.attr(HDR, 3).is_none(), 0);
        t.eq(b"uid", m.attr_u32(HDR, 5).map_or(-1, i64::from), 0);
        t.ok(b"mem", m.attr(HDR, 6).is_some_and(|b| b.len() == 36), 0);
        t.ok(
            b"program",
            m.attr(HDR, 7) == Some(&[6, 0, 0, 0, 77, 0, 0, 0][..]),
            0,
        );
    });
    t.eq(b"sockets", n.into(), 1);
    let n = nl.dump(&mut show_req(AF_PACKET, 3, 0), &mut |_| {});
    t.eq(b"protocol", n.into(), EINVAL.into());
    let e = one(&mut nl, &mut show_req(AF_PACKET, 0, 0), &mut |_| {});
    t.eq(b"single", e.into(), EOPNOTSUPP.into());
    sk::close(s);
    end(t)
}

fn netlink(name: &'static [u8]) -> bool {
    const HDR: usize = 28;
    const NETLINK_USERSOCK: i32 = 2;
    let mut t = T::new(name);
    let Some(mut nl) = setup() else {
        return false;
    };
    // A member of group 3 that never gets a port id
    let s = sys_socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK) as i32;
    t.eq(b"join", sk::setint(s, NETLINK_ADD_MEMBERSHIP, 3), 0);
    sk::setint(s, NETLINK_PKTINFO, 1);
    let mut seen = 0;
    nl.dump(&mut show_req(AF_NETLINK, 2, 0xb), &mut |m| {
        if m.u32_at(16) != ino(s) {
            return;
        }
        seen += 1;
        t.eq(b"portid", m.u32_at(4).into(), 0);
        t.eq(b"groups", u32s(m.attr(HDR, 1), 0).into(), 4);
        t.eq(b"flags", u32s(m.attr(HDR, 4), 0).into(), 2);
        t.ok(b"mem", m.attr(HDR, 0).is_some_and(|b| b.len() == 36), 0);
    });
    t.eq(b"member", seen, 1);
    // The asking socket has its dump running
    let mut flags = 0;
    nl.dump(&mut show_req(AF_NETLINK, 4, 8), &mut |m| {
        flags |= u32s(m.attr(HDR, 4), 0);
    });
    t.eq(b"running", (flags & 1).into(), 1);
    let n = nl.dump(&mut show_req(AF_NETLINK, 99, 0), &mut |_| {});
    t.eq(b"protocol", n.into(), ENOENT.into());
    let e = one(&mut nl, &mut show_req(AF_NETLINK, 0, 0), &mut |_| {});
    t.eq(b"single", e.into(), EOPNOTSUPP.into());
    sk::close(s);
    end(t)
}

fn many(name: &'static [u8]) -> bool {
    const N: usize = 400;
    let mut t = T::new(name);
    let Some(mut nl) = setup() else {
        return false;
    };
    let mut ports = [(0u16, 0u32); N];
    let mut made = 0;
    for p in &mut ports {
        let (s, port) = sk::udp_lo();
        if s < 0 {
            break;
        }
        sk::setint(s, SO_REUSEADDR, 1);
        *p = (port, 0);
        made += 1;
    }
    t.eq(b"sockets", made, N as i64);
    let mut other = 0;
    let n = nl.dump(
        &mut inet(UDP, ALL, 1 << (SKMEMINFO - 1)),
        &mut |m| match ports.iter_mut().find(|p| p.0 == sport(m)) {
            Some(p) => p.1 += 1,
            None => other += 1,
        },
    );
    t.eq(b"shown", n.into(), N as i64);
    t.eq(b"strangers", other, 0);
    t.ok(b"once each", ports.iter().all(|p| p.1 == 1), 0);
    end(t)
}
