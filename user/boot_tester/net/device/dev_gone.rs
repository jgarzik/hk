//! Devices that go while sockets still have packets or routes for them
//! (hk and Linux: rt_flush_dev, dst_dev_put). The deletion must not wait
//! for user space: it runs in a child, with a time limit.
//!
//! - DEV_GONE_UDP, DEV_GONE_RAW: a datagram corked (MSG_MORE) through a
//!   dummy that is deleted; then there is no route, and with another
//!   such dummy the send that ends the datagram succeeds, but only the
//!   next one goes out.
//! - DEV_GONE_HOLDERS: one veth with a corked datagram, one waiting for
//!   its neighbour, a connected socket, a TCP socket in SYN_SENT and a
//!   bound packet socket.
//! - DEV_GONE_NETNS: the veth goes with its peer's namespace; another
//!   namespace's teardown after it is not held up (Linux cleanup_net).

use hk_syscall::{
    AF_INET, CLONE_NEWNET, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW, SOCK_STREAM, sys_exit, sys_fork,
    sys_pipe2, sys_read, sys_socket, sys_unshare, sys_wait4, sys_write,
};

use crate::harness::T;
use crate::helpers::{reap, sleep_ms};
use crate::net::device::vdev::{
    create_dummy_req, create_veth_req, ensure_vdev_modules, get_link_by_name,
};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::{NLM_F_CREATE, Nl, Req, addr, ifinfo, set_link_up};
use crate::net::sk::*;

const AF_PACKET: i32 = 17;
const ETH_P_ALL: u16 = 3;
const ETH_P_IP: u16 = 0x0800;
const WNOHANG: i32 = 1;
const MSG_MORE: i32 = 0x8000;
const RTM_DELLINK: u16 = 17;
/// Far more than a deletion takes
const LIMIT_MS: u64 = 10_000;

pub fn run_tests() {
    crate::helpers::println(b"=== Gone Device Tests ===");
    ensure_vdev_modules();
    in_netns(b"DEV_GONE_UDP", |n| corked(n, udp()));
    in_netns(b"DEV_GONE_RAW", |n| corked(n, raw()));
    in_netns(b"DEV_GONE_HOLDERS", holders);
    in_netns(b"DEV_GONE_NETNS", netns);
}

fn raw() -> i32 {
    sys_socket(AF_INET, SOCK_RAW, 253) as i32
}

/// The link `name` gets `ip`/24 and comes up: its index
pub fn configure(t: &mut T, nl: &mut Nl, name: &[u8], ip: [u8; 4]) -> Option<u32> {
    let Ok(q) = get_link_by_name(nl, name) else {
        t.ok(b"link", false, 0);
        return None;
    };
    let a = addr(nl, true, q.ifindex, ip, 24, NLM_F_CREATE);
    t.eq(b"address", i64::from(a), 0);
    t.eq(b"up", i64::from(set_link_up(nl, q.ifindex, true)), 0);
    Some(q.ifindex)
}

/// Delete link `idx` in a child: whether it was done in time. If not,
/// `fds`, which may hold it, are closed, so that the child can end.
fn deleted(t: &mut T, idx: u32, fds: &[i32]) -> bool {
    let pid = sys_fork();
    if pid == 0 {
        // Its copies would keep them open
        for &fd in fds {
            close(fd);
        }
        let r = Nl::open().map(|mut nl| nl.ack(&mut Req::new(RTM_DELLINK, 0, &ifinfo(idx, 0, 0))));
        sys_exit(u64::from(r != Some(0)));
    }
    let (t0, mut st) = (now_ms(), -1);
    loop {
        let r = sys_wait4(pid, Some(&mut st), WNOHANG, None);
        if r != 0 {
            return t.ok(b"delete", r == pid && st == 0, i64::from(st));
        }
        if now_ms() - t0 > LIMIT_MS {
            break;
        }
        sleep_ms(5);
    }
    t.ok(b"deletion waits for a socket", false, 0);
    for &fd in fds {
        close(fd);
    }
    reap(pid);
    false
}

fn corked(name: &'static [u8], s: i32) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"netlink", false, 0);
        return false;
    };
    t.eq(b"create", create_dummy_req(&mut nl, b"dg0\0"), 0);
    let Some(idx) = configure(&mut t, &mut nl, b"dg0\0", [10, 77, 0, 1]) else {
        return false;
    };
    let to = [10, 77, 0, 2];
    t.eq(b"cork", send_to(s, b"ab", to, 9, MSG_MORE), 2);
    if deleted(&mut t, idx, &[s]) {
        let other = udp();
        t.eq(b"no route", send_to(other, b"x", to, 9, 0), ENETUNREACH);
        close(other);
        // Raw sends look for a route even to append
        t.eq(b"again", create_dummy_req(&mut nl, b"dg0\0"), 0);
        let Some(idx) = configure(&mut t, &mut nl, b"dg0\0", [10, 77, 0, 1]) else {
            return false;
        };
        let wire = packet(idx, ETH_P_ALL);
        t.eq(b"append", send_to(s, b"cd", to, 9, MSG_MORE), 2);
        t.eq(b"the last", send_to(s, b"e", to, 9, 0), 1);
        t.eq(b"dropped", sent(wire, 50), 0);
        t.eq(b"a new one", send_to(s, b"f", to, 9, 0), 1);
        t.eq(b"goes out", sent(wire, 1000), 1);
        close(wire);
        close(s);
    }
    !t.failed()
}

/// How many IPv4 packets the packet socket `fd` has, waiting up to `ms`
/// for the first
fn sent(fd: i32, ms: u64) -> i64 {
    let (t0, mut n, mut b) = (now_ms(), 0, [0u8; 64]);
    loop {
        let left = (t0 + ms).saturating_sub(now_ms());
        let wait = if n == 0 { left as i32 } else { 0 };
        if poll1(fd, 1, wait).0 != 1 {
            return n;
        }
        // IPv6 may have something to say too
        if recv(fd, &mut b, MSG_DONTWAIT) > 0 && b[0] == 0x45 {
            n += 1;
        }
    }
}

fn holders(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"netlink", false, 0);
        return false;
    };
    let r = create_veth_req(&mut nl, b"dg1\0", b"dg2\0", None);
    t.eq(b"create", r, 0);
    let Some(idx) = configure(&mut t, &mut nl, b"dg1\0", [10, 77, 1, 1]) else {
        return false;
    };
    if let Ok(q) = get_link_by_name(&mut nl, b"dg2\0") {
        t.eq(
            b"peer up",
            i64::from(set_link_up(&mut nl, q.ifindex, true)),
            0,
        );
    }
    let to = [10, 77, 1, 2];
    let (u, w, c, p) = (udp(), raw(), udp(), packet(idx, ETH_P_IP));
    let s = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    t.eq(b"cork UDP", send_to(u, b"ab", to, 9, MSG_MORE), 2);
    t.eq(b"cork raw", send_to(w, b"ab", to, 0, MSG_MORE), 2);
    t.eq(b"connect UDP", connect(c, to, 9), 0);
    t.eq(b"waits for ARP", send(c, b"ab", 0), 2);
    t.eq(b"connect TCP", connect(s, to, 9), EINPROGRESS);
    t.ok(b"packet socket", p >= 0, i64::from(p));
    let fds = [u, w, c, s, p];
    if deleted(&mut t, idx, &fds) {
        for fd in fds {
            close(fd);
        }
    }
    !t.failed()
}

/// A packet socket for `proto` bound to link `idx`
fn packet(idx: u32, proto: u16) -> i32 {
    let proto = proto.to_be();
    let fd = sys_socket(AF_PACKET, SOCK_DGRAM, i32::from(proto)) as i32;
    let mut sll = [0u8; 20];
    sll[..2].copy_from_slice(&(AF_PACKET as u16).to_ne_bytes());
    sll[2..4].copy_from_slice(&proto.to_ne_bytes());
    sll[4..8].copy_from_slice(&idx.to_ne_bytes());
    if hk_syscall::sys_bind(fd, &sll) != 0 {
        close(fd);
        return -1;
    }
    fd
}

/// A child in a network namespace of its own, which ends as it is told
struct Other {
    pid: i64,
    go: i32,
}

impl Other {
    fn new(t: &mut T) -> Option<Self> {
        let (mut ready, mut go) = ([0i32; 2], [0i32; 2]);
        if sys_pipe2(&mut ready, 0) != 0 || sys_pipe2(&mut go, 0) != 0 {
            t.ok(b"pipe", false, 0);
            return None;
        }
        let mut b = [0u8; 1];
        let pid = sys_fork();
        if pid == 0 {
            close(go[1]);
            let ok = sys_unshare(CLONE_NEWNET) == 0;
            sys_write(ready[1] as u64, &[u8::from(ok)]);
            sys_read(go[0] as u64, &mut b);
            sys_exit(0);
        }
        close(ready[1]);
        close(go[0]);
        let n = sys_read(ready[0] as u64, &mut b);
        close(ready[0]);
        t.ok(b"namespace", n == 1 && b[0] == 1, n);
        Some(Self { pid, go: go[1] })
    }

    /// The child ends, and its namespace with it
    fn end(self) {
        close(self.go);
        reap(self.pid);
    }
}

/// Wait for the link `name` to go
fn gone(nl: &mut Nl, name: &[u8]) -> bool {
    let t0 = now_ms();
    while get_link_by_name(nl, name).is_ok() {
        if now_ms() - t0 > LIMIT_MS {
            return false;
        }
        sleep_ms(5);
    }
    true
}

fn netns(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"netlink", false, 0);
        return false;
    };
    let (Some(a), Some(b)) = (Other::new(&mut t), Other::new(&mut t)) else {
        return false;
    };
    for (n, o) in [(b"dg3\0", &a), (b"dg4\0", &b)] {
        let r = create_veth_req(&mut nl, n, b"dgp\0", Some(o.pid as u32));
        t.eq(b"create", r, 0);
    }
    configure(&mut t, &mut nl, b"dg3\0", [10, 77, 2, 1]);
    let s = udp();
    let to = [10, 77, 2, 2];
    t.eq(b"cork", send_to(s, b"ab", to, 9, MSG_MORE), 2);
    a.end();
    t.ok(b"first gone", gone(&mut nl, b"dg3\0"), 0);
    b.end();
    if t.ok(b"second waits for a socket", gone(&mut nl, b"dg4\0"), 0) {
        t.eq(b"the last", send_to(s, b"c", to, 9, 0), 1);
    }
    close(s);
    !t.failed()
}
