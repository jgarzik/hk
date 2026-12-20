//! Learned path MTUs

use super::*;
use crate::helpers::sleep_ms;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::sk::{self, bind, close, getint};
use hk_syscall::IP_MTU;

/// ip_rt_min_pmtu
const MIN_PMTU: i64 = 552;

pub fn run_tests() {
    in_netns(b"PMTU_MIN_LOCK", min_lock);
    in_netns(b"PMTU_DEV_MTU", dev_mtu);
    in_netns(b"PMTU_LOCAL", local);
}

/// IP_MTU of a socket connected to the peer now
fn path_mtu() -> i64 {
    let fd = sk::udp();
    sk::connect(fd, PEER, 6604);
    let m = getint(fd, IP_MTU).1;
    close(fd);
    i64::from(m)
}

/// Tell the host that its path to the peer takes `mtu` bytes, and wait
/// until that shows
fn frag_needed(w: &Wire, mtu: u16) {
    let fd = sk::udp();
    bind(fd, ME, 0);
    sk::connect(fd, PEER, 6604);
    let before = path_mtu();
    let (mut m, mut p) = ([0u8; 64], [0u8; 96]);
    let [h, l] = mtu.to_be_bytes();
    let k = icmp_err((3, 4), [0, 0, h, l], sk::port(fd), (PEER, 6604), &mut m);
    let k = Ip::new(IPPROTO_ICMP, PEER, ME).build(&m[..k], &mut p);
    w.put_ip(&p[..k]);
    for _ in 0..100 {
        if path_mtu() != before {
            break;
        }
        sleep_ms(10);
    }
    close(fd);
}

/// A path MTU below ip_rt_min_pmtu counts as that minimum, and packets
/// go without DF so that the path can fragment them (Linux
/// ip_mtu_locked)
fn min_lock(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    let fd = sk::udp();
    let is_udp = |d: &[u8]| d[9] == IPPROTO_UDP;
    let mut p = [0u8; 600];
    sk::send_to(fd, &[1; 400], PEER, 6605, 0);
    t.eq(
        b"before",
        w.next(ETH_P_IP, 1000, &mut p, &is_udp) as i64,
        428,
    );
    t.eq(b"DF before", i64::from(p[6]), 0x40);
    frag_needed(&w, 300);
    t.eq(b"IP_MTU", path_mtu(), MIN_PMTU);
    sk::send_to(fd, &[2; 400], PEER, 6605, 0);
    t.eq(
        b"after",
        w.next(ETH_P_IP, 1000, &mut p, &is_udp) as i64,
        428,
    );
    t.eq(b"no DF after", i64::from(p[6]), 0);
    close(fd);
    !t.failed()
}

/// A change of the device's MTU changes what was learned through it:
/// larger path MTUs come down, one equal to the old MTU goes up with it,
/// a smaller one stays (Linux fib_sync_mtu)
fn dev_mtu(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    let mut set = |w: &mut Wire, mtu: u32| {
        let mut m = Req::new(RTM_NEWLINK, 0, &ifinfo(w.host, 0, 0));
        m.u32(IFLA_MTU, mtu);
        t.eq(b"set mtu", i64::from(w.nl.ack(&mut m)), 0);
        path_mtu()
    };
    frag_needed(&w, 1400);
    let got = [
        path_mtu(),
        set(&mut w, 1300),
        set(&mut w, 1500),
        set(&mut w, 1600),
    ];
    frag_needed(&w, 1200);
    let low = [path_mtu(), set(&mut w, 1300), set(&mut w, 1500)];
    for (g, want) in got.into_iter().zip([1400, 1300, 1500, 1600]) {
        t.eq(b"large", g, want);
    }
    for g in low {
        t.eq(b"small", g, 1200);
    }
    !t.failed()
}

/// The route to an address of ours learns a path MTU like any (Linux
/// __ip_rt_update_pmtu). A new socket is asked: Linux never caches such
/// a route (__mkroute_output), so the socket the error is about keeps
/// the one it has.
fn local(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    let fd = sk::udp();
    t.eq(b"bind", bind(fd, ME, 0), 0);
    t.eq(b"connect", sk::connect(fd, ME, 6604), 0);
    let m = |fd| i64::from(getint(fd, IP_MTU).1);
    t.eq(b"before", m(fd), 65535);
    let (mut b, mut p) = ([0u8; 64], [0u8; 96]);
    let k = icmp_err((3, 4), [0, 0, 5, 0x78], sk::port(fd), (ME, 6604), &mut b);
    let k = Ip::new(IPPROTO_ICMP, PEER, ME).build(&b[..k], &mut p);
    w.put_ip(&p[..k]);
    let fresh = || {
        let fd = sk::udp();
        sk::connect(fd, ME, 6604);
        let v = m(fd);
        close(fd);
        v
    };
    for _ in 0..100 {
        if fresh() != 65535 {
            break;
        }
        sleep_ms(10);
    }
    t.eq(b"after", fresh(), 1400);
    close(fd);
    !t.failed()
}
