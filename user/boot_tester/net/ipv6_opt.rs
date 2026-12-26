//! SOL_IPV6 options where they differ from SOL_IP's (hk and Linux:
//! do_ipv6_setsockopt, do_ipv6_getsockopt, do_rawv6_setsockopt).
//!
//! - IPV6_OPT_LEN: an option's value is an int, nothing shorter
//!   (EINVAL), but for IPV6_DONTFRAG, where a shorter one reads as
//!   zero; the values that are refused; the options a stream socket
//!   does not have; IPV6_MTU and IPV6_ADDRFORM of a socket without a
//!   peer are ENOTCONN
//! - IPV6_CHECKSUM_RAW: IPV6_CHECKSUM is a raw socket's option alone,
//!   and not an ICMPv6 one's to set but at the raw level; a packet that
//!   ends before its checksum is not sent

use hk_syscall::{
    AF_INET6, IPPROTO_ICMPV6, IPV6_ADD_MEMBERSHIP, IPV6_ADDRFORM, IPV6_CHECKSUM, IPV6_DONTFRAG,
    IPV6_MINHOPCOUNT, IPV6_MTU, IPV6_MULTICAST_HOPS, IPV6_MULTICAST_IF, IPV6_MULTICAST_LOOP,
    IPV6_RECVERR, IPV6_RECVHOPLIMIT, IPV6_RECVPKTINFO, IPV6_RECVTCLASS, IPV6_TCLASS,
    IPV6_UNICAST_HOPS, IPV6_UNICAST_IF, IPV6_V6ONLY, Opt, RAW_IPV6_CHECKSUM, SOCK_DGRAM, SOCK_RAW,
    sys_bind, sys_connect, sys_sendto, sys_setsockopt, sys_socket,
};

use crate::harness::T;
use crate::net::ipv6::{LO6, sin6, tcp6, udp6};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::sk::{EINVAL, ENOPROTOOPT, ENOTCONN, close, getint, setint};
use crate::proc::sysctl::write_file;

const EPROTO: i64 = -71;
const ENODEV: i64 = -19;
const EADDRNOTAVAIL: i64 = -99;
const PING_RANGE: &core::ffi::CStr = c"/proc/sys/net/ipv4/ping_group_range";

pub fn run_tests() {
    crate::helpers::println(b"=== IPv6 Socket Option Tests ===");
    in_netns(b"IPV6_OPT_LEN", lens);
    in_netns(b"IPV6_CHECKSUM_RAW", checksum);
}

fn lo_up(t: &mut T) -> bool {
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"lo up", set_link_up(&mut nl, 1, true).into(), 0);
    t.ok(
        b"ping range",
        write_file(PING_RANGE, b"0 2147483647") > 0,
        0,
    );
    true
}

fn lens(name: &'static [u8]) -> bool {
    const INTS: [(Opt, &[u8]); 9] = [
        (IPV6_V6ONLY, b"IPV6_V6ONLY"),
        (IPV6_RECVPKTINFO, b"IPV6_RECVPKTINFO"),
        (IPV6_RECVHOPLIMIT, b"IPV6_RECVHOPLIMIT"),
        (IPV6_RECVTCLASS, b"IPV6_RECVTCLASS"),
        (IPV6_RECVERR, b"IPV6_RECVERR"),
        (IPV6_MULTICAST_LOOP, b"IPV6_MULTICAST_LOOP"),
        (IPV6_UNICAST_HOPS, b"IPV6_UNICAST_HOPS"),
        (IPV6_TCLASS, b"IPV6_TCLASS"),
        (IPV6_MINHOPCOUNT, b"IPV6_MINHOPCOUNT"),
    ];
    let mut t = T::new(name);
    if !lo_up(&mut t) {
        return false;
    }
    let u = udp6();
    for (o, why) in INTS {
        t.eq(why, sys_setsockopt(u, o, &1u8), EINVAL);
        t.eq(why, sys_setsockopt(u, o, &[1u8, 0, 0]), EINVAL);
        t.eq(why, setint(u, o, 1), 0);
    }
    // No length is asked of IPV6_DONTFRAG: less than an int is zero
    t.eq(b"DONTFRAG", setint(u, IPV6_DONTFRAG, 1), 0);
    t.eq(b"DONTFRAG on", i64::from(getint(u, IPV6_DONTFRAG).1), 1);
    t.eq(b"DONTFRAG byte", sys_setsockopt(u, IPV6_DONTFRAG, &1u8), 0);
    t.eq(b"DONTFRAG off", i64::from(getint(u, IPV6_DONTFRAG).1), 0);
    // Values that are refused
    t.eq(b"loop 2", setint(u, IPV6_MULTICAST_LOOP, 2), EINVAL);
    t.eq(b"minhop 256", setint(u, IPV6_MINHOPCOUNT, 256), EINVAL);
    t.eq(b"mcast if -1", setint(u, IPV6_MULTICAST_IF, -1), ENODEV);
    t.eq(b"mcast if 9999", setint(u, IPV6_MULTICAST_IF, 9999), ENODEV);
    t.eq(b"mcast if lo", setint(u, IPV6_MULTICAST_IF, 1), 0);
    // IPV6_UNICAST_IF: an int exactly, in network order, of a device
    t.eq(
        b"unicast if long",
        sys_setsockopt(u, IPV6_UNICAST_IF, &1u64),
        EINVAL,
    );
    let none = 9999i32.to_be();
    t.eq(
        b"unicast if none",
        setint(u, IPV6_UNICAST_IF, none),
        EADDRNOTAVAIL,
    );
    t.eq(
        b"unicast if lo",
        setint(u, IPV6_UNICAST_IF, 1i32.to_be()),
        0,
    );
    // The traffic class is a datagram socket's as given, -1 the
    // default; so with the multicast hop limit, whose default is 1
    t.eq(b"tclass", setint(u, IPV6_TCLASS, 0x13), 0);
    t.eq(b"tclass kept", i64::from(getint(u, IPV6_TCLASS).1), 0x13);
    t.eq(b"tclass -1", setint(u, IPV6_TCLASS, -1), 0);
    t.eq(b"tclass default", i64::from(getint(u, IPV6_TCLASS).1), 0);
    t.eq(b"mcast hops -1", setint(u, IPV6_MULTICAST_HOPS, -1), 0);
    let hops = getint(u, IPV6_MULTICAST_HOPS).1;
    t.eq(b"mcast hops default", i64::from(hops), 1);
    // Without a peer there is no route to ask, nor a family to give
    t.eq(b"MTU unconnected", getint(u, IPV6_MTU).0, ENOTCONN);
    t.eq(
        b"ADDRFORM unconnected",
        getint(u, IPV6_ADDRFORM).0,
        ENOTCONN,
    );
    t.eq(b"connect", sys_connect(u, &sin6(LO6, 9, 0)), 0);
    let (r, mtu) = getint(u, IPV6_MTU);
    t.ok(b"MTU connected", r == 0 && mtu >= 1280, mtu.into());
    t.eq(
        b"ADDRFORM",
        i64::from(getint(u, IPV6_ADDRFORM).1),
        AF_INET6.into(),
    );
    // A socket that has its port keeps its IPV6_V6ONLY
    t.eq(b"V6ONLY with port", setint(u, IPV6_V6ONLY, 0), EINVAL);
    close(u);
    // A stream socket has no multicast options
    let s = tcp6();
    t.eq(
        b"tcp mcast hops",
        setint(s, IPV6_MULTICAST_HOPS, 1),
        ENOPROTOOPT,
    );
    t.eq(
        b"tcp mcast if",
        setint(s, IPV6_MULTICAST_IF, 1),
        ENOPROTOOPT,
    );
    let mut mreq = [0u8; 20];
    (mreq[0], mreq[1], mreq[15]) = (0xff, 2, 1);
    t.eq(
        b"tcp join",
        sys_setsockopt(s, IPV6_ADD_MEMBERSHIP, &mreq),
        EPROTO,
    );
    t.eq(b"tcp ADDRFORM", getint(s, IPV6_ADDRFORM).0, ENOTCONN);
    // Its ECN bits are the connection's, not the option's
    t.eq(b"tcp tclass", setint(s, IPV6_TCLASS, 0x13), 0);
    t.eq(
        b"tcp tclass kept",
        i64::from(getint(s, IPV6_TCLASS).1),
        0x10,
    );
    close(s);
    // IPV6_ADDRFORM is UDP's and TCP's; a raw socket's port is its
    // protocol, so its IPV6_V6ONLY is fixed from the start
    let p = sys_socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6) as i32;
    t.eq(b"ping ADDRFORM", getint(p, IPV6_ADDRFORM).0, ENOPROTOOPT);
    let r = sys_socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) as i32;
    t.eq(b"raw V6ONLY", setint(r, IPV6_V6ONLY, 1), EINVAL);
    // Theirs too is the MTU of the way to a peer
    for (fd, why) in [(p, &b"ping MTU"[..]), (r, b"raw MTU")] {
        t.eq(why, getint(fd, IPV6_MTU).0, ENOTCONN);
        t.eq(why, sys_connect(fd, &sin6(LO6, 0, 0)), 0);
        let (e, mtu) = getint(fd, IPV6_MTU);
        t.ok(why, e == 0 && mtu >= 1280, mtu.into());
        close(fd);
    }
    write_file(PING_RANGE, b"1 0");
    !t.failed()
}

fn checksum(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    if !lo_up(&mut t) {
        return false;
    }
    let ping = sys_socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6) as i32;
    for (fd, why) in [(udp6(), &b"udp"[..]), (tcp6(), b"tcp"), (ping, b"ping")] {
        t.ok(why, fd >= 0, fd.into());
        t.eq(why, setint(fd, IPV6_CHECKSUM, 2), ENOPROTOOPT);
        t.eq(why, getint(fd, IPV6_CHECKSUM).0, ENOPROTOOPT);
        close(fd);
    }
    // An ICMPv6 raw socket's checksum is always the kernel's, at 2
    let icmp = sys_socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) as i32;
    t.eq(b"icmp get", i64::from(getint(icmp, IPV6_CHECKSUM).1), 2);
    t.eq(b"icmp set", setint(icmp, IPV6_CHECKSUM, 4), EINVAL);
    t.eq(b"icmp raw level", setint(icmp, RAW_IPV6_CHECKSUM, 2), 0);
    close(icmp);
    // A mobility header's is at 4 (rawv6_init_sk)
    let mh = sys_socket(AF_INET6, SOCK_RAW, 135) as i32;
    t.eq(b"mh default", i64::from(getint(mh, IPV6_CHECKSUM).1), 4);
    close(mh);
    let raw = sys_socket(AF_INET6, SOCK_RAW, 253) as i32;
    t.eq(b"raw default", i64::from(getint(raw, IPV6_CHECKSUM).1), -1);
    t.eq(b"raw odd", setint(raw, IPV6_CHECKSUM, 3), EINVAL);
    t.eq(
        b"raw short",
        sys_setsockopt(raw, IPV6_CHECKSUM, &2u16),
        EINVAL,
    );
    t.eq(b"raw set", setint(raw, IPV6_CHECKSUM, 2), 0);
    t.eq(b"raw get", i64::from(getint(raw, IPV6_CHECKSUM).1), 2);
    t.eq(
        b"raw level get",
        i64::from(getint(raw, RAW_IPV6_CHECKSUM).1),
        2,
    );
    let to = sin6(LO6, 0, 0);
    t.eq(b"too short", sys_sendto(raw, &[0u8; 3], 0, &to), EINVAL);
    t.eq(b"long enough", sys_sendto(raw, &[0u8; 4], 0, &to), 4);
    t.eq(b"raw off", setint(raw, IPV6_CHECKSUM, -5), 0);
    t.eq(b"raw is off", i64::from(getint(raw, IPV6_CHECKSUM).1), -1);
    // It still sends: the bind shows the socket works
    t.eq(b"raw bind", sys_bind(raw, &sin6(LO6, 0, 0)), 0);
    close(raw);
    write_file(PING_RANGE, b"1 0");
    !t.failed()
}
