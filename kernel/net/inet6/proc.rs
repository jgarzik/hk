//! `/proc/net` IPv6 files (Linux `net/ipv6/addrconf.c`, `route.c`,
//! `tcp_ipv6.c`, `udp.c`, `raw.c`, `proc.c`).

use alloc::vec::Vec;
use core::fmt::Write;

use crate::net::NetNamespace;
use crate::net::inet6::ipv6::{Ipv6Addr, addr_type};
use crate::net::mib::*;

fn write_hex32(m: &mut crate::fs::filesystems::proc::seq::SeqBuf, a: Ipv6Addr) {
    for b in a.octets() {
        let _ = write!(m, "{b:02x}");
    }
}

/// Format an IPv6 address in `/proc/net/{tcp6,udp6,raw6}` order:
/// 4 host-order `u32` words printed as `%08X` (Linux `get_tcp6_sock`).
fn write_proc_sock_addr6(m: &mut crate::fs::filesystems::proc::seq::SeqBuf, a: Ipv6Addr) {
    for chunk in a.octets().as_chunks::<4>().0 {
        let w = u32::from_ne_bytes(*chunk);
        let _ = write!(m, "{w:08X}");
    }
}

/// `/proc/net/if_inet6` (Linux `if6_seq_show`):
/// `%032x %02x %02x %02x %02x %8s\n`
pub fn proc_net_if_inet6(net: &NetNamespace) -> Vec<u8> {
    crate::fs::filesystems::proc::seq::generate(|m| {
        let g = crate::sync::rcu::read_lock();
        for dev in net.devices_rcu(&g) {
            let ifidx = dev.ifindex();
            let name = dev.name();
            for ifa in dev.in6_dev().addrs_rcu(&g) {
                let ty = ifa.addr.addr_type();
                let scope_byte: u8 = if ty & addr_type::LOOPBACK != 0 {
                    0x10
                } else if ty & addr_type::LINKLOCAL != 0 {
                    0x20
                } else if ty & addr_type::SITELOCAL != 0 {
                    0x40
                } else {
                    0x00
                };
                write_hex32(m, ifa.addr);
                let _ = writeln!(
                    m,
                    " {:02x} {:02x} {:02x} {:02x} {:>8}",
                    ifidx,
                    ifa.prefixlen,
                    scope_byte,
                    (ifa.flags() & 0xff) as u8,
                    name
                );
            }
        }
    })
}

/// `/proc/net/ipv6_route` (Linux `rt6_info_route_seq_show`).
pub fn proc_net_ipv6_route(net: &NetNamespace) -> Vec<u8> {
    crate::fs::filesystems::proc::seq::generate(|m| {
        let g = crate::sync::rcu::read_lock();
        for tbl in net.fib6.tables(&g) {
            for e in tbl.entries(&g) {
                if e.is_dead() {
                    continue;
                }
                write_hex32(m, e.dst);
                let _ = write!(m, " {:02x} ", e.dst_len);
                write_hex32(m, e.src);
                let _ = write!(m, " {:02x} ", e.src_len);
                write_hex32(m, e.gateway.unwrap_or(Ipv6Addr::UNSPECIFIED));
                let dev_name = e.dev.as_ref().map(|d| d.name());
                let _ = writeln!(
                    m,
                    " {:08x} {:08x} {:08x} {:08x} {:>8}",
                    e.metric,
                    1u32,
                    0u32,
                    e.flags,
                    dev_name.as_deref().unwrap_or("")
                );
            }
        }
    })
}

/// `/proc/net/tcp6` (Linux `tcp6_seq_show`).
pub fn proc_net_tcp6(net: &NetNamespace) -> Vec<u8> {
    let rows = crate::net::inet6::tcp6::snapshot_diag(net);
    crate::fs::filesystems::proc::seq::generate(|m| {
        let _ = writeln!(
            m,
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
        );
        for (i, r) in rows.iter().enumerate() {
            let _ = write!(m, "{i:>4}: ");
            write_proc_sock_addr6(m, r.laddr);
            let _ = write!(m, ":{:04X} ", r.lport);
            write_proc_sock_addr6(m, r.raddr);
            let _ = writeln!(
                m,
                ":{:04X} {:02X} {:08X}:{:08X} 00:00000000 00000000 {:>5}        0 {} 1 0000000000000000 100 0 0 10 0",
                r.rport, r.state, r.txq, r.rxq, r.uid, r.ino
            );
        }
    })
}

/// `/proc/net/udp6` (Linux `udp6_seq_show`).
pub fn proc_net_udp6(net: &NetNamespace) -> Vec<u8> {
    let rows = crate::net::inet6::udp6::snapshot_diag(net);
    crate::fs::filesystems::proc::seq::generate(|m| {
        let _ = writeln!(
            m,
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
        );
        for (i, r) in rows.iter().enumerate() {
            let st: u8 = if r.connected { 1 } else { 7 };
            let _ = write!(m, "{i:>4}: ");
            write_proc_sock_addr6(m, r.laddr);
            let _ = write!(m, ":{:04X} ", r.lport);
            write_proc_sock_addr6(m, r.raddr);
            let _ = writeln!(
                m,
                ":{:04X} {:02X} {:08X}:{:08X} 00:00000000 00000000 {:>5}        0 {} 2 0000000000000000 0",
                r.rport, st, 0u32, r.rxq_bytes, r.uid, r.ino
            );
        }
    })
}

/// `/proc/net/raw6` (Linux `raw6_seq_show`).
pub fn proc_net_raw6(net: &NetNamespace) -> Vec<u8> {
    let rows = crate::net::inet6::raw6::snapshot_diag(net);
    crate::fs::filesystems::proc::seq::generate(|m| {
        let _ = writeln!(
            m,
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
        );
        for (i, r) in rows.iter().enumerate() {
            let _ = write!(m, "{i:>4}: ");
            write_proc_sock_addr6(m, r.laddr);
            let _ = write!(m, ":{:04X} ", r.proto);
            write_proc_sock_addr6(m, r.raddr);
            let _ = writeln!(
                m,
                ":0000 07 00000000:{:08X} 00:00000000 00000000 {:>5}        0 {} 2 0000000000000000 0",
                r.rxq_bytes, r.uid, r.ino
            );
        }
    })
}

/// `/proc/net/snmp6` (Linux `snmp6_seq_show`).
pub fn proc_net_snmp6(net: &NetNamespace) -> Vec<u8> {
    let mib = &net.mib;
    crate::fs::filesystems::proc::seq::generate(|m| {
        let rows: [(&str, u64); 24] = [
            ("Ip6InReceives", mib.ip6.fold(IPSTATS_MIB_INPKTS)),
            ("Ip6InHdrErrors", mib.ip6.fold(IPSTATS_MIB_INHDRERRORS)),
            ("Ip6InNoRoutes", mib.ip6.fold(IPSTATS_MIB_INNOROUTES)),
            ("Ip6InAddrErrors", mib.ip6.fold(IPSTATS_MIB_INADDRERRORS)),
            (
                "Ip6InUnknownProtos",
                mib.ip6.fold(IPSTATS_MIB_INUNKNOWNPROTOS),
            ),
            (
                "Ip6InTruncatedPkts",
                mib.ip6.fold(IPSTATS_MIB_INTRUNCATEDPKTS),
            ),
            ("Ip6InDiscards", mib.ip6.fold(IPSTATS_MIB_INDISCARDS)),
            ("Ip6InDelivers", mib.ip6.fold(IPSTATS_MIB_INDELIVERS)),
            (
                "Ip6OutForwDatagrams",
                mib.ip6.fold(IPSTATS_MIB_OUTFORWDATAGRAMS),
            ),
            ("Ip6OutRequests", mib.ip6.fold(IPSTATS_MIB_OUTPKTS)),
            ("Ip6OutDiscards", mib.ip6.fold(IPSTATS_MIB_OUTDISCARDS)),
            ("Ip6OutNoRoutes", mib.ip6.fold(IPSTATS_MIB_OUTNOROUTES)),
            ("Ip6ReasmReqds", mib.ip6.fold(IPSTATS_MIB_REASMREQDS)),
            ("Ip6ReasmOKs", mib.ip6.fold(IPSTATS_MIB_REASMOKS)),
            ("Ip6ReasmFails", mib.ip6.fold(IPSTATS_MIB_REASMFAILS)),
            ("Ip6FragOKs", mib.ip6.fold(IPSTATS_MIB_FRAGOKS)),
            ("Ip6FragFails", mib.ip6.fold(IPSTATS_MIB_FRAGFAILS)),
            ("Ip6FragCreates", mib.ip6.fold(IPSTATS_MIB_FRAGCREATES)),
            ("Ip6InOctets", mib.ip6.fold(IPSTATS_MIB_INOCTETS)),
            ("Ip6OutOctets", mib.ip6.fold(IPSTATS_MIB_OUTOCTETS)),
            ("Icmp6InMsgs", mib.icmp6.fold(ICMP6_MIB_INMSGS)),
            ("Icmp6InErrors", mib.icmp6.fold(ICMP6_MIB_INERRORS)),
            ("Icmp6OutMsgs", mib.icmp6.fold(ICMP6_MIB_OUTMSGS)),
            ("Udp6InDatagrams", mib.udp6.fold(UDP_MIB_INDATAGRAMS)),
        ];
        for (name, val) in rows {
            let _ = writeln!(m, "{name:<32}\t{val}");
        }
        let _ = writeln!(
            m,
            "{:<32}\t{}",
            "Udp6NoPorts",
            mib.udp6.fold(UDP_MIB_NOPORTS)
        );
        let _ = writeln!(
            m,
            "{:<32}\t{}",
            "Udp6InErrors",
            mib.udp6.fold(UDP_MIB_INERRORS)
        );
        let _ = writeln!(
            m,
            "{:<32}\t{}",
            "Udp6OutDatagrams",
            mib.udp6.fold(UDP_MIB_OUTDATAGRAMS)
        );
    })
}

/// `/proc/net/sockstat6` (Linux `sockstat6_seq_show`).
pub fn proc_net_sockstat6(net: &NetNamespace) -> Vec<u8> {
    let mib = &net.mib;
    let (frags6, frag6_mem) = net.frags6.usage();
    crate::fs::filesystems::proc::seq::generate(|m| {
        let _ = writeln!(m, "TCP6: inuse {}", mib.inuse_get(INUSE_TCP6));
        let _ = writeln!(m, "UDP6: inuse {}", mib.inuse_get(INUSE_UDP6));
        let _ = writeln!(m, "UDPLITE6: inuse 0");
        let _ = writeln!(m, "RAW6: inuse {}", mib.inuse_get(INUSE_RAW6));
        let _ = writeln!(m, "FRAG6: inuse {} memory {}", frags6, frag6_mem);
    })
}
