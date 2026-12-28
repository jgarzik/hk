//! `/proc/net/udp`, `/proc/net/udp6`, and `sock_diag` reporting for UDP
//! sockets (Linux `udp4_seq_show`, `udp6_seq_show`, `udp_diag_dump`).

use core::sync::atomic::Ordering;

use super::UdpSock;
use super::table::{self, Key4};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::netlink::sock_diag::{FullSock, InetDiagEntry, InetWant, Pos, SkMemInfo};
use crate::net::uapi::Family;
use crate::net::{IpAddr, NetNamespace};
use crate::util::error::KernelError;

/// `/proc/net/udp` (Linux `udp4_seq_show`): every bound `AF_INET` socket of
/// `net` walked under RCU in `UDP_TABLE`.
pub fn proc_net_udp(
    net: &NetNamespace,
    m: &mut crate::fs::seq_file::SeqBuf,
) -> Result<(), KernelError> {
    use core::fmt::Write;
    m.setwidth(127);
    let _ = write!(
        m,
        "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    );
    m.pad('\n');
    let raw = |a: Ipv4Addr| u32::from_ne_bytes(a.to_be_bytes());
    let g = crate::sync::rcu::read_lock();
    for (i, slot) in table::hash_slots().iter().enumerate() {
        for e in slot.head.iter_rcu(&g) {
            let s = e.get();
            if s.sk.net.id != net.id || s.family != Family::Inet {
                continue;
            }
            let a = s.addr();
            let st = if s.connected.load(Ordering::Acquire) {
                1
            } else {
                7
            };
            m.setwidth(127);
            let _ = write!(
                m,
                "{:5}: {:08X}:{:04X} {:08X}:{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x} {}",
                i,
                raw(a.rcv_saddr.as_v4().unwrap_or_default()),
                a.sport,
                raw(a.daddr.as_v4().unwrap_or_default()),
                a.dport,
                st,
                0,
                s.rxq.rmem(),
                0,
                0,
                0,
                s.sk.cred.euid,
                0,
                s.sk.ino.load(Ordering::Relaxed),
                2,
                0,
                s.sk.drops.load(Ordering::Relaxed)
            );
            m.pad('\n');
        }
    }
    Ok(())
}

/// `/proc/net/udp6` (Linux `udp6_seq_show`): every bound `AF_INET6` socket of
/// `net` walked under RCU in `UDP_TABLE`.
pub fn proc_net_udp6(
    net: &NetNamespace,
    m: &mut crate::fs::seq_file::SeqBuf,
) -> Result<(), KernelError> {
    use core::fmt::Write;
    let _ = writeln!(
        m,
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    );
    let g = crate::sync::rcu::read_lock();
    for (i, slot) in table::hash_slots().iter().enumerate() {
        for e in slot.head.iter_rcu(&g) {
            let s = e.get();
            if s.sk.net.id != net.id || s.family != Family::Inet6 {
                continue;
            }
            let a = s.addr();
            let st: u8 = if s.connected.load(Ordering::Acquire) {
                1
            } else {
                7
            };
            let _ = write!(m, "{i:>4}: ");
            crate::net::inet6::proc::write_proc_sock_addr6(m, a.rcv_saddr.to_v6_mapped());
            let _ = write!(m, ":{:04X} ", a.sport);
            crate::net::inet6::proc::write_proc_sock_addr6(m, a.daddr.to_v6_mapped());
            let _ = writeln!(
                m,
                ":{:04X} {:02X} {:08X}:{:08X} 00:00000000 00000000 {:>5}        0 {} 2 0000000000000000 {}",
                a.dport,
                st,
                0u32,
                s.rxq.rmem(),
                s.sk.cred.euid,
                s.sk.ino.load(Ordering::Relaxed),
                s.sk.drops.load(Ordering::Relaxed),
            );
        }
    }
    Ok(())
}

/// As `inet_diag` shows a UDP socket (Linux `inet_sk_diag_fill`, `udp_diag_get_info`).
fn diag_entry(s: &UdpSock) -> InetDiagEntry<'_> {
    let a = s.addr();
    let rmem = s.rxq.rmem();
    let (saddr, daddr) = match s.family {
        Family::Inet6 => (
            IpAddr::V6(a.rcv_saddr.to_v6_mapped()),
            IpAddr::V6(a.daddr.to_v6_mapped()),
        ),
        Family::Inet | Family::Unspec => (
            IpAddr::V4(a.rcv_saddr.as_v4().unwrap_or_default()),
            IpAddr::V4(a.daddr.as_v4().unwrap_or_default()),
        ),
    };
    InetDiagEntry {
        state: if s.connected.load(Ordering::Acquire) {
            1
        } else {
            7
        },
        sport: a.sport,
        dport: a.dport,
        saddr,
        daddr,
        bound_if: s.sk.bound_dev_if(),
        mark: s.sk.mark.load(Ordering::Relaxed),
        rqueue: rmem as u32,
        full: Some(FullSock {
            sk: &s.sk,
            inet: &s.inet,
            mem: SkMemInfo::of(&s.sk, rmem, 0),
            raw: None,
            tcp: None,
        }),
        ..InetDiagEntry::default()
    }
}

fn walk_diag_family(
    net: &NetNamespace,
    family: Family,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    for slot in table::hash_slots().iter().skip(pos.slot) {
        crate::task::sched::cond_resched();
        let g = crate::sync::rcu::read_lock();
        let mine = slot
            .head
            .iter_rcu(&g)
            .map(|e| e.get())
            .filter(|s| s.sk.net.id == net.id && s.family == family);
        for (num, s) in mine.enumerate().skip(pos.num) {
            let e = diag_entry(s);
            if want.matches(&e) && !emit(&e) {
                pos.num = num;
                return;
            }
        }
        pos.next_slot();
    }
}

/// Walk the bound `AF_INET` UDP sockets of `net` from `pos` on, under RCU.
pub(crate) fn walk_diag(
    net: &NetNamespace,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    walk_diag_family(net, Family::Inet, pos, want, emit);
}

/// Walk the bound `AF_INET6` UDP sockets of `net` from `pos` on, under RCU.
pub(crate) fn walk_diag6(
    net: &NetNamespace,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    walk_diag_family(net, Family::Inet6, pos, want, emit);
}

/// Run `f` on the socket an IPv4 datagram from `src` to `dst` would reach
/// (Linux `udp_diag_dump_one`: `__udp4_lib_lookup`).
pub(crate) fn diag_one(
    net: &NetNamespace,
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    dif: u32,
    f: &mut dyn FnMut(&InetDiagEntry<'_>) -> Result<(), KernelError>,
) -> Option<Result<(), KernelError>> {
    let k = Key4 {
        saddr: src.0,
        sport: src.1,
        daddr: dst.0,
        dport: dst.1,
        dif,
    };
    table::lookup4(net, &k).map(|s| f(&diag_entry(&s)))
}
