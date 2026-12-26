//! TCP sockets for NETLINK_SOCK_DIAG (Linux net/ipv4/tcp_diag.c)
//!
//! A chain is walked under RCU and up to `BATCH` of its sockets
//! referenced at a time; their messages are made after it, where
//! `TcpSock::diag_info` may wait for the socket's owner (Linux
//! tcp_get_info's lock_sock). Bound sockets in no table but bhash
//! (TCPF_BOUND_INACTIVE) are not listed.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::cb::TcpState;
use super::info::{ProcView, tcp_info};
use super::output::Tuple;
use super::table::Ent;
use super::timewait::TimeWait;
use super::{Inner, TcpSock};
use crate::net::NetNamespace;
use crate::net::netlink::sock_diag::{
    BATCH, Batch, FullSock, InetDiagEntry, InetWant, Pos, SkMemInfo, emit_batch,
};
use crate::net::uapi::{Family, IpAddr};
use crate::time::monotonic_ms;
use crate::util::error::KernelError;

/// Offsets in struct tcp_info a listener uses for its accept queue
const TCPI_UNACKED: usize = 24;
const TCPI_SACKED: usize = 28;

/// IDIAG_TIMER_ON, the retransmit timers (`ProcView::tr`)
const TIMER_ON: u8 = 1;
/// IDIAG_TIMER_TIMEWAIT
const TIMER_TIMEWAIT: u8 = 3;

impl TcpSock {
    /// The accept queue's limit (Linux sk_max_ack_backlog)
    pub(super) fn max_backlog(&self) -> u32 {
        self.queue.lock().as_ref().map_or(0, |a| a.backlog)
    }

    /// TCP_FASTOPEN_CONNECT waits for the first write (Linux
    /// inet DEFER_CONNECT)
    pub(crate) fn defer_connect(&self) -> bool {
        self.snap.defer.load(Ordering::Acquire)
    }

    /// `struct tcp_info`; a listener's unacked and sacked are its
    /// accept queue's length and limit (Linux tcp_get_info)
    pub(super) fn info(&self, g: &Inner) -> Vec<u8> {
        let mut b = tcp_info(&g.cb, monotonic_ms());
        if g.cb.state == TcpState::Listen {
            let n = self.ack_backlog.load(Ordering::Relaxed);
            b[TCPI_UNACKED..TCPI_UNACKED + 4].copy_from_slice(&n.to_ne_bytes());
            b[TCPI_SACKED..TCPI_SACKED + 4].copy_from_slice(&self.max_backlog().to_ne_bytes());
        }
        b
    }

    /// INET_DIAG_INFO and INET_DIAG_CONG; waits for the socket's owner
    pub(crate) fn diag_info(&self) -> (Vec<u8>, &'static str) {
        let g = self.lock_sock();
        (self.info(&g), g.cb.cong.name())
    }

    /// As inet_diag shows it (Linux inet_sk_diag_fill,
    /// tcp_diag_get_info), read without the socket's lock
    fn diag_entry(&self) -> InetDiagEntry<'_> {
        let a = self.addr();
        let state = self.state();
        let v = ProcView::of(&self.live, state);
        let sndq = self.snap.sndq.load(Ordering::Acquire);
        let (rqueue, wqueue) = if state == TcpState::Listen {
            (self.ack_backlog.load(Ordering::Relaxed), self.max_backlog())
        } else {
            (self.snap.rcvq.load(Ordering::Acquire) as u32, sndq as u32)
        };
        let retrans = if v.tr == TIMER_ON {
            v.retransmits
        } else {
            v.probes
        };
        let rmem = self.snap.rmem.load(Ordering::Acquire);
        let (saddr, daddr) = match self.sk_family {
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
            state: state.linux(),
            timer: v.tr,
            retrans: if v.tr == 0 { 0 } else { retrans.min(255) as u8 },
            sport: a.sport,
            dport: a.dport,
            saddr,
            daddr,
            bound_if: self.sk.bound_dev_if(),
            mark: self.sk.mark.load(Ordering::Relaxed),
            expires: if v.tr == 0 {
                0
            } else {
                v.when
                    .saturating_sub(monotonic_ms())
                    .min(u64::from(u32::MAX)) as u32
            },
            rqueue,
            wqueue,
            full: Some(FullSock {
                sk: &self.sk,
                inet: &self.inet,
                mem: SkMemInfo {
                    wmem_queued: sndq as u32,
                    ..SkMemInfo::of(&self.sk, rmem, sndq)
                },
                raw: None,
                tcp: Some(self),
            }),
            ..InetDiagEntry::default()
        }
    }
}

/// Linux tcp_twsk_diag_fill
fn tw_entry(t: &TimeWait) -> InetDiagEntry<'static> {
    let (saddr, daddr) = match t.sk_family {
        Family::Inet6 => (
            IpAddr::V6(t.tuple.laddr.to_v6_mapped()),
            IpAddr::V6(t.tuple.raddr.to_v6_mapped()),
        ),
        Family::Inet | Family::Unspec => {
            let (s, d) = t.tuple.v4_addrs().unwrap_or_default();
            (IpAddr::V4(s), IpAddr::V4(d))
        }
    };
    InetDiagEntry {
        state: t.substate().linux(),
        timer: TIMER_TIMEWAIT,
        sport: t.tuple.lport,
        dport: t.tuple.rport,
        saddr,
        daddr,
        bound_if: t.bind.dev,
        mark: t.mark(),
        expires: t.left(monotonic_ms()).min(u64::from(u32::MAX)) as u32,
        ..InetDiagEntry::default()
    }
}

fn ent_family(e: &Ent) -> Family {
    match e {
        Ent::Sk(s) => s.sk_family,
        Ent::Tw(t) => t.sk_family,
        Ent::Req(r) => r.sk_family(),
    }
}

fn entry(e: &Ent) -> InetDiagEntry<'_> {
    match e {
        Ent::Sk(s) => s.diag_entry(),
        Ent::Tw(t) => tw_entry(t),
        Ent::Req(r) => r.diag_entry(),
    }
}

/// Take the next sockets of `family` on `pos`'s chain that `want` wants;
/// whether there may be more on it.
fn collect(
    net: &NetNamespace,
    family: Family,
    pos: &mut Pos,
    want: &InetWant,
    b: &mut Batch<Ent>,
) -> bool {
    let (mut num, mut n) = (0, 0);
    let g = crate::sync::rcu::read_lock();
    let mut add = |e: InetDiagEntry<'_>, get: &dyn Fn() -> Ent| {
        if num >= pos.num && want.matches(&e) {
            b[n] = Some((num, get()));
            n += 1;
        }
        num += 1;
        n < BATCH
    };
    if pos.table == 0 {
        net.tcp.listeners_on(&g, pos.slot, &mut |s| {
            if s.sk_family != family {
                return true;
            }
            add(s.diag_entry(), &|| Ent::Sk(s.arc()))
        });
    } else {
        net.tcp.entries_on(&g, pos.slot, &mut |e| {
            if ent_family(e) != family {
                return true;
            }
            add(entry(e), &|| e.clone())
        });
    }
    pos.num = num;
    n == BATCH
}

fn walk_family(
    net: &NetNamespace,
    family: Family,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    while pos.table < 2 {
        let wanted = if pos.table == 0 {
            want.listeners()
        } else {
            want.others()
        };
        let slots = super::table::slots(pos.table);
        while wanted && pos.slot < slots {
            let mut b = Batch::<Ent>::default();
            let more = collect(net, family, pos, want, &mut b);
            if let Some(num) = emit_batch(b, &mut |e| emit(&entry(e))) {
                pos.num = num;
                return;
            }
            if !more {
                pos.next_slot();
            }
            crate::task::sched::cond_resched();
        }
        pos.next_table();
    }
}

/// Walk the IPv4 (`Family::Inet`) listeners, then connections, requests and
/// TIME_WAIT entries of `net` from `pos` on (Linux `tcp_diag_dump`).
pub(crate) fn walk(
    net: &NetNamespace,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    walk_family(net, Family::Inet, pos, want, emit);
}

/// Walk the IPv6 (`Family::Inet6`) listeners, then connections, requests and
/// TIME_WAIT entries of `net` from `pos` on (Linux `tcp_diag_dump`).
pub(crate) fn walk6(
    net: &NetNamespace,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    walk_family(net, Family::Inet6, pos, want, emit);
}

fn one_family(
    net: &NetNamespace,
    family: Family,
    t: &Tuple,
    dif: u32,
    f: &mut dyn FnMut(&InetDiagEntry<'_>) -> Result<(), KernelError>,
) -> Option<Result<(), KernelError>> {
    let e = net
        .tcp
        .lookup(t)
        .or_else(|| net.tcp.listener(t, dif).map(Ent::Sk))?;
    if ent_family(&e) != family {
        return None;
    }
    Some(f(&entry(&e)))
}

/// Run `f` on the IPv4 (`Family::Inet`) connection `t` names, else on the
/// listener of its local end (Linux `tcp_diag_find_one_icsk`).
pub(crate) fn one(
    net: &NetNamespace,
    t: &Tuple,
    dif: u32,
    f: &mut dyn FnMut(&InetDiagEntry<'_>) -> Result<(), KernelError>,
) -> Option<Result<(), KernelError>> {
    one_family(net, Family::Inet, t, dif, f)
}

/// Run `f` on the IPv6 (`Family::Inet6`) connection `t` names, else on the
/// listener of its local end (Linux `tcp_diag_find_one_icsk`).
pub(crate) fn one6(
    net: &NetNamespace,
    t: &Tuple,
    dif: u32,
    f: &mut dyn FnMut(&InetDiagEntry<'_>) -> Result<(), KernelError>,
) -> Option<Result<(), KernelError>> {
    one_family(net, Family::Inet6, t, dif, f)
}
