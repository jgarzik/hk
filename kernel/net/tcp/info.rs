//! TCP_INFO (Linux tcp_get_info, uapi struct tcp_info) and
//! /proc/net/tcp (Linux tcp4_seq_show)
//!
//! `struct tcp_info` is laid out field by field in its uapi order (280
//! bytes, the current Linux size; getsockopt truncates to the caller's
//! length like Linux). Fields hk has no counterpart for (delivery rate,
//! ECN) are 0, tcpi_max_pacing_rate ~0 (no SO_MAX_PACING_RATE). cwnd,
//! ssthresh and delivered are packets, as Linux keeps them.

use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::Ordering;

use super::cb::{Live, RTO_INIT, RTO_MAX, TcpCb, TcpState, Tmr};
use crate::fs::filesystems::proc::seq::{self, SeqBuf};
use crate::net::uapi::Family;
use crate::time::monotonic_ms;

/// tcpi_options bits
const OPT_TIMESTAMPS: u8 = 1;
const OPT_SACK: u8 = 2;
const OPT_WSCALE: u8 = 4;
use super::cong::INFINITE_SSTHRESH;
/// sizeof(struct tcp_info)
pub const INFO_LEN: usize = 280;

/// Linux secs_to_retrans with TCP_TIMEOUT_INIT and TCP_RTO_MAX (s)
pub fn secs_to_retrans(secs: i32) -> u8 {
    let (init, max) = ((RTO_INIT / 1000) as i32, (RTO_MAX / 1000) as i32);
    if secs <= 0 {
        return 0;
    }
    let (mut res, mut timeout, mut period) = (1u8, init, init);
    while secs > period && res < 255 {
        res += 1;
        timeout = (timeout * 2).min(max);
        period += timeout;
    }
    res
}

/// Linux retrans_to_secs
pub fn retrans_to_secs(retrans: u8) -> u32 {
    let (init, max) = ((RTO_INIT / 1000) as u32, (RTO_MAX / 1000) as u32);
    if retrans == 0 {
        return 0;
    }
    let (mut timeout, mut period) = (init, init);
    for _ in 1..retrans {
        timeout = (timeout * 2).min(max);
        period += timeout;
    }
    period
}

/// Little helper writing native-endian fields in order
struct Buf(Vec<u8>);

impl Buf {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_ne_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_ne_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_ne_bytes());
    }
    fn ms_ago(&mut self, now: u64, t: u64) {
        self.u32(now.saturating_sub(t).min(u64::from(u32::MAX)) as u32);
    }
}

/// `struct tcp_info` of `cb` at `now`
pub fn tcp_info(cb: &TcpCb, now: u64) -> Vec<u8> {
    let mut b = Buf(Vec::with_capacity(INFO_LEN));
    let mss = cb.live.mss.get();
    let st = &cb.stats;
    let synced = cb.state.synced();
    b.u8(cb.state.linux());
    b.u8(cb.ca_state as u8);
    // tcpi_retransmits, tcpi_probes, tcpi_backoff
    b.u8(cb.live.retransmits.get().min(255) as u8);
    b.u8(cb.live.probes.get().min(255) as u8);
    b.u8(cb.live.backoff.get().min(255) as u8);
    let mut opt = 0;
    if cb.ts_ok {
        opt |= OPT_TIMESTAMPS;
    }
    if cb.sack_ok != 0 {
        opt |= OPT_SACK;
    }
    if cb.wscale_ok {
        opt |= OPT_WSCALE;
    }
    b.u8(opt);
    b.u8((cb.snd_wscale & 15) | (cb.rcv_wscale << 4));
    b.u8(0);
    b.u32((cb.rto_cur() * 1000) as u32);
    b.u32((cb.live.ato.get() * 1000) as u32);
    b.u32(mss);
    b.u32(cb.dack.rcv_mss);
    // tcpi_unacked, sacked, lost, retrans, fackets (0, as Linux reports it)
    b.u32(cb.packets_out);
    b.u32(cb.sacked_out);
    b.u32(cb.lost_out);
    b.u32(cb.retrans_out);
    b.u32(0);
    // tcpi_last_data_sent, last_ack_sent (0), last_data_recv,
    // last_ack_recv
    b.ms_ago(now, cb.lsndtime);
    b.u32(0);
    b.ms_ago(now, st.last_data_recv);
    b.ms_ago(now, cb.rcv_tstamp);
    // tcpi_pmtu, rcv_ssthresh, rtt, rttvar
    b.u32(cb.path_mss + cb.hdr_len());
    b.u32(cb.rcv_ssthresh());
    let (srtt, var) = cb.rtt();
    b.u32(srtt);
    b.u32(var);
    b.u32(cb.cong.snd_ssthresh().min(INFINITE_SSTHRESH));
    b.u32(cb.cong.snd_cwnd());
    b.u32(cb.adv_mss);
    b.u32(cb.reordering);
    b.u32(cb.rcv_rtt.rtt_us >> 3);
    b.u32(cb.rcvq_space.space);
    b.u32(st.total_retrans);
    // tcpi_pacing_rate, max_pacing_rate
    b.u64(cb.pacing_rate);
    b.u64(u64::MAX);
    b.u64(st.bytes_acked);
    b.u64(st.bytes_received);
    b.u32(st.segs_out);
    b.u32(st.segs_in);
    b.u32(cb.unsent() as u32);
    // tcpi_min_rtt (Linux tcp_min_rtt)
    b.u32(cb.rtt_min.get());
    b.u32(st.data_segs_in);
    b.u32(st.data_segs_out);
    // tcpi_delivery_rate, busy_time, rwnd_limited, sndbuf_limited
    b.u64(0);
    for _ in 0..3 {
        b.u64(0);
    }
    // tcpi_delivered, delivered_ce
    b.u32(cb.delivered);
    b.u32(0);
    b.u64(st.bytes_sent);
    b.u64(st.bytes_retrans);
    b.u32(cb.dsack_dups);
    b.u32(cb.reord_seen);
    // tcpi_rcv_ooopack
    b.u32(0);
    b.u32(if synced { cb.snd_wnd } else { 0 });
    b.u32(if synced { cb.rcv_wnd() } else { 0 });
    // tcpi_rehash, total_rto, total_rto_recoveries, total_rto_time
    b.u32(0);
    b.u16(st.rto_count.min(u32::from(u16::MAX)) as u16);
    b.u16(0);
    b.u32(0);
    // tcpi_received_ce, AccECN counters, ecn bits
    for _ in 0..8 {
        b.u32(0);
    }
    debug_assert_eq!(b.0.len(), INFO_LEN);
    b.0
}

/// Address as the raw network-order word (Linux prints __be32 with %08X)
fn raw(a: crate::net::inet::ipv4::Ipv4Addr) -> u32 {
    u32::from_ne_bytes(a.to_be_bytes())
}

use crate::time::ms_to_clock_t as ticks;

/// One line, built on the stack (no allocation under the RCU guard)
/// and padded like Linux seq_pad (TMPSZ - 1 = 149 columns)
struct Line {
    b: [u8; 192],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { b: [0; 192], n: 0 }
    }

    /// Write it to `m`, padded
    fn put(&self, m: &mut SeqBuf) {
        let t = core::str::from_utf8(&self.b[..self.n]).unwrap_or("");
        let _ = writeln!(m, "{:<149}", t);
    }
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.n + s.len();
        if end > self.b.len() {
            return Err(core::fmt::Error);
        }
        self.b[self.n..end].copy_from_slice(s.as_bytes());
        self.n = end;
        Ok(())
    }
}

/// What /proc/net/tcp shows of a connection beyond its addresses (Linux
/// get_tcp4_sock's reads), loaded with no lock
#[derive(Clone, Copy, Default)]
pub(super) struct ProcView {
    /// Linux timer_active: 1 retransmit, 4 zero-window probe, 2
    /// keepalive / FIN_WAIT2 timer; and its deadline (ms)
    pub tr: u8,
    pub when: u64,
    /// Linux icsk_retransmits (the retrnsmt column)
    pub retransmits: u32,
    pub probes: u32,
    pub rto: u64,
    pub ato: u64,
    /// quick << 1 | pingpong
    pub qp: u32,
    pub cwnd: u32,
    /// ssthresh in packets (-1: infinite), or a listener's fastopen
    pub last: i64,
}

impl ProcView {
    /// A connection's fields in `l` as they are now, its state `state`
    /// (each field read once, racily: Linux get_tcp4_sock)
    pub fn of(l: &Live, state: TcpState) -> Self {
        let (tr, when) = match (l.tmr.get(), l.keep_at.get().or(l.wait_at.get())) {
            (Some((Tmr::Rtx | Tmr::Reo | Tmr::LossProbe, t)), _) => (1, t),
            (Some((Tmr::Probe, t)), _) => (4, t),
            (None, Some(t)) => (2, t),
            _ => (0, 0),
        };
        let ss = l.ssthresh.get();
        let last = if state == TcpState::Listen {
            i64::from(l.fastopen.get())
        } else if ss >= INFINITE_SSTHRESH {
            -1
        } else {
            i64::from(ss)
        };
        Self {
            tr,
            when,
            retransmits: l.retransmits.get(),
            probes: l.probes.get(),
            rto: l.rto_cur(),
            ato: l.ato.get(),
            qp: (l.quick.get() << 1) | u32::from(l.pingpong.get()),
            cwnd: l.cwnd.get(),
            last,
        }
    }
}

/// A listener or connection line, read with no socket lock (Linux
/// get_tcp4_sock): the state and queue sizes from `Snap`, the rest from
/// the control block's `Live` fields; never waiting for an owner
fn sock_line(m: &mut SeqBuf, i: usize, s: &super::TcpSock, now: u64) {
    let a = s.addr();
    let ino = s.sk.ino.load(Ordering::Relaxed);
    let uid = s.sk.cred.euid;
    let state = s.state();
    let v = ProcView::of(&s.live, state);
    let sndq = s.snap.sndq.load(Ordering::Acquire);
    let rxq = if state == TcpState::Listen {
        s.ack_backlog.load(Ordering::Relaxed) as usize
    } else {
        s.snap.rcvq.load(Ordering::Acquire)
    };
    let when = if v.tr == 0 {
        0
    } else {
        v.when.saturating_sub(now)
    };
    let mut l = Line::new();
    let _ = write!(
        l,
        "{:4}: {:08X}:{:04X} {:08X}:{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x} {} {} {} {} {}",
        i,
        raw(a.rcv_saddr.as_v4().unwrap_or_default()),
        a.sport,
        raw(a.daddr.as_v4().unwrap_or_default()),
        a.dport,
        state.linux(),
        sndq,
        rxq,
        v.tr,
        ticks(when),
        v.retransmits,
        uid,
        v.probes,
        ino,
        1,
        0,
        ticks(v.rto),
        ticks(v.ato),
        v.qp,
        v.cwnd,
        v.last
    );
    l.put(m);
}

/// A TIME_WAIT line (Linux get_timewait4_sock)
fn tw_line(i: usize, tw: &super::timewait::TimeWait, now: u64) -> Line {
    let t = &tw.tuple;
    let (laddr, raddr) = t.v4_addrs().unwrap_or_default();
    let mut l = Line::new();
    let _ = write!(
        l,
        "{:4}: {:08X}:{:04X} {:08X}:{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x}",
        i,
        raw(laddr),
        t.lport,
        raw(raddr),
        t.rport,
        tw.substate().linux(),
        0,
        0,
        3,
        ticks(tw.left(now)),
        0,
        0,
        0,
        0,
        3,
        0
    );
    l
}

/// A request's line (Linux get_openreq4)
fn req_line(i: usize, r: &super::reqsk::ReqSock) -> Line {
    let (t, p) = (&r.tuple, r.pending());
    let (laddr, raddr) = t.v4_addrs().unwrap_or_default();
    let mut l = Line::new();
    let _ = write!(
        l,
        "{:4}: {:08X}:{:04X} {:08X}:{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:x}",
        i,
        raw(laddr),
        t.lport,
        raw(raddr),
        t.rport,
        TcpState::SynReceived.linux(),
        0,
        0,
        1,
        ticks(p.left),
        p.num_timeout,
        r.owner_euid(),
        0,
        0,
        0,
        0
    );
    l
}

/// `/proc/net/tcp` of `net`: IPv4 (`Family::Inet`) listeners, then
/// connections, requests and TIME_WAIT entries (the hash walk); a line
/// takes no socket lock (`sock_line`), a request's its leaf
pub fn proc_net_tcp(net: &crate::net::NetNamespace) -> Vec<u8> {
    seq::generate(|m| {
        let mut l = Line::new();
        let _ = l.write_str(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
        );
        l.put(m);
        let now = monotonic_ms();
        let i = core::cell::Cell::new(0);
        let next = || {
            let n = i.get();
            i.set(n + 1);
            n
        };
        let g = crate::sync::rcu::read_lock();
        let m = core::cell::RefCell::new(m);
        net.tcp.walk_rcu(
            &g,
            |s| {
                if s.sk_family == Family::Inet {
                    sock_line(&mut m.borrow_mut(), next(), s, now);
                }
            },
            |s| {
                if s.sk_family == Family::Inet {
                    sock_line(&mut m.borrow_mut(), next(), s, now);
                }
            },
            |t| {
                if t.sk_family == Family::Inet {
                    tw_line(next(), t, now).put(&mut m.borrow_mut());
                }
            },
            |r| {
                if r.sk_family() == Family::Inet {
                    req_line(next(), r).put(&mut m.borrow_mut());
                }
            },
        );
    })
}

/// One IPv6 line, built on the stack (no allocation under the RCU guard).
struct Line6 {
    b: [u8; 256],
    n: usize,
}

impl Line6 {
    fn new() -> Self {
        Self { b: [0; 256], n: 0 }
    }

    fn put(&self, m: &mut SeqBuf) {
        let t = core::str::from_utf8(&self.b[..self.n]).unwrap_or("");
        let _ = writeln!(m, "{t}");
    }
}

impl Write for Line6 {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.n + s.len();
        if end > self.b.len() {
            return Err(core::fmt::Error);
        }
        self.b[self.n..end].copy_from_slice(s.as_bytes());
        self.n = end;
        Ok(())
    }
}

/// Format an IPv6 address into `Line6` in Linux `/proc/net/tcp6` order:
/// 4 host-order `u32` words printed as `%08X` (Linux `get_tcp6_sock`).
fn write_v6_proc(l: &mut Line6, a: crate::net::Ipv6Addr) {
    for chunk in a.octets().as_chunks::<4>().0 {
        let w = u32::from_ne_bytes(*chunk);
        let _ = write!(l, "{w:08X}");
    }
}

/// A `/proc/net/tcp6` listener or connection line, read with no socket lock
/// (Linux `get_tcp6_sock`).
fn sock_line6(m: &mut SeqBuf, i: usize, s: &super::TcpSock, now: u64) {
    let a = s.addr();
    let ino = s.sk.ino.load(Ordering::Relaxed);
    let uid = s.sk.cred.euid;
    let state = s.state();
    let v = ProcView::of(&s.live, state);
    let sndq = s.snap.sndq.load(Ordering::Acquire);
    let rxq = if state == TcpState::Listen {
        s.ack_backlog.load(Ordering::Relaxed) as usize
    } else {
        s.snap.rcvq.load(Ordering::Acquire)
    };
    let when = if v.tr == 0 {
        0
    } else {
        v.when.saturating_sub(now)
    };
    let mut l = Line6::new();
    let _ = write!(l, "{i:4}: ");
    write_v6_proc(&mut l, a.rcv_saddr.to_v6_mapped());
    let _ = write!(l, ":{:04X} ", a.sport);
    write_v6_proc(&mut l, a.daddr.to_v6_mapped());
    let _ = write!(
        l,
        ":{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x} {} {} {} {} {}",
        a.dport,
        state.linux(),
        sndq,
        rxq,
        v.tr,
        ticks(when),
        v.retransmits,
        uid,
        v.probes,
        ino,
        1,
        0,
        ticks(v.rto),
        ticks(v.ato),
        v.qp,
        v.cwnd,
        v.last
    );
    l.put(m);
}

/// A `/proc/net/tcp6` TIME_WAIT line (Linux `get_timewait6_sock`).
fn tw_line6(i: usize, tw: &super::timewait::TimeWait, now: u64) -> Line6 {
    let t = &tw.tuple;
    let mut l = Line6::new();
    let _ = write!(l, "{i:4}: ");
    write_v6_proc(&mut l, t.laddr.to_v6_mapped());
    let _ = write!(l, ":{:04X} ", t.lport);
    write_v6_proc(&mut l, t.raddr.to_v6_mapped());
    let _ = write!(
        l,
        ":{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x}",
        t.rport,
        tw.substate().linux(),
        0,
        0,
        3,
        ticks(tw.left(now)),
        0,
        0,
        0,
        0,
        3,
        0
    );
    l
}

/// A `/proc/net/tcp6` request line (Linux `get_openreq6`).
fn req_line6(i: usize, r: &super::reqsk::ReqSock) -> Line6 {
    let (t, p) = (&r.tuple, r.pending());
    let mut l = Line6::new();
    let _ = write!(l, "{i:4}: ");
    write_v6_proc(&mut l, t.laddr.to_v6_mapped());
    let _ = write!(l, ":{:04X} ", t.lport);
    write_v6_proc(&mut l, t.raddr.to_v6_mapped());
    let _ = write!(
        l,
        ":{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:x}",
        t.rport,
        TcpState::SynReceived.linux(),
        0,
        0,
        1,
        ticks(p.left),
        p.num_timeout,
        r.owner_euid(),
        0,
        0,
        0,
        0
    );
    l
}

/// `/proc/net/tcp6` of `net`: IPv6 (`Family::Inet6`) listeners, then
/// connections, requests, and TIME_WAIT entries (Linux `tcp6_seq_show`).
pub fn proc_net_tcp6(net: &crate::net::NetNamespace) -> Vec<u8> {
    seq::generate(|m| {
        let mut l = Line6::new();
        let _ = l.write_str(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
        );
        l.put(m);
        let now = monotonic_ms();
        let i = core::cell::Cell::new(0);
        let next = || {
            let n = i.get();
            i.set(n + 1);
            n
        };
        let g = crate::sync::rcu::read_lock();
        let m = core::cell::RefCell::new(m);
        net.tcp.walk_rcu(
            &g,
            |s| {
                if s.sk_family == Family::Inet6 {
                    sock_line6(&mut m.borrow_mut(), next(), s, now);
                }
            },
            |s| {
                if s.sk_family == Family::Inet6 {
                    sock_line6(&mut m.borrow_mut(), next(), s, now);
                }
            },
            |t| {
                if t.sk_family == Family::Inet6 {
                    tw_line6(next(), t, now).put(&mut m.borrow_mut());
                }
            },
            |r| {
                if r.sk_family() == Family::Inet6 {
                    req_line6(next(), r).put(&mut m.borrow_mut());
                }
            },
        );
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defer_accept_rounding() {
        assert_eq!(secs_to_retrans(0), 0);
        assert_eq!(secs_to_retrans(1), 1);
        assert_eq!(secs_to_retrans(5), 3);
        assert_eq!(retrans_to_secs(3), 7);
        assert_eq!(retrans_to_secs(secs_to_retrans(30)), 31);
        assert_eq!(secs_to_retrans(i32::MAX), 255);
    }

    #[test]
    fn info_layout() {
        let cb = TcpCb::new(
            super::super::cb::Cfg::default(),
            Default::default(),
            Default::default(),
        );
        let b = tcp_info(&cb, 0);
        assert_eq!(b.len(), INFO_LEN);
        assert_eq!(b[0], TcpState::Closed.linux());
    }

    /// tcpi_delivered is tp->delivered, a packet count (offset 192)
    #[test]
    fn info_delivered_packets() {
        let mut cb = TcpCb::new(
            super::super::cb::Cfg::default(),
            Default::default(),
            Default::default(),
        );
        cb.delivered = 7;
        cb.stats.bytes_acked = 100_000;
        let b = tcp_info(&cb, 0);
        assert_eq!(u32::from_ne_bytes(b[192..196].try_into().unwrap()), 7);
    }
}
