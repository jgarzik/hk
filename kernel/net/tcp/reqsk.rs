//! Request socks: a connection request of a listener waits in ehash as
//! one of these (Linux TCP_NEW_SYN_RECV: inet_reqsk_alloc,
//! inet_csk_reqsk_queue_hash_add, reqsk_timer_handler) until the ACK of
//! its SYN-ACK makes the child, which takes its place there
//!
//! A request holds its listener, and its ehash entry and pending timer
//! hold the request. It ends once, by whoever takes it out of ehash or
//! finds it ended (`end`): its ACK (`TcpSock::open_child`), a RST or SYN
//! in its window, an ICMP error, its timer, or any of them finding that
//! the listener stopped listening.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use super::af_ops::{SendErr, TcpAfOps};
use super::cb::{Foc, SegIn, Seq};
use super::output::{self, Tuple};
use super::req::{ReqState, Request, Verdict, max_retries};
use super::table::{Eh, Ent};
use super::timer::now_ms;
use super::{MAX_SYNCNT, TcpSock};
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::device::NetDevice;
use crate::net::inet::icmp::{IcmpErr, code, icmp_type};
use crate::net::inet::ipv4::{IpParams, TxOpt};
use crate::net::inet::options::IpOptions;
use crate::net::inet6::icmpv6::{self, Icmp6Err};
use crate::net::mib::*;
use crate::net::netlink::sock_diag::InetDiagEntry;
use crate::net::skb::SkBuff;
use crate::net::uapi::Family;
use crate::sync::Spinlock;
use crate::time::timer::ArcTimer;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc_gfp;

/// Linux struct request_sock
pub struct ReqSock {
    /// Linux rsk_listener
    listener: Arc<TcpSock>,
    pub tuple: Tuple,
    /// Network-layer operations for this request (Linux `rsk_ops` / child `icsk_af_ops`).
    af_ops: &'static dyn TcpAfOps,
    /// Output interface index (`SO_BINDTODEVICE` or incoming link-local interface).
    oif: u32,
    r: Request,
    /// The SYN's IP options, echoed (Linux ireq_opt)
    opt: Option<IpOptions>,
    st: Spinlock<State>,
    timer: ArcTimer<ReqSock>,
}

/// The changing part
#[derive(Default)]
struct State {
    s: ReqState,
    /// Out of ehash for good: no timer is armed any more
    ended: bool,
    /// When the timer fires, ms
    expires: u64,
}

impl ReqSock {
    /// Take its first step (Linux inet_csk_reqsk_queue_hash_add): into
    /// ehash, counted by the listener, its timer running, all before its
    /// timer or a segment can end it, as they wait for `st`. False if
    /// the tuple is taken
    fn start(self: &Arc<Self>, eh: &Arc<Eh>, now: u64) -> bool {
        let l = &self.listener;
        let mut st = self.st.lock();
        if !l.sk.net.tcp.hash(self.tuple, eh) {
            return false;
        }
        l.req_young.fetch_add(1, Ordering::Relaxed);
        l.req_qlen.fetch_add(1, Ordering::Relaxed);
        self.arm(&mut st, now);
        true
    }

    /// Run the timer for the next interval
    fn arm(self: &Arc<Self>, st: &mut State, now: u64) {
        st.expires = now + st.s.timeout();
        self.timer.reset(self, st.expires.saturating_mul(1_000_000));
    }

    /// It is out of ehash (Linux reqsk_queue_removed, its timer
    /// deleted); the first to say so counts it out
    fn end(&self) {
        let mut st = self.st.lock();
        if !core::mem::replace(&mut st.ended, true) {
            let l = &self.listener;
            if st.s.num_timeout == 0 {
                l.req_young.fetch_sub(1, Ordering::Relaxed);
            }
            l.req_qlen.fetch_sub(1, Ordering::Relaxed);
        }
        drop(st);
        self.timer.stop();
    }

    /// Linux inet_csk_reqsk_queue_drop: false if it was taken out of
    /// ehash before
    fn unlink(&self) -> bool {
        let was = self.listener.sk.net.tcp.unhash_req(self);
        self.end();
        was
    }

    /// Socket address family of the listener that owns this request.
    pub(super) fn sk_family(&self) -> Family {
        self.listener.sk_family
    }

    /// Our SYN-ACK (Linux tcp_v4_send_synack / tcp_v6_send_synack); `foc` with the first one
    fn send_synack(&self, foc: Option<Foc>) -> Result<(), SendErr> {
        let (l, t) = (&self.listener, &self.tuple);
        let us = crate::time::monotonic_ns() / 1000;
        let ts = self.st.lock().s.stamp(&self.r, us);
        let seg = self.r.synack(ts, foc);
        self.af_ops.send_synack(l, t, &seg, self.opt, self.oif)
    }

    /// Our SYN-ACK again (Linux tcp_rtx_synack)
    fn rtx_synack(&self) -> bool {
        if self.send_synack(None).is_err() {
            return false;
        }
        let mib = &self.listener.sk.net.mib;
        mib.tcp.inc(TCP_MIB_RETRANSSEGS);
        mib.net.inc(LINUX_MIB_TCPSYNRETRANS);
        self.st.lock().s.num_retrans += 1;
        true
    }

    /// The SYN came again: so does the SYN-ACK, the timer starting over
    /// if it still runs (Linux tcp_check_req: mod_timer_pending)
    fn syn_again(self: &Arc<Self>, now: u64) {
        if self.rtx_synack() {
            let mut st = self.st.lock();
            if !st.ended && self.timer.pending() {
                self.arm(&mut st, now);
            }
        }
    }

    /// Linux reqsk_timer_handler
    fn on_timer(self: Arc<Self>) {
        if !self.timeout(now_ms()) {
            self.unlink();
        }
    }

    /// The timer fired; false if the request is over
    fn timeout(self: &Arc<Self>, now: u64) -> bool {
        let l = &self.listener;
        if !l.listening() {
            return false;
        }
        let o = *l.listen_opts.lock();
        let max = l.synack_retries(&o);
        let st = self.st.lock();
        let (ended, (expire, resend)) = (st.ended, st.s.recalc(max, u32::from(o.defer_accept)));
        drop(st);
        if ended {
            return false;
        }
        // Linux tcp_syn_ack_timeout
        l.sk.net.mib.net.inc(LINUX_MIB_TCPTIMEOUTS);
        if expire {
            return false;
        }
        let sent = !resend || self.rtx_synack();
        let mut st = self.st.lock();
        if st.ended || !(sent || st.s.acked) {
            return false;
        }
        if st.s.num_timeout == 0 {
            l.req_young.fetch_sub(1, Ordering::Relaxed);
        }
        st.s.num_timeout += 1;
        self.arm(&mut st, now);
        true
    }

    /// A segment for it (Linux tcp_v4_rcv's TCP_NEW_SYN_RECV case,
    /// tcp_check_req). Handed back to be looked up again when the
    /// listener stopped listening or another CPU took the request
    pub(super) fn rcv(
        self: &Arc<Self>,
        mut skb: Box<SkBuff>,
        dev: Option<&Arc<NetDevice>>,
    ) -> Option<Box<SkBuff>> {
        let l = &self.listener;
        if !l.listening() {
            self.unlink();
            return Some(skb);
        }
        if !l.tcp_filter(&mut skb, dev) {
            return None;
        }
        let (s, doff) = output::parse_skb(&skb)?;
        let now = now_ms();
        let defer = u32::from(l.listen_opts.lock().defer_accept);
        let mib = &l.sk.net.mib;
        let v = {
            let mut st = self.st.lock();
            let mut inc = |m| mib.net.inc(m);
            self.r.check(&mut st.s, &s, defer, now, &mut inc)
        };
        match v {
            Verdict::Listener => l.listen_rcv(skb, self.tuple, self.af_ops, dev),
            Verdict::Drop => {}
            Verdict::SynAck => self.syn_again(now),
            Verdict::Ack => self.send_ack(&skb, now),
            Verdict::Challenge => {
                if l.sk.net.tcp_net.challenge_ok(now) {
                    mib.net.inc(LINUX_MIB_TCPCHALLENGEACK);
                    self.send_ack(&skb, now);
                }
            }
            Verdict::Reset => {
                mib.tcp.inc(TCP_MIB_ATTEMPTFAILS);
                if !self.unlink() {
                    return Some(skb);
                }
                mib.net.inc(LINUX_MIB_EMBRYONICRSTS);
                if let Some(r) = output::reset_for(&s) {
                    self.af_ops.send_reset(&l.sk.net, &self.tuple, &r, &skb);
                }
            }
            Verdict::Child => return self.accept(&s, doff, skb, now),
        }
        None
    }

    /// Its ACK `s` made it a connection (Linux tcp_check_req past its
    /// checks: syn_recv_sock, inet_csk_complete_hashdance)
    fn accept(
        self: &Arc<Self>,
        s: &SegIn,
        doff: usize,
        skb: Box<SkBuff>,
        now: u64,
    ) -> Option<Box<SkBuff>> {
        let st = self.st.lock().s;
        let p = Parent {
            r: &self.r,
            st: &st,
            opt: self.opt,
            req: Some(self),
        };
        match self
            .listener
            .open_child(&p, self.tuple, self.af_ops, self.oif, s, doff, skb, now)
        {
            Opened::Yes => {}
            Opened::No => {
                // Linux listen_overflow: the request stays, its SYN-ACK
                // is resent
                self.st.lock().s.acked = true;
            }
            Opened::Taken(skb) => return Some(skb),
        }
        None
    }

    /// The child is in its place in ehash
    pub(super) fn replaced(&self) {
        self.end();
    }

    /// Linux tcp_v4_reqsk_send_ack / tcp_v6_reqsk_send_ack, answering `skb`
    fn send_ack(&self, skb: &SkBuff, now: u64) {
        self.af_ops
            .send_req_ack(&self.listener, &self.tuple, &self.r.ack(now), skb);
    }

    /// An ICMP error `e` quoting `seq` (Linux tcp_req_err): one about
    /// our SYN-ACK ends the request silently, as "there is no good way
    /// to pass the error to the newly created socket"
    pub(super) fn err(&self, e: &IcmpErr<'_>, seq: Seq) {
        let l = &self.listener;
        if seq != self.r.snt_isn {
            l.sk.net.mib.net.inc(LINUX_MIB_OUTOFWINDOWICMPS);
            return;
        }
        let unreach = e.ty == icmp_type::DEST_UNREACH && e.code != code::FRAG_NEEDED;
        if unreach || matches!(e.ty, icmp_type::PARAMETERPROB | icmp_type::TIME_EXCEEDED) {
            self.unlink();
            l.listen_drop();
        }
    }

    /// An ICMPv6 error `e` quoting `seq` (Linux `tcp_v6_err` -> `tcp_req_err`).
    pub(super) fn err6(&self, e: &Icmp6Err, seq: Seq) {
        let l = &self.listener;
        if seq != self.r.snt_isn {
            l.sk.net.mib.net.inc(LINUX_MIB_OUTOFWINDOWICMPS);
            return;
        }
        if matches!(
            e.ty,
            icmpv6::ty::DEST_UNREACH | icmpv6::ty::TIME_EXCEED | icmpv6::ty::PARAMPROB
        ) {
            self.unlink();
            l.listen_drop();
        }
    }

    /// As inet_diag shows it (Linux inet_req_diag_fill)
    pub(super) fn diag_entry(&self) -> InetDiagEntry<'static> {
        let (t, p) = (&self.tuple, self.pending());
        let (saddr, daddr) = match self.sk_family() {
            Family::Inet6 => (
                crate::net::uapi::IpAddr::V6(t.laddr.to_v6_mapped()),
                crate::net::uapi::IpAddr::V6(t.raddr.to_v6_mapped()),
            ),
            Family::Inet | Family::Unspec => {
                let (s, d) = t.v4_addrs().unwrap_or_default();
                (
                    crate::net::uapi::IpAddr::V4(s),
                    crate::net::uapi::IpAddr::V4(d),
                )
            }
        };
        InetDiagEntry {
            state: super::TcpState::SynReceived.linux(),
            timer: 1,
            retrans: p.num_retrans.min(255) as u8,
            sport: t.lport,
            dport: t.rport,
            saddr,
            daddr,
            bound_if: self.listener.oif(),
            mark: self.listener.sk.mark.load(Ordering::Relaxed),
            expires: p.left.min(u64::from(u32::MAX)) as u32,
            ..InetDiagEntry::default()
        }
    }

    /// What /proc/net/tcp and inet_diag show of its timer
    pub(super) fn pending(&self) -> Waiting {
        let st = self.st.lock();
        Waiting {
            num_timeout: st.s.num_timeout,
            num_retrans: st.s.num_retrans,
            left: st.expires.saturating_sub(now_ms()),
        }
    }

    /// Its listener's owner
    pub(super) fn owner_euid(&self) -> u32 {
        self.listener.sk.cred.euid.raw()
    }
}

/// A request's timer as shown to user space
pub(super) struct Waiting {
    pub num_timeout: u32,
    pub num_retrans: u32,
    /// ms until it fires
    pub left: u64,
}

/// What a child is made from: a request, hashed (`req`) or rebuilt from
/// a SYN cookie
pub(super) struct Parent<'a> {
    pub r: &'a Request,
    pub st: &'a ReqState,
    pub opt: Option<IpOptions>,
    pub req: Option<&'a ReqSock>,
}

/// What became of a request's ACK
pub(super) enum Opened {
    /// A child took it
    Yes,
    /// Dropped: no room or memory for a child
    No,
    /// Another CPU took the request: the segment, untouched
    Taken(Box<SkBuff>),
}

impl TcpSock {
    /// How our IPv4 SYN-ACKs go out to `t`: as the listener's (Linux
    /// inet_csk_route_req, ip_build_and_send_pkt), with the request's IP
    /// options `opt`
    pub(super) fn req_params(&self, opt: Option<IpOptions>, t: &Tuple) -> IpParams {
        let k = self.sk.out_key(0, 0, 0);
        let raddr = t.canonical().v4_addrs().map(|(_, r)| r).unwrap_or_default();
        IpParams {
            opt: TxOpt::of(opt, raddr),
            mark: k.mark,
            uid: k.uid,
            ..self.inet.params()
        }
    }

    /// Requests waiting for their ACK (Linux reqsk_queue_len)
    pub(super) fn reqsk_len(&self) -> i32 {
        self.req_qlen.load(Ordering::Relaxed)
    }

    /// The SYN-ACK retransmissions a request may have now: TCP_SYNCNT or
    /// the sysctl, less while old requests clog the queue
    fn synack_retries(&self, o: &super::cb::Opts) -> u32 {
        let max = match o.syncnt {
            0 => u32::from(
                self.sk
                    .net
                    .sysctl
                    .tcp_synack_retries
                    .load(Ordering::Relaxed),
            ),
            n => n,
        };
        let young = self.req_young.load(Ordering::Relaxed);
        let backlog = self.max_backlog();
        max_retries(max.min(MAX_SYNCNT as u32), self.reqsk_len(), young, backlog)
    }

    /// Keep `r`, the request of a SYN for `t`, and answer it with a
    /// SYN-ACK (Linux tcp_conn_request's end). Nothing happens if a
    /// racing SYN's request has the tuple; out of memory the SYN is
    /// dropped. Allocated GFP_ATOMIC, no lock held
    #[allow(clippy::too_many_arguments)]
    pub(super) fn add_request(
        &self,
        r: Request,
        t: Tuple,
        af_ops: &'static dyn TcpAfOps,
        oif: u32,
        opt: Option<IpOptions>,
        foc: Option<Foc>,
        now: u64,
    ) -> Result<(), KernelError> {
        let req = try_arc_gfp(
            ReqSock {
                listener: self.arc(),
                tuple: t.canonical(),
                af_ops,
                oif,
                r,
                opt,
                st: Spinlock::new(State::default()),
                timer: ArcTimer::new(ReqSock::on_timer),
            },
            Gfp::ATOMIC,
        )?;
        let eh = Eh::new(&self.sk.net, Ent::Req(req.clone()), Gfp::ATOMIC)?;
        if req.start(&eh, now) {
            // A lost SYN-ACK is resent by the timer
            let _ = req.send_synack(foc);
        }
        Ok(())
    }

    /// Make the child of `p` for its ACK `s` on `t`, the payload at
    /// `doff` of `skb`, and have it process that (Linux
    /// tcp_v4_syn_recv_sock, inet_csk_reqsk_queue_add,
    /// tcp_child_process): under the child's `slock`, new and never
    /// owned, it inherits the port, takes the request's place in ehash
    /// and is queued to be accepted
    #[allow(clippy::too_many_arguments)]
    pub(super) fn open_child(
        &self,
        p: &Parent<'_>,
        t: Tuple,
        af_ops: &'static dyn TcpAfOps,
        oif: u32,
        s: &SegIn,
        doff: usize,
        mut skb: Box<SkBuff>,
        now: u64,
    ) -> Opened {
        if self.acceptq_full() {
            self.listen_overflow();
            return Opened::No;
        }
        let Some(o) = af_ops.route_open(&self.sk.net, &t, oif) else {
            self.listen_drop();
            return Opened::No;
        };
        let Some((c, eh)) = self.new_child(&t, af_ops, oif) else {
            return Opened::No;
        };
        c.inet.set_options(p.opt);
        let mut b = c.lock.bh_lock();
        // The child's buffers read as its own (sync_caps): what its
        // creation tunes is stored from them (put_caps)
        let Some(g) = c.bh_get(&mut b) else {
            return Opened::No;
        };
        self.init_child_cb(&mut g.cb, *self.listen_opts.lock(), self.child_caps());
        g.cb.ext_hdr_len = p.opt.map_or(0, |o| u32::from(o.m.optlen));
        g.cb.child_open(p.r, p.st, o, s, now);
        if !self.sk.net.tcp.inherit(&c, t.lport) {
            self.listen_drop();
            c.forget(g);
            return Opened::No;
        }
        g.bound = true;
        if !self.sk.net.tcp.hash_child(t, &eh, p.req, &c) {
            // Linux inet_ehash_nolisten: the child goes; with no
            // request the tuple is another connection's
            c.forget(g);
            return match p.req {
                Some(_) => Opened::Taken(skb),
                None => Opened::No,
            };
        }
        g.tuple = Some(t);
        g.eh = Some(eh);
        if let Some(req) = p.req {
            req.replaced();
        }
        let mut out = c.out();
        if !self.accept_add(&c) {
            // Not listening any more (Linux inet_child_forget:
            // tcp_disconnect resets from SYN_RECV)
            super::orphan(g);
            g.cb.disconnect(&mut out);
            c.finish(g, &mut out);
            return Opened::Yes;
        }
        let _ = skb.pull(doff);
        g.cb.input(s, skb, now, &mut out);
        c.finish(g, &mut out);
        if c.state() != super::TcpState::SynReceived {
            self.sk.data_ready();
        }
        Opened::Yes
    }
}
