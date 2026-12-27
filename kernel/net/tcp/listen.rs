//! TCP listener passive-open path, SYN cookies, Fast Open server accept, and
//! child socket creation (Linux `net/ipv4/tcp_ipv4.c`, `tcp_minisocks.c`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::net::IpAddr;
use crate::net::core::skb::SkBuff;
use crate::net::core::sock::Sock;
use crate::net::mib::*;
use crate::net::tcp::af_ops::TcpAfOps;
use crate::net::tcp::cb::{Open, SegIn, TcpCb, flags};
use crate::net::tcp::output::Tuple;
use crate::net::tcp::req::{ReqState, Request};
use crate::net::tcp::reqsk::{Ireq, Parent};
use crate::net::uapi::Family;

use super::*;

/// What a listener's requests and children take from it, read once for
/// a SYN: its options and buffer limits (`TcpSock::child_caps`)
pub(super) struct ListenCfg {
    pub opts: cb::Opts,
    pub caps: (u32, u32, u8),
}

impl TcpSock {
    pub(super) fn acceptq_full(&self) -> bool {
        self.queue.lock().as_ref().is_some_and(|q| q.full())
    }

    /// Listening: an accept queue exists (taken under the owner by
    /// close and disconnect before their children are stopped, Linux
    /// TCP_CLOSE set before inet_csk_listen_stop)
    pub(super) fn listening(&self) -> bool {
        self.queue.lock().is_some()
    }

    /// Linux tcp_listendrop: a connection request was dropped
    pub(super) fn listen_drop(&self) {
        self.sk.net.mib.net.inc(LINUX_MIB_LISTENDROPS);
    }

    /// The accept queue was full (Linux LISTENOVERFLOWS, then
    /// tcp_listendrop)
    pub(super) fn listen_overflow(&self) {
        self.sk.net.mib.net.inc(LINUX_MIB_LISTENOVERFLOWS);
        self.listen_drop();
    }

    /// A segment for this listener (Linux tcp_v4_rcv's / tcp_v6_rcv's
    /// TCP_LISTEN case): handled with no socket lock, as Linux; a socket that
    /// left LISTEN meanwhile takes the locked path
    pub(super) fn listen_rcv(
        &self,
        mut skb: Box<SkBuff>,
        t: Tuple,
        af_ops: &'static dyn TcpAfOps,
        dev: Option<&Arc<crate::net::core::device::NetDevice>>,
    ) {
        if self.state() != TcpState::Listen {
            return self.rcv(skb, t, dev);
        }
        // Linux tcp_v4_rcv runs tcp_filter() before its TCP_LISTEN case too.
        if !self.tcp_filter(&mut skb, dev) {
            return;
        }
        // The header, then the payload alone (Linux __skb_pull)
        let Some((s, doff)) = output::parse_skb(&skb) else {
            return;
        };
        let _ = skb.pull(doff);
        let isn = skb.tcp().tw_isn;
        self.conn_request(&s, skb, t, af_ops, monotonic_ms(), isn);
    }

    /// Effective output interface for a passive-open request/child on `t`
    /// received on `iif` (`SO_BINDTODEVICE`, else `iif` for link-local IPv6).
    pub(super) fn listen_oif(&self, t: &Tuple, iif: u32) -> u32 {
        let bif = self.oif();
        if bif != 0 {
            bif
        } else if matches!(t.raddr, IpAddr::V6(v6) if v6.needs_scope_id())
            || matches!(t.laddr, IpAddr::V6(v6) if v6.needs_scope_id())
        {
            iif
        } else {
            0
        }
    }

    /// A segment in LISTEN (Linux tcp_v4_do_rcv's TCP_LISTEN case,
    /// tcp_rcv_state_process, tcp_conn_request): an ACK may complete a
    /// SYN cookie (`cookie_check`), else is answered with RST; a SYN
    /// makes a request, answered with a SYN-ACK (`add_request`), or a
    /// cookie SYN-ACK when there are too many (`syn_flood_action`).
    /// Takes no lock of the listener but its queue's (the options and
    /// buffer sizes are read as published). `skb` holds the payload.
    /// `isn`: a TIME_WAIT takeover's ISN (Linux tcp_tw_isn), else 0; such
    /// a request is not limited by the SYN queue (Linux: "TW buckets are
    /// converted to open requests without limitations")
    pub(super) fn conn_request(
        &self,
        s: &SegIn,
        skb: Box<SkBuff>,
        t: Tuple,
        af_ops: &'static dyn TcpAfOps,
        now: u64,
        isn: Seq,
    ) {
        let skb = if s.has(flags::SYN) {
            skb
        } else {
            match self.cookie_check(s, skb, t, af_ops, now) {
                Some(skb) => skb,
                None => return,
            }
        };
        if s.has(flags::RST) {
            return;
        }
        if s.has(flags::ACK) {
            // A stray ACK (no request): RST (Linux tcp_rcv_state_process)
            if let Some(r) = output::reset_for(s) {
                af_ops.send_reset(&self.sk.net, &t, &r, &skb);
            }
            return;
        }
        // Only a plain SYN opens (Linux drops SYN+FIN in LISTEN)
        if !s.has(flags::SYN) || s.has(flags::FIN) {
            return;
        }
        let syncookies = self.sk.net.sysctl.tcp_syncookies.load(Ordering::Relaxed);
        let qlen = self.reqsk_len();
        let (reqq_full, acceptq_full) = {
            let q = self.queue.lock();
            let Some(q) = q.as_ref() else {
                return;
            };
            // Linux inet_csk_reqsk_queue_is_full, sk_acceptq_is_full
            (i64::from(qlen) > i64::from(q.backlog), q.full())
        };
        let mut want_cookie = false;
        if (syncookies == 2 || reqq_full) && isn == Seq::ZERO {
            want_cookie = self.syn_flood_action(syncookies);
            if !want_cookie {
                self.listen_drop();
                return;
            }
        }
        if acceptq_full {
            self.listen_overflow();
            return;
        }
        // Linux: "Without syncookies last quarter of backlog is filled
        // with destinations, proven to be alive" (tcp_peer_is_proven:
        // hk's metrics cache tracks Fast Open cookies only, so no peer
        // is proven)
        let max = self
            .sk
            .net
            .sysctl
            .tcp_max_syn_backlog
            .load(Ordering::Relaxed);
        if !want_cookie
            && isn == Seq::ZERO
            && syncookies == 0
            && max.wrapping_sub(qlen) < (max >> 2)
        {
            self.listen_drop();
            return;
        }
        let lc = ListenCfg {
            opts: *self.listen_opts.lock(),
            caps: self.child_caps(),
        };
        let rq = Ireq {
            t,
            af_ops,
            oif: self.listen_oif(&t, skb.tcp().iif),
            opt: af_ops.save_ip_opts(&self.sk.net, &skb),
        };
        if want_cookie {
            return self.cookie_synack(s, &rq, &lc, now);
        }
        let (tfo, alt, foc) = self.try_fastopen(s, &t, &lc.opts);
        // The child's SYN-ACK carries the primary key's cookie only
        // when a backup key matched; without a child the plain
        // request's carries it whatever key matched
        let child_foc = foc.filter(|_| alt);
        if tfo && self.fastopen_child(s, skb, &rq, &lc, child_foc, now) {
            return;
        }
        let Some(mut o) = af_ops.open_params(&self.sk.net, &t, rq.oif) else {
            self.listen_drop();
            return;
        };
        // Linux tcp_conn_request: af_ops->init_seq only without tcp_tw_isn
        if isn != Seq::ZERO {
            o.iss = isn;
        }
        let r = Request::new(s, &o, &cfg(&self.sk.net), &limits(&lc.opts, lc.caps));
        if self.add_request(r, rq, foc, now).is_err() {
            self.listen_drop();
        }
    }

    /// Linux tcp_try_fastopen: with TFO_SERVER_ENABLE, a SYN with data
    /// or a Fast Open option, and room in the listener's Fast Open
    /// queue: a cookie request gets a cookie for the SYN-ACK
    /// (TCPFastOpenCookieReqd); a valid cookie (or none needed,
    /// TFO_SERVER_COOKIE_NOT_REQD) makes a Fast Open child (true); an
    /// invalid one TCPFastOpenPassiveFail and the valid cookie. Returns
    /// that, whether a backup key matched (TCPFastOpenPassiveAltKey),
    /// and the primary key's cookie (Linux valid_foc), which the
    /// SYN-ACK carries unless a child made with the primary key answers
    pub(super) fn try_fastopen(
        &self,
        s: &SegIn,
        t: &Tuple,
        opts: &cb::Opts,
    ) -> (bool, bool, Option<cb::Foc>) {
        let net = &self.sk.net;
        if s.foc.is_some_and(|f| f.len == 0) {
            net.mib.net.inc(LINUX_MIB_TCPFASTOPENCOOKIEREQD);
        }
        let tfo = net.sysctl.tcp_fastopen.load(Ordering::Relaxed);
        let syn_data = s.data_len() != 0;
        if tfo & TFO_SERVER_ENABLE == 0 || !(syn_data || s.foc.is_some()) || !self.fastopen_room() {
            return (false, false, None);
        }
        // tcp_fastopen_no_cookie (hk has no RTAX_FASTOPEN_NO_COOKIE
        // route metric)
        if tfo & TFO_SERVER_COOKIE_NOT_REQD != 0 || opts.tfo_no_cookie {
            return (true, false, None);
        }
        let Some(f) = s.foc else {
            return (false, false, None);
        };
        // The listener's keys, else its namespace's (tcp_fastopen_get_ctx).
        // Bind `sk_ctx` before `.or_else(...)` so `self.fastopen_ctx` drops
        // before locking `net.tcp.fastopen_ctx`.
        let sk_ctx = *self.fastopen_ctx.lock();
        let ctx = sk_ctx.or_else(|| net.tcp.fastopen_ctx());
        let valid = ctx.map(|c| cb::Foc {
            exp: f.exp,
            ..fastopen::cookie(&c.key[0], t)
        });
        if f.len == 0 {
            return (false, false, valid);
        }
        match ctx.map_or(0, |c| c.check(t, &f)) {
            1 => (true, false, valid),
            2 => {
                net.mib.net.inc(LINUX_MIB_TCPFASTOPENPASSIVEALTKEY);
                (true, true, valid)
            }
            _ => {
                net.mib.net.inc(LINUX_MIB_TCPFASTOPENPASSIVEFAIL);
                (false, false, valid)
            }
        }
    }

    /// Linux tcp_fastopen_queue_check: TCP_FASTOPEN set and fewer Fast
    /// Open children than it allows (else TCPFastOpenListenOverflow)
    pub(super) fn fastopen_room(&self) -> bool {
        let max = self.live.fastopen.get();
        if max == 0 {
            return false;
        }
        let now = monotonic_ms();
        let full = self.queue.lock().as_mut().is_none_or(|q| {
            if q.tfo_qlen < max {
                return false;
            }
            // The oldest reset child's 60 s are over: its slot goes
            if q.tfo_rst.front().is_some_and(|&at| at <= now) {
                q.tfo_rst.pop_front();
                q.tfo_qlen -= 1;
                return false;
            }
            true
        });
        if full {
            self.sk.net.mib.net.inc(LINUX_MIB_TCPFASTOPENLISTENOVERFLOW);
        }
        !full
    }

    /// Make the Fast Open child of the SYN `s` (its payload `skb`) and
    /// queue it to be accepted at once (Linux tcp_fastopen_create_child:
    /// tcp_v4_syn_recv_sock hashes it and inherits the port; then
    /// tcp_conn_request sends its SYN-ACK, acknowledging the data,
    /// inet_csk_reqsk_queue_add queues it and the listener is woken).
    /// False if it could not be made (TCPFastOpenPassiveFail: a plain
    /// request follows)
    pub(super) fn fastopen_child(
        &self,
        s: &SegIn,
        skb: Box<SkBuff>,
        rq: &Ireq,
        lc: &ListenCfg,
        foc: Option<cb::Foc>,
        now: u64,
    ) -> bool {
        let Ireq {
            t,
            af_ops,
            oif,
            opt: syn_opt,
        } = *rq;
        let net = &self.sk.net;
        let fail = || {
            net.mib.net.inc(LINUX_MIB_TCPFASTOPENPASSIVEFAIL);
            false
        };
        let Some(o) = af_ops.open_params(net, &t, oif) else {
            return fail();
        };
        let Some((c, eh)) = self.new_child(&t, af_ops, oif) else {
            return fail();
        };
        if let Some(ip_opt) = syn_opt {
            c.inet.set_options(Some(ip_opt));
        }
        let mut b = c.lock.bh_lock();
        // The child's buffers read as its own (sync_caps): what its
        // creation tunes is stored from them (put_caps)
        let Some(g) = c.bh_get(&mut b) else {
            return fail();
        };
        let mut out = Out::default();
        self.init_child_cb(&mut g.cb, lc.opts, lc.caps);
        g.cb.ext_hdr_len = syn_opt.map_or(0, |ip_opt| u32::from(ip_opt.m.optlen));
        // A backup key's cookie: the SYN-ACK carries the primary's
        g.cb.fastopen_open(s, skb, o, foc, now, &mut out);
        if !net.tcp.hash(t, &eh) {
            return fail();
        }
        g.tuple = Some(t);
        g.eh = Some(eh);
        if !net.tcp.inherit(&c, t.lport) {
            c.forget(g);
            return fail();
        }
        g.bound = true;
        let queued = match self.queue.lock().as_mut() {
            Some(q) => {
                q.tfo_qlen += 1;
                q.ready.push_back(c.clone());
                // Under `queue` (Linux sk_acceptq_added)
                self.ack_backlog
                    .store(q.ready.len() as u32, Ordering::Relaxed);
                true
            }
            None => false,
        };
        if !queued {
            c.forget(g);
            return fail();
        }
        g.tfo_parent = Some(self.me.clone());
        net.mib.net.inc(LINUX_MIB_TCPFASTOPENPASSIVE);
        table::tcp_inuse(&c, true);
        let _ = c.apply(g, &mut out);
        // Linux tcp_conn_request: sk->sk_data_ready(listener)
        self.sk.data_ready();
        true
    }

    /// The buffer limits a child inherits: receive, send, SO_RCVBUF set
    pub(super) fn child_caps(&self) -> (u32, u32, u8) {
        (self.sk.rcvbuf(), self.sk.sndbuf(), self.userlocks())
    }

    /// Linux tcp_syn_flood_action: the SYN queue is full (or
    /// tcp_syncookies is 2); true if a cookie answers. The first time,
    /// a warning (not with tcp_syncookies 2; net_info_ratelimited)
    pub(super) fn syn_flood_action(&self, syncookies: u8) -> bool {
        let want = syncookies != 0;
        let (mib, msg) = if want {
            (LINUX_MIB_TCPREQQFULLDOCOOKIES, "Sending cookies")
        } else {
            (LINUX_MIB_TCPREQQFULLDROP, "Dropping request")
        };
        self.sk.net.mib.net.inc(mib);
        if syncookies != 2
            && !self.synflood_warned.swap(true, Ordering::Relaxed)
            && crate::net::net_ratelimit()
        {
            let a = self.addr();
            crate::printkln!(
                "TCP: Possible SYN flooding on port {}:{}. {}.",
                a.rcv_saddr,
                a.sport,
                msg
            );
        }
        want
    }

    /// Answer the SYN `s` with a cookie SYN-ACK, keeping nothing (Linux
    /// tcp_conn_request with want_cookie: cookie_init_sequence, counting
    /// SyncookiesSent and noting the overflow, then tcp_v4_send_synack
    /// with TCP_SYNACK_COOKIE)
    pub(super) fn cookie_synack(&self, s: &SegIn, rq: &Ireq, lc: &ListenCfg, now: u64) {
        let Ireq {
            t,
            af_ops,
            oif,
            opt: syn_opt,
        } = *rq;
        let (opts, caps) = (&lc.opts, lc.caps);
        let net = &self.sk.net;
        let c = cfg(net);
        let (r, mss) = syncookies::request(s, &c, opts.user_mss);
        syncookies::synq_overflow(&self.synq_overflow_ts, now);
        net.mib.net.inc(LINUX_MIB_SYNCOOKIESSENT);
        let (isn, _) = af_ops.cookie_init_seq(&t, s.seq, mss, now);
        let Some(o) = af_ops.open_params(net, &t, oif) else {
            self.listen_drop();
            return;
        };
        let o = Open { iss: isn, ..o };
        let req = Request::with(s, r, mss, &o, &c, &limits(opts, caps), None);
        let ts = syncookies::init_timestamp(&r, now).wrapping_add(req.ts_off);
        let h = req.synack(ts, None);
        let _ = af_ops.send_synack(self, &t, &h, syn_opt, oif);
    }

    /// An ACK to the listener may complete a SYN cookie (Linux
    /// tcp_v4_cookie_check -> cookie_v4_check, cookie_tcp_check): with
    /// tcp_syncookies, after a recent SYN queue overflow, a valid cookie
    /// whose timestamp names only enabled options makes the child
    /// (`open_child`). Handed back when the listener answers the
    /// segment itself (no cookie, or one naming options turned off:
    /// RST); consumed when a child was made
    /// or the accept queue is full (dropped)
    pub(super) fn cookie_check(
        &self,
        s: &SegIn,
        skb: Box<SkBuff>,
        t: Tuple,
        af_ops: &'static dyn TcpAfOps,
        now: u64,
    ) -> Option<Box<SkBuff>> {
        let net = &self.sk.net;
        let on = net.sysctl.tcp_syncookies.load(Ordering::Relaxed) != 0;
        if !on || !s.has(flags::ACK) || s.has(flags::RST) {
            return Some(skb);
        }
        if syncookies::synq_no_recent_overflow(&self.synq_overflow_ts, now) {
            return Some(skb);
        }
        let mss = af_ops.cookie_check(&t, s.seq, s.ack, now);
        if mss == 0 {
            net.mib.net.inc(LINUX_MIB_SYNCOOKIESFAILED);
            return Some(skb);
        }
        net.mib.net.inc(LINUX_MIB_SYNCOOKIESRECV);
        let c = cfg(net);
        // tcp_parse_options: a timestamp only with tcp_timestamps; its
        // echo less our offset (secure_tcp_ts_off: 0 unless the sysctl
        // is 1)
        let mut ts = s.ts.filter(|_| c.ts != 0);
        let mut tsoff = 0;
        if let Some((v, e)) = ts
            && e != 0
        {
            tsoff = if c.ts == 1 { af_ops.init_ts_off(&t) } else { 0 };
            ts = Some((v, e.wrapping_sub(tsoff)));
        }
        // Options turned off since: the listener answers (Linux
        // cookie_tcp_check fails, cookie_v4_check returns the listener,
        // whose tcp_rcv_state_process resets the ACK)
        let Some(r) = syncookies::timestamp_decode(ts, &c) else {
            return Some(skb);
        };
        // cookie_tcp_reqsk_alloc, cookie_v4_check: the SYN came a
        // sequence number before the ACK, whose TSval becomes ts_recent
        let oif = self.listen_oif(&t, skb.tcp().iif);
        let Some(o) = af_ops.route_open(net, &t, oif) else {
            self.listen_drop();
            return None;
        };
        let o = Open {
            iss: s.ack - 1,
            ts_off: tsoff,
            ..o
        };
        let syn = SegIn {
            seq: s.seq - 1,
            ..*s
        };
        let opts = *self.listen_opts.lock();
        let lim = limits(&opts, self.child_caps());
        let req = Request::with(&syn, r, mss, &o, &c, &lim, Some(u32::from(mss)));
        // Linux tcp_get_cookie_sock. A tuple already in ehash drops it
        // silently (inet_ehash_nolisten's found_dup_sk)
        let p = Parent {
            r: &req,
            st: &ReqState::default(),
            rq: Ireq {
                t,
                af_ops,
                oif,
                opt: af_ops.save_ip_opts(net, &skb),
            },
            req: None,
        };
        let _ = self.open_child(&p, s, 0, skb, now);
        None
    }

    /// A child for `t` and its ehash entry, allocated GFP_ATOMIC before
    /// any lock is taken (Linux inet_reqsk_alloc, sk_clone_lock), the
    /// listener's IP options and the tuple's addresses set; out of
    /// memory the segment is dropped (tcp_listendrop)
    pub(super) fn new_child(
        &self,
        t: &Tuple,
        af_ops: &'static dyn TcpAfOps,
        oif: u32,
    ) -> Option<(Arc<TcpSock>, Arc<table::Eh>)> {
        let Ok(c) = with_gfp(Gfp::ATOMIC, || {
            let inet6 = self.inet6.as_ref().map(|i6| {
                let n = crate::net::inet6::af_inet6::Inet6::new(&self.sk.net);
                n.clone_opts(i6);
                n
            });
            TcpSock::new_in(Sock::clone_from(&self.sk), self.sk_family, inet6, af_ops)
        }) else {
            self.listen_drop();
            return None;
        };
        c.inet.clone_opts(&self.inet);
        let (laddr, raddr) = if self.sk_family == Family::Inet6 {
            (
                IpAddr::V6(t.laddr.to_v6_mapped()),
                IpAddr::V6(t.raddr.to_v6_mapped()),
            )
        } else {
            (t.laddr, t.raddr)
        };
        let lscope = if matches!(laddr, IpAddr::V6(v6) if v6.needs_scope_id()) {
            oif
        } else {
            0
        };
        let rscope = if matches!(raddr, IpAddr::V6(v6) if v6.needs_scope_id()) {
            oif
        } else {
            0
        };
        let snap = {
            let mut a = c.addr.lock();
            a.rcv_saddr = laddr;
            a.saddr = laddr;
            a.sport = t.lport;
            a.lscope = lscope;
            a.daddr = raddr;
            a.dport = t.rport;
            a.rscope = rscope;
            *a
        };
        c.sync_inet_addr(&snap);
        let Ok(eh) = table::Eh::new(&self.sk.net, Ent::Sk(c.clone()), Gfp::ATOMIC) else {
            self.listen_drop();
            return None;
        };
        // A full socket from now on (Linux sk_clone_lock)
        c.sk.inuse_start();
        Some((c, eh))
    }

    /// Configure a freshly created child's closed control block in place with
    /// the listener's options `opts` and buffer limits `caps`, avoiding a
    /// stack-allocated `TcpCb` on the NAPI RX path.
    pub(super) fn init_child_cb(&self, cb: &mut TcpCb, opts: cb::Opts, caps: (u32, u32, u8)) {
        // TCP_SYNCNT of a listener bounds its SYN-ACK retries (Linux
        // reqsk_timer_handler)
        if opts.syncnt != 0 {
            cb.cfg.synack_retries = opts.syncnt;
        }
        cb.opts = opts;
        cb.unaccepted = true;
        // Linux tcp_ca_openreq_child: the namespace's default unless the
        // listener chose one (icsk_ca_setsockopt)
        if !cb.opts.ca_set {
            cb.opts.ca = self.sk.net.sysctl.tcp_ca.load(Ordering::Relaxed) as usize;
        }
        cb.assign_cc(cb.opts.ca);
        (cb.rcvbuf, cb.sndbuf, cb.userlocks) = caps;
    }

    /// A new child its listener did not take leaves the tables
    /// unanswered (nobody waits on it: no wakeup)
    pub(super) fn forget(&self, g: &mut Inner) {
        g.cb.set_closed(&mut Out::default());
        let mut gone = Out {
            done: true,
            ..Out::default()
        };
        self.post(g, &mut gone);
    }

    /// Queue the child `c` to be accepted, under its lock (Linux
    /// inet_csk_reqsk_queue_add); false when not listening. A request
    /// made before the listener closed and listened again is queued
    /// too, as in Linux (it still names its listener)
    pub(super) fn accept_add(&self, c: &Arc<TcpSock>) -> bool {
        let mut q = self.queue.lock();
        let Some(q) = q.as_mut() else {
            return false;
        };
        q.ready.push_back(c.clone());
        // Under `queue` (Linux sk_acceptq_added)
        self.ack_backlog
            .store(q.ready.len() as u32, Ordering::Relaxed);
        true
    }

    /// TCP_SYNCNT or the sysctl
    pub(super) fn syncnt(&self, o: &cb::Opts) -> u32 {
        match o.syncnt {
            0 => u32::from(self.sk.net.sysctl.tcp_syn_retries.load(Ordering::Relaxed)),
            v => v,
        }
    }
}
