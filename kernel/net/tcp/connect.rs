//! TCP active connect, Fast Open client send, route/PMTU handling, disconnect,
//! and linger (Linux `net/ipv4/tcp_ipv4.c`, `net/ipv4/tcp.c`).

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::net::core::dev;
use crate::net::inet::ipv4::{self, Ipv4Addr};
use crate::net::inet::route;
use crate::net::msg::{MSG_DONTWAIT, SendMsg};
use crate::net::socket::AF_UNSPEC;
use crate::net::tcp::cb::{Open, Out, TcpCb};
use crate::net::tcp::output::Tuple;
use crate::net::uapi::RouteType;
use crate::sync::waitqueue::Relock;
use crate::task::current::current;
use crate::util::error::KernelError;

use super::*;

impl TcpSock {
    /// The route of the connection's segments from `saddr`:`sport` to
    /// `daddr`:`dport` (Linux inet_sk_init_flowi4's flow: through its
    /// source route, with its mark, owner, TOS and device)
    pub(super) fn route(
        &self,
        (saddr, sport): (Ipv4Addr, u16),
        (daddr, dport): (Ipv4Addr, u16),
    ) -> Result<route::Rtable, KernelError> {
        let opt = ipv4::TxOpt::of(self.inet.options(), daddr);
        let hop = ipv4::TxOpt::first_hop(&opt, daddr);
        let mut k = self.sk.out_key(IPPROTO_TCP, sport, dport);
        k.tos = self.inet.tos() & 0xfc;
        k.anysrc = self.inet.anysrc();
        route::output_key(&self.sk.net, hop, saddr, self.oif(), &k)
    }

    /// The path takes only `mtu` bytes: teach the route, and if the
    /// route's path MTU is now less than the segments were sized for,
    /// resend them smaller (Linux tcp_v4_mtu_reduced,
    /// inet_csk_update_pmtu)
    pub(super) fn mtu_reduced(&self, g: &mut Inner, mtu: u32, now: u64, out: &mut Out) {
        if matches!(g.cb.state, TcpState::Listen | TcpState::Closed) {
            return;
        }
        let a = self.inet.get();
        let rt = || self.route((a.saddr, a.sport), (a.daddr, a.dport));
        let Ok(old) = rt() else {
            return;
        };
        route::update_pmtu(&self.sk.net, &old, mtu);
        let Ok(new) = rt() else {
            return;
        };
        let disc = self.inet.pmtudisc();
        // "Something is about to be wrong": a smaller path than the
        // route believes, and no fragments (Linux ip_dont_fragment)
        let df = disc == pmtu::DO || (disc == pmtu::WANT && !new.mtu_locked);
        if mtu < new.mtu && df {
            g.cb.soft_err = Some(KernelError::MessageTooLong);
        }
        if disc != pmtu::DONT {
            g.cb.pmtu(new.mtu, now, out);
        }
    }

    /// Begin a connection to `daddr:dport`, the socket locked (Linux
    /// tcp_v4_connect: route, local address and port, ISN, SYN_SENT;
    /// the SYN follows from `connect_syn` or a Fast Open sendmsg)
    pub(super) fn start_connect(
        &self,
        g: &mut Inner,
        daddr: Ipv4Addr,
        dport: u16,
    ) -> Result<(), KernelError> {
        let me = self.arc();
        {
            if g.cb.state != TcpState::Closed {
                return Err(KernelError::AlreadyConnected);
            }
            let a = self.inet.get();
            let ip_opt = self.inet.options();
            let srr = ip_opt.as_ref().is_some_and(|o| o.m.srr != 0);
            if srr && daddr.is_unspecified() {
                return Err(KernelError::InvalidArgument);
            }
            let rt = self
                .route((a.saddr, a.sport), (daddr, dport))
                .inspect_err(|e| self.sk.net.mib.route_err(e))?;
            if matches!(rt.rtype, RouteType::Broadcast | RouteType::Multicast) {
                return Err(KernelError::NetworkUnreachable);
            }
            // Linux tcp_v4_connect: without a source route, adopt the
            // routed destination (rewrites 0.0.0.0 -> 127.0.0.1 so ehash
            // matches incoming SYN-ACK/RST segments).
            let daddr = if srr { daddr } else { rt.daddr };
            let saddr = if a.saddr.is_unspecified() {
                rt.saddr
            } else {
                a.saddr
            };
            let want = Tuple {
                laddr: saddr,
                lport: a.sport,
                raddr: daddr,
                rport: dport,
            };
            let range = self.sk.net.port_range.get();
            // Pre-allocate both `Eh` and `Box<TcpCb>` before touching
            // the hash/bind tables or mutating `self.inet.addr` so OOM
            // leaves socket state untouched.
            let eh = table::Eh::new(&self.sk.net, Ent::Sk(me.clone()), Gfp::KERNEL)?;
            let cb_slot = crate::util::kalloc::try_box_uninit::<TcpCb>()?;
            let (t, reuse) = self.sk.net.tcp.connect(&me, &eh, want, range)?;
            g.tuple = Some(t);
            g.eh = Some(eh);
            if a.sport == 0 {
                g.bound = true;
            }
            {
                let mut ad = self.inet.addr.lock();
                ad.saddr = saddr;
                if ad.rcv_saddr.is_unspecified() {
                    ad.rcv_saddr = saddr;
                }
                ad.sport = t.lport;
                ad.daddr = daddr;
                ad.dport = dport;
            }
            g.ss = Ss::Connecting;
            self.sk.clear_shutdown();
            // A new connection starts with no pending error (Linux
            // tcp_connect_init)
            self.sk.store_err(0);
            let mut c = cfg(&self.sk.net);
            c.syn_retries = self.syncnt(&g.cb.opts);
            let net = Arc::clone(&self.sk.net.tcp_net);
            let mut cb = TcpCb::write_box(cb_slot, c, Arc::clone(&self.live), net);
            cb.mib = Some(Arc::clone(&self.sk.net.mib));
            cb.opts = g.cb.opts;
            cb.ext_hdr_len = ip_opt.map_or(0, |o| u32::from(o.m.optlen));
            (cb.rcvbuf, cb.sndbuf, cb.userlocks) = (g.cb.rcvbuf, g.cb.sndbuf, g.cb.userlocks);
            // Writers may wait across a disconnect by another thread
            cb.write_pending = g.cb.write_pending;
            g.cb = cb;
            let o = Open {
                iss: isn(&t),
                ts_off: ts_off(&t),
                mss: rt.mtu.saturating_sub(cb::HDRS),
                gso: gso_max(&rt.dev),
            };
            g.cb.connect_init(o, now_ms());
            if let Some(r) = reuse {
                g.cb.tw_reuse(&r);
            }
            Ok(())
        }
    }

    /// The rest of Linux tcp_v4_connect once SYN_SENT: TCP_FASTOPEN_CONNECT
    /// with a usable cookie defers the SYN to the first write
    /// (tcp_fastopen_defer_connect: true), without one the SYN asks for a
    /// cookie; else the plain SYN (tcp_connect)
    pub(super) fn connect_syn(&self, g: &mut Inner, out: &mut Out) -> bool {
        let mut fo = None;
        if g.cb.opts.tfo_connect && !g.fastopen_req {
            let f = self.fastopen_cookie_check(g);
            if f.ok {
                g.cb.handshake.set_deferred();
                return true;
            }
            fo = Some(f);
        }
        // The SYN is allocated with sk_allocation (Linux tcp_connect)
        out.gfp = Gfp::KERNEL;
        g.cb.connect_send(fo, now_ms(), out);
        out.gfp = Gfp::ATOMIC;
        false
    }

    /// Linux tcp_fastopen_cookie_check: the destination's cached cookie
    /// and MSS (tcp_fastopen_cache_get); none while active Fast Open is
    /// paused; usable without one in no-cookie mode (TFO_CLIENT_NO_COOKIE,
    /// TCP_FASTOPEN_NO_COOKIE), else only with one
    pub(super) fn fastopen_cookie_check(&self, g: &mut Inner) -> cb::FoReq {
        let net = &self.sk.net;
        let now = now_ms();
        let a = self.inet.get();
        let (mss, cookie) = metrics::cache_get(metrics::Key::of(net), a.saddr, a.daddr, now);
        let (pause, check) = fastopen::active_should_disable(net, now);
        if check {
            g.cb.handshake.arm_blackhole_check();
        }
        if pause {
            return cb::FoReq {
                ok: false,
                cookie: None,
                mss,
            };
        }
        let tfo = net.sysctl.tcp_fastopen.load(Ordering::Relaxed);
        if tfo & TFO_CLIENT_NO_COOKIE != 0 || g.cb.opts.tfo_no_cookie {
            return cb::FoReq {
                ok: true,
                cookie: None,
                mss,
            };
        }
        cb::FoReq {
            ok: cookie.len > 0,
            cookie: Some(cookie),
            mss,
        }
    }

    /// Linux tcp_fastopen_cache_set for this connection's addresses
    pub(super) fn fastopen_cache_set(&self, f: &cb::FoCache) {
        let a = self.inet.get();
        let net = &self.sk.net;
        let k = metrics::Key::of(net);
        metrics::cache_set(
            k,
            a.saddr,
            a.daddr,
            f.mss,
            f.cookie,
            f.syn_lost,
            f.try_exp,
            now_ms(),
        );
    }

    /// Linux tcp_fastopen_active_disable_ofo_check, as the connection
    /// ends: no data received and only a FIN out of order pauses active
    /// Fast Open; data received on a checked connection not over
    /// loopback ends the pauses
    pub(super) fn fastopen_ofo_check(&self, g: &Inner) {
        let c = &g.cb;
        if !c.handshake.syn_fastopen() {
            return;
        }
        let net = &self.sk.net;
        if c.stats.data_segs_in == 0 {
            if c.ooo_fin_only() {
                fastopen::active_disable(net, now_ms());
            }
        } else if c.handshake.blackhole_check()
            && net.tcp.tfo_disable_times.load(Ordering::Relaxed) != 0
        {
            let a = self.inet.get();
            let lo = route::output(net, a.daddr, a.saddr, self.oif())
                .is_ok_and(|rt| rt.dev.is_loopback());
            if !lo {
                net.tcp.tfo_disable_times.store(0, Ordering::Relaxed);
            }
        }
    }

    /// Linux tcp_sendmsg_fastopen: with TFO_CLIENT_ENABLE, connect
    /// carrying the first bytes of `m` in the SYN (or send the SYN a
    /// TCP_FASTOPEN_CONNECT connect deferred), then wait for the
    /// connection unless non-blocking (__inet_stream_connect, whose
    /// SS_CONNECTING is EINPROGRESS here). Returns the bytes the SYN took
    /// and the connect's result
    pub(super) fn sendmsg_fastopen(
        &self,
        g: &mut Guard<'_>,
        m: &mut SendMsg<'_>,
        flags: i32,
    ) -> (usize, Result<(), KernelError>) {
        let tfo = self.sk.net.sysctl.tcp_fastopen.load(Ordering::Relaxed);
        let unspec = m
            .addr
            .as_deref()
            .is_some_and(|a| af_inet::sa_family(a).is_ok_and(|f| f == AF_UNSPEC));
        if tfo & TFO_CLIENT_ENABLE == 0 || unspec {
            return (0, Err(KernelError::OperationNotSupported));
        }
        if g.fastopen_req {
            return (0, Err(KernelError::AlreadyInProgress));
        }
        g.fastopen_req = true;
        let mut out = self.out();
        let mut copied = 0;
        let r = if g.cb.handshake.is_deferred() {
            copied = self.syn_data(g, &mut out, m);
            Err(KernelError::InProgress)
        } else {
            match g.ss {
                Ss::Unconnected if g.cb.state == TcpState::Closed => {
                    let r = m
                        .addr
                        .as_deref()
                        .map_or(Err(KernelError::InvalidArgument), |a| {
                            af_inet::sin_parse(a, false)
                        });
                    match r.and_then(|(d, p)| self.start_connect(g, d, p)) {
                        Ok(()) => {
                            copied = self.syn_data(g, &mut out, m);
                            Err(KernelError::InProgress)
                        }
                        Err(e) => Err(e),
                    }
                }
                Ss::Connecting => Err(KernelError::InProgress),
                Ss::Disconnecting => Err(KernelError::InvalidArgument),
                _ => Err(KernelError::AlreadyConnected),
            }
        };
        self.finish(g, &mut out);
        let r = match r {
            Err(KernelError::InProgress) => {
                self.connect_end(g, KernelError::InProgress, flags & MSG_DONTWAIT != 0)
            }
            r => r,
        };
        g.fastopen_req = false;
        g.cb.handshake.clear_deferred();
        (copied, r)
    }

    /// Linux tcp_connect with a Fast Open request: the data the SYN can
    /// carry copied from `m` (only with a usable cookie,
    /// tcp_send_syn_data), then the SYN
    pub(super) fn syn_data(&self, g: &mut Inner, out: &mut Out, m: &mut SendMsg<'_>) -> usize {
        let f = self.fastopen_cookie_check(g);
        let mut copied = 0;
        if f.ok {
            let space = g.cb.fastopen_prep(f.mss, m.data.len());
            let mut at = 0;
            let fill = |b: &mut [u8]| {
                let k = m.data.copy_at(at, b)?;
                at += k;
                Ok(k)
            };
            copied = current()
                .task_frag
                .with(|pf| g.cb.send_with(pf, space, fill))
                .unwrap_or(0);
        }
        out.gfp = Gfp::KERNEL;
        g.cb.connect_send(Some(f), now_ms(), out);
        out.gfp = Gfp::ATOMIC;
        copied
    }

    /// Linux __inet_stream_connect's switch on sock->state: the result,
    /// or with a handshake under way the errno for a caller that does
    /// not wait for its end
    pub(super) fn connect_start(
        &self,
        g: &mut Inner,
        out: &mut Out,
        a: &[u8],
    ) -> Result<KernelError, Result<(), KernelError>> {
        match g.ss {
            Ss::Disconnecting => Err(Err(KernelError::InvalidArgument)),
            Ss::Connected => Err(Err(KernelError::AlreadyConnected)),
            Ss::Connecting if g.cb.handshake.is_deferred() => {
                Err(Err(KernelError::AlreadyConnected))
            }
            Ss::Connecting => Ok(KernelError::AlreadyInProgress),
            Ss::Unconnected if g.cb.state != TcpState::Closed => {
                Err(Err(KernelError::AlreadyConnected))
            }
            Ss::Unconnected => {
                af_inet::sin_parse(a, false)
                    .and_then(|(daddr, dport)| self.start_connect(g, daddr, dport))
                    .map_err(Err)?;
                // Deferred: connected as far as the caller sees (Linux:
                // DEFER_CONNECT returns 0)
                if self.connect_syn(g, out) {
                    return Err(Ok(()));
                }
                Ok(KernelError::InProgress)
            }
        }
    }

    /// The rest of Linux __inet_stream_connect: wait for the handshake
    /// (inet_wait_for_connect), the socket released while asleep.
    /// `pending` if it is still under way without time left, and so is
    /// the connect after a signal: a later call takes it up again. A
    /// connection that failed leaves the socket disconnected, its error
    /// (or ECONNABORTED) returned.
    pub(super) fn connect_end(
        &self,
        g: &mut Guard<'_>,
        pending: KernelError,
        nonblock: bool,
    ) -> Result<(), KernelError> {
        let busy = |s: TcpState| matches!(s, TcpState::SynSent | TcpState::SynReceived);
        if busy(g.cb.state) {
            let timeo = self.sk.snd_timeo(nonblock);
            if timeo == 0 {
                // The socket is not released in between
                return Err(pending);
            }
            let dis = g.disconnects;
            // Linux's writebias: the rest of a Fast Open sendmsg's data
            // follows
            let bias = u32::from(g.fastopen_req);
            g.cb.write_pending += bias;
            let r = g.unlocked(|| {
                dev::netif_rx_flush_local();
                self.sk.wait(timeo, || !busy(self.state()))
            });
            g.cb.write_pending -= bias;
            match r {
                Err(KernelError::WouldBlock) => return Err(pending),
                Err(e) => return Err(e),
                Ok(_) => {}
            }
            if dis != g.disconnects {
                return Err(KernelError::BrokenPipe);
            }
        }
        if g.cb.state != TcpState::Closed {
            g.ss = Ss::Connected;
            return Ok(());
        }
        let e = self.sk.take_err().unwrap_or(KernelError::ConnectionAborted);
        let mut out = self.out();
        self.disconnect_locked(g, &mut out);
        self.finish(g, &mut out);
        self.reset_addrs();
        Err(e)
    }

    /// Readers can stop waiting: more than `more_than` normal readable bytes
    /// queued (excluding a non-inline OOB byte), or an end (read with no lock,
    /// Linux sk_wait_data)
    pub(super) fn rx_ready(&self, more_than: usize) -> bool {
        let mut rcvq = self.snap.rcvq.load(Ordering::Acquire);
        if !self.sk.flag(sf::OOBINLINE) && self.snap.urg_in_rcvq.load(Ordering::Acquire) {
            rcvq = rcvq.saturating_sub(1);
        }
        rcvq > more_than
            || self.sk.has_err()
            || self.sk.shutdown() & RCV_SHUTDOWN != 0
            || self.state() == TcpState::Closed
    }

    /// Writers can stop waiting (read with no lock, Linux
    /// sk_stream_wait_memory)
    pub(super) fn tx_ready(&self) -> bool {
        self.snap.writable.load(Ordering::Acquire)
            || self.sk.has_err()
            || !matches!(self.state(), TcpState::Established | TcpState::CloseWait)
            || self.sk.shutdown() & SEND_SHUTDOWN != 0
    }

    /// Take the listener's queues away (it stops listening): its ready
    /// count goes to 0 with them, under `queue`
    pub(super) fn take_queue(&self) -> Option<Accept> {
        let mut g = self.queue.lock();
        self.ack_backlog.store(0, Ordering::Relaxed);
        g.take()
    }

    /// The queues of a listener that stopped listening (Linux
    /// inet_csk_listen_stop): children not yet accepted are aborted, a
    /// RST to each peer (inet_child_forget -> tcp_disconnect); requests
    /// (children in SYN_RECEIVED) are left alone: each is dropped
    /// silently when its timer fires, or when a segment comes, which is
    /// then looked up again (Linux reqsk_timer_handler, tcp_v4_rcv)
    pub(super) fn listen_stop(&self, mut q: Accept) {
        while let Some(c) = q.ready.pop_front() {
            // Unaccepted, so never owned (Linux WARN_ON
            // sock_owned_by_user): its slock (bh_lock_sock(child))
            let mut b = c.lock.bh_lock();
            if let Some(g) = c.bh_get(&mut b) {
                let mut out = c.out();
                orphan(g);
                g.cb.disconnect(&mut out);
                c.finish(g, &mut out);
            }
        }
    }

    /// Linux tcp_disconnect (connect(AF_UNSPEC)): abort, stop listening,
    /// back to an unconnected socket keeping a bind()-fixed address/port
    pub(super) fn disconnect(&self) {
        self.step(|g, out| self.disconnect_locked(g, out));
        self.disconnect_done();
    }

    /// tcp_disconnect's part under the socket lock: stop listening (its
    /// unaccepted children aborted as the owner, Linux
    /// inet_csk_listen_stop under lock_sock), abort, clear the shutdown
    /// bits and the connect state, report the error (ECONNRESET for a
    /// connection; the report comes anyway)
    pub(super) fn disconnect_locked(&self, g: &mut Inner, out: &mut Out) {
        if g.cb.state == TcpState::Listen {
            self.sk.set_flag(sf::ACCEPTCONN, false);
            self.sk
                .net
                .tcp
                .listen_del(self.inet.get().sport, &self.arc());
            let q = self.take_queue();
            if let Some(q) = q {
                self.listen_stop(q);
            }
        }
        self.fastopen_ofo_check(g);
        g.cb.disconnect(out);
        out.shut = 0;
        self.sk.clear_shutdown();
        g.ss = Ss::Unconnected;
        g.disconnects = g.disconnects.wrapping_add(1);
        // Linux tcp_disconnect
        self.sk.set_peek_off(-1);
    }

    /// tcp_disconnect's rest, after the unlock: the listener's queue
    /// and the connection's addresses
    pub(super) fn disconnect_done(&self) {
        dev::netif_rx_flush_local();
        self.reset_addrs();
    }

    /// The peer gone, and the local address if bind() did not fix it
    /// (Linux tcp_disconnect: inet_dport, inet_bhash2_reset_saddr)
    pub(super) fn reset_addrs(&self) {
        let mut ad = self.inet.addr.lock();
        ad.daddr = Ipv4Addr::default();
        ad.dport = 0;
        if !ad.addr_lock {
            ad.saddr = Ipv4Addr::default();
            ad.rcv_saddr = Ipv4Addr::default();
        }
    }

    /// SO_LINGER's time in ns, if close() waits; an exiting task does
    /// not (Linux inet_release: no linger time under PF_EXITING)
    pub(super) fn linger_time(&self) -> Option<u64> {
        match self.sk.linger() {
            Some(s) if s != 0 && !crate::task::exit::current_exiting() => {
                Some(s.saturating_mul(1_000_000_000))
            }
            _ => None,
        }
    }

    /// Wait for the close handshake up to `ns` (Linux
    /// sk_stream_wait_close), the socket not an orphan yet
    pub(super) fn linger_wait(&self, ns: u64) {
        let _ = self.sk.wait(ns, || {
            !matches!(
                self.state(),
                TcpState::FinWait1 | TcpState::Closing | TcpState::LastAck
            )
        });
    }
}
