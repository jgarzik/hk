//! TCP `recvmsg`, `sendmsg`, `ProtoOps`, `SkbSock`, and socket options
//! (Linux `net/ipv4/tcp.c`).

use crate::util::string::until_nul;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::Ordering;

use crate::io::poll::{
    POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI, POLLRDHUP, POLLRDNORM, POLLWRBAND, POLLWRNORM,
};
use crate::net::IpAddr;
use crate::net::core::dev;
use crate::net::core::sock_reuseport;
use crate::net::inet::af_inet;
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet6::af_inet6::{self, IPV6_ADDRFORM, IPV6_MTU, IPV6_V6ONLY};
use crate::net::inet6::ipv6::Ipv6Addr;
use crate::net::msg::{
    MSG_DONTWAIT, MSG_ERRQUEUE, MSG_FASTOPEN, MSG_MORE, MSG_OOB, MSG_PEEK, MSG_TRUNC, MSG_WAITALL,
    RecvMsg, SendMsg,
};
use crate::net::sock::{
    RCV_SHUTDOWN, SEND_SHUTDOWN, SHUTDOWN_MASK, SO_ERROR, SO_KEEPALIVE, SO_RCVLOWAT, SOL_SOCKET,
    Sock,
};
use crate::net::socket::{
    AF_UNSPEC, OptIn, OptOut, ProtoOps, SIOCATMARK, SIOCINQ, SIOCOUTQ, shut_bits,
};
use crate::net::tcp::cb::Out;
use crate::net::uapi::{Family, RouteType, SOL_TCP as PROTO_TCP};
use crate::sync::waitqueue::Relock;
use crate::task::current::current;
use crate::util::error::KernelError;
use crate::util::list::OwnedList;

use super::*;

/// Linux tcp_recvmsg
pub(super) fn tcp_recvmsg(
    s: &TcpSock,
    m: &mut RecvMsg<'_>,
    flags: i32,
) -> Result<usize, KernelError> {
    if flags & MSG_ERRQUEUE != 0 {
        return s.af_ops().recv_error(s, m);
    }
    let mut g = s.lock_sock();
    let r = recvmsg_locked(s, &mut g, m, flags);
    drop(g);
    dev::netif_rx_flush_local();
    r
}

/// Hand up to `want` readable bytes past `skip` (MSG_PEEK: the peek
/// offset and what was peeked already) to user memory at `copied`
/// (MSG_TRUNC: count or drop them), applying what consuming them sends
/// (window updates); SO_PEEK_OFF moves past what was peeked, back over
/// what was taken (Linux tcp_recvmsg_locked: sk_peek_offset_fwd/bwd)
pub(super) fn recv_some(
    s: &TcpSock,
    g: &mut Guard<'_>,
    m: &mut RecvMsg<'_>,
    copied: usize,
    skip: usize,
    flags: i32,
) -> Result<(usize, bool, usize), KernelError> {
    let peek = flags & MSG_PEEK != 0;
    let oobinline = s.sk.flag(sf::OOBINLINE);
    let want = m.data.len() - copied;
    let mut out = s.owner_out();
    let rd = cb::Read {
        skip,
        max: want,
        take: !peek,
        oobinline,
        copied,
    };
    let r = if flags & MSG_TRUNC != 0 {
        g.cb.recv_with_urg(rd, |d| Ok(d.len()), &mut out)
    } else {
        let mut at = copied;
        g.cb.recv_with_urg(
            rd,
            |d| {
                let n = m.data.put(at, d)?;
                at += n;
                Ok(n)
            },
            &mut out,
        )
    };
    s.finish(g, &mut out);
    if let Ok((n, _, _)) = r {
        let n = n.min(i32::MAX as usize) as i32;
        if peek {
            s.sk.peek_offset_fwd(n);
        } else {
            s.sk.peek_offset_bwd(n);
        }
    }
    r
}

/// Linux tcp_recvmsg_locked: copy straight from the receive queue to user
/// memory as the owner; wait for data with the socket released
/// (sk_wait_data); the end conditions are tested owned, with everything
/// that arrived before them processed. Supports MSG_OOB and SO_OOBINLINE.
pub(super) fn recvmsg_locked(
    s: &TcpSock,
    g: &mut Guard<'_>,
    m: &mut RecvMsg<'_>,
    flags: i32,
) -> Result<usize, KernelError> {
    if g.cb.state == TcpState::Listen {
        return Err(KernelError::NotConnected);
    }
    if flags & MSG_OOB != 0 {
        let oobinline = s.sk.flag(sf::OOBINLINE);
        let peek = flags & MSG_PEEK != 0;
        let trunc = flags & MSG_TRUNC != 0;
        let shut_rd = s.sk.shutdown() & RCV_SHUTDOWN != 0;
        let (byte, ret_len, mflags) =
            g.cb.recv_urg(oobinline, peek, trunc, m.data.len(), shut_rd)?;
        let mut out = s.owner_out();
        s.finish(g, &mut out);
        m.flags |= mflags;
        if let Some(b) = byte {
            m.data.put(0, &[b])?;
        }
        return Ok(ret_len);
    }
    let len = m.data.len();
    let peek = flags & MSG_PEEK != 0;
    let oobinline = s.sk.flag(sf::OOBINLINE);
    let mut timeo = s.sk.rcv_timeo(flags & MSG_DONTWAIT != 0);
    // Linux sock_rcvlowat
    let target = if flags & MSG_WAITALL != 0 {
        len
    } else {
        (s.sk.rcvlowat().max(0) as usize).min(len)
    }
    .max(1);
    // MSG_PEEK reads from SO_PEEK_OFF on (Linux sk_peek_offset); `urg_hole`
    // tracks skipped non-inline OOB bytes across peek iterations.
    let base = s.sk.peek_offset(flags).max(0) as usize;
    let mut copied = 0;
    let mut urg_hole = 0;
    loop {
        let skip = if peek { base + copied + urg_hole } else { 0 };
        let logical_skip = if peek { base + copied } else { 0 };
        match recv_some(s, g, m, copied, skip, flags) {
            Ok((n, stop_at_urg, skipped_oob)) if n > 0 => {
                copied += n;
                urg_hole += skipped_oob;
                if stop_at_urg {
                    break;
                }
            }
            Ok((_, true, _)) => break,
            // Data, but no room for it (a zero-length read)
            Ok(_) if g.cb.readable_non_oob(oobinline) > logical_skip => break,
            Ok(_) => {
                if !recv_wait(s, g, &mut timeo, copied, target, logical_skip)? {
                    break;
                }
            }
            Err(_) if copied > 0 => break,
            Err(e) => return Err(e),
        }
        if copied >= len {
            break;
        }
    }
    Ok(copied)
}

/// The receive queue has nothing more for a reader with `copied`
/// bytes (Linux tcp_recvmsg_locked's tail): false to return them, an
/// error to return instead, true to look again after processing the
/// backlog or after waiting for data with the socket released
pub(super) fn recv_wait(
    s: &TcpSock,
    g: &mut Guard<'_>,
    timeo: &mut u64,
    copied: usize,
    target: usize,
    skip: usize,
) -> Result<bool, KernelError> {
    if copied >= target && !g.backlog_pending() {
        return Ok(false);
    }
    let err = s.sk.has_err();
    let shut = s.sk.shutdown() & RCV_SHUTDOWN != 0;
    let closed = g.cb.state == TcpState::Closed;
    if copied > 0 {
        if *timeo == 0 || err || shut || closed {
            return Ok(false);
        }
    } else {
        // Linux SOCK_DONE: after the peer's FIN the end of the data comes
        // before an error
        if g.cb.fin_rcvd {
            return Ok(false);
        }
        if err && let Some(e) = s.sk.take_err() {
            return Err(e);
        }
        if shut {
            return Ok(false);
        }
        if closed {
            // Never connected, or the step that closed it published its
            // error first
            return Err(KernelError::NotConnected);
        }
        if *timeo == 0 {
            return Err(KernelError::WouldBlock);
        }
    }
    if copied >= target {
        // Do not sleep, just process the backlog
        g.flush_backlog();
        return Ok(true);
    }
    let r = g.unlocked(|| {
        dev::netif_rx_flush_local();
        s.sk.wait_data(*timeo, || s.rx_ready(skip))
    });
    match r {
        Ok(t) => *timeo = t,
        Err(_) if copied > 0 => return Ok(false),
        Err(e) => return Err(e),
    }
    Ok(true)
}

/// sk_stream_wait_connect: wait while the handshake runs, the socket
/// released while asleep
pub(super) fn wait_connected(
    s: &TcpSock,
    g: &mut Guard<'_>,
    timeo: &mut u64,
) -> Result<(), KernelError> {
    loop {
        if let Some(e) = s.sk.take_err() {
            return Err(e);
        }
        if s.sk.shutdown() & SEND_SHUTDOWN != 0 {
            return Err(KernelError::BrokenPipe);
        }
        match g.cb.state {
            TcpState::Established | TcpState::CloseWait => return Ok(()),
            // Linux tcp_sendmsg_locked: tcp_passive_fastopen
            TcpState::SynReceived if g.cb.handshake.is_passive_tfo() => return Ok(()),
            TcpState::SynSent | TcpState::SynReceived => {
                let t = *timeo;
                g.cb.write_pending += 1;
                let r = g.unlocked(|| {
                    dev::netif_rx_flush_local();
                    s.sk.wait(t, || {
                        !matches!(s.state(), TcpState::SynSent | TcpState::SynReceived)
                    })
                });
                g.cb.write_pending -= 1;
                *timeo = r?;
            }
            _ => return Err(s.sk.take_err().unwrap_or(KernelError::BrokenPipe)),
        }
    }
}

/// One memory wait of a sender (Linux sk_stream_wait_memory with
/// vm_wait set), the socket released while asleep: EAGAIN without time
/// left, the signal errno of the whole send timeout if interrupted
pub(super) fn wait_memory(
    s: &TcpSock,
    g: &mut Guard<'_>,
    timeo: &mut u64,
) -> Result<(), KernelError> {
    use crate::net::sock::TIMEO_FOREVER;
    s.sk.send_nospace(*timeo);
    // SOCK_NOSPACE, whether it waits or not
    s.live.nospace.store(true, Ordering::Release);
    if *timeo == 0 {
        return Err(KernelError::WouldBlock);
    }
    let vm_wait = u64::from(2 + crate::random::get_random_u32() % 200) * 1_000_000;
    let step = (*timeo).min(vm_wait);
    let r = g.unlocked(|| {
        dev::netif_rx_flush_local();
        s.sk.wait(step, || {
            s.sk.has_err() || s.sk.shutdown() & SEND_SHUTDOWN != 0
        })
    });
    let left = match r {
        Ok(left) => left,
        Err(KernelError::WouldBlock) => 0,
        Err(e) => {
            // Interrupted, it leaves short of room as one that did
            // not wait (Linux sets SOCKWQ_ASYNC_NOSPACE before it
            // looks for a signal)
            s.sk.set_nospace();
            return Err(match e {
                KernelError::Interrupted if *timeo == TIMEO_FOREVER => KernelError::RestartSys,
                e => e,
            });
        }
    };
    if *timeo != TIMEO_FOREVER {
        *timeo -= step - left;
    }
    Ok(())
}

/// Linux sk_stream_wait_memory: wait for room in the send buffer, the
/// socket released while asleep
pub(super) fn wait_space(
    s: &TcpSock,
    g: &mut Guard<'_>,
    timeo: &mut u64,
) -> Result<(), KernelError> {
    s.sk.send_nospace(*timeo);
    s.live.nospace.store(true, Ordering::Release);
    let t = *timeo;
    let r = g.unlocked(|| {
        dev::netif_rx_flush_local();
        s.sk.wait(t, || s.tx_ready())
    });
    if r.is_err() {
        // Out of time or interrupted, it leaves short of room as one
        // that did not wait: the room that comes later raises SIGIO
        // (Linux sk_stream_wait_memory: SOCKWQ_ASYNC_NOSPACE is set
        // again at the top of its loop, before do_eagain)
        s.sk.set_nospace();
    }
    *timeo = r?;
    Ok(())
}

/// Linux tcp_sendmsg
pub(super) fn tcp_sendmsg(
    s: &TcpSock,
    m: &mut SendMsg<'_>,
    flags: i32,
) -> Result<usize, KernelError> {
    let mut g = s.lock_sock();
    let r = sendmsg_locked(s, &mut g, m, flags);
    drop(g);
    dev::netif_rx_flush_local();
    r
}

/// Queue up to the rest of `m` from `sent` on, copied straight from
/// user memory into the send queue, and transmit what may go (MSG_MORE
/// holds a partial last segment, Linux tcp_push): the bytes queued and
/// whether none were for want of TCP memory while the send buffer had
/// room (Linux sk_stream_memory_free at the failed charge); Err if the
/// connection cannot send or the copy faulted first
pub(super) fn send_some(
    s: &TcpSock,
    g: &mut Guard<'_>,
    m: &mut SendMsg<'_>,
    sent: usize,
    flags: i32,
) -> Result<(usize, bool), KernelError> {
    if s.sk.has_err() {
        return Err(s.sk.take_err().unwrap_or(KernelError::BrokenPipe));
    }
    // A passive Fast Open child sends in SYN_RECEIVED too (Linux
    // tcp_passive_fastopen)
    let fastopen = g.cb.state == TcpState::SynReceived && g.cb.handshake.is_passive_tfo();
    if s.sk.shutdown() & SEND_SHUTDOWN != 0
        || !(fastopen || matches!(g.cb.state, TcpState::Established | TcpState::CloseWait))
    {
        return Err(KernelError::BrokenPipe);
    }
    let total = m.data.len();
    let mut at = sent;
    let fill = |b: &mut [u8]| {
        let k = m.data.copy_at(at, b)?;
        at += k;
        Ok(k)
    };
    let n = current()
        .task_frag
        .with(|pf| g.cb.send_with(pf, total - sent, fill))?;
    let mut out = s.owner_out();
    if n > 0 {
        let oob = flags & MSG_OOB != 0;
        if oob {
            g.cb.mark_urg();
        }
        let more = !oob && sent + n == total && flags & MSG_MORE != 0;
        g.cb.push(monotonic_ms(), more, &mut out);
    }
    let no_mem = n == 0 && g.cb.memory_free();
    s.finish(g, &mut out);
    Ok((n, no_mem))
}

/// Linux tcp_sendmsg_locked: queue everything (blocking) or what fits
/// (non-blocking) as the owner, waiting for the handshake and for room
/// with the socket released
pub(super) fn sendmsg_locked(
    s: &TcpSock,
    g: &mut Guard<'_>,
    m: &mut SendMsg<'_>,
    flags: i32,
) -> Result<usize, KernelError> {
    let mut sent = 0;
    if flags & MSG_FASTOPEN != 0 || g.cb.handshake.is_deferred() {
        // Linux tcp_sendmsg_locked: the SYN's bytes count; still
        // connecting (non-blocking) they are the result
        let (n, r) = s.sendmsg_fastopen(g, m, flags);
        match r {
            Err(KernelError::InProgress) if n > 0 => return Ok(n),
            Err(e) => return Err(e),
            Ok(()) => sent = n,
        }
    }
    let mut timeo = s.sk.snd_timeo(flags & MSG_DONTWAIT != 0);
    if let Err(e) = wait_connected(s, g, &mut timeo) {
        return if sent > 0 { Ok(sent) } else { Err(e) };
    }
    let total = m.data.len();
    let r = loop {
        if sent == total {
            break Ok(());
        }
        let (n, no_mem) = match send_some(s, g, m, sent, flags) {
            Ok(r) => r,
            Err(e) => break Err(e),
        };
        sent += n;
        let w = if no_mem {
            // Room in the buffer but no TCP memory: nobody wakes us when
            // other connections free some, so sleep a random 2..201 ms
            // (Linux sk_stream_wait_memory vm_wait), cut short only by an
            // error or shutdown
            wait_memory(s, g, &mut timeo)
        } else if n == 0 {
            wait_space(s, g, &mut timeo)
        } else {
            Ok(())
        };
        if let Err(e) = w {
            break Err(e);
        }
    };
    match r {
        Err(_) if sent > 0 => Ok(sent),
        Err(e) => Err(e),
        Ok(()) => Ok(sent),
    }
}

impl crate::net::wmem::SkbSock for TcpSock {
    fn sk(&self) -> &Sock {
        &self.sk
    }

    /// Linux tcp_wfree: writers do not wait for it, but for the send
    /// queues, which only ACKs empty (SOCK_USE_WRITE_QUEUE)
    fn wfree(&self) {
        self.tsq_wfree();
    }
}

impl ProtoOps for TcpSock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        &self.sk
    }

    /// Last close (Linux tcp_close)
    fn release(&self) {
        if let Some(ref i6) = self.inet6 {
            i6.release_mc(&self.sk.net);
        }
        let linger0 = self.sk.linger() == Some(0);
        let linger = self.linger_time();
        // The linger time over (Linux adjudge_to_death)
        let adjudge = |g: &mut Inner, out: &mut Out| {
            orphan(g);
            g.cb.adjudge(monotonic_ms(), out);
            if g.cb.state == TcpState::Closed {
                out.done = true;
            }
        };
        self.step(|g, out| {
            // As the owner, as every write of the shutdown bits (Linux
            // __tcp_close under lock_sock)
            self.sk.set_shutdown(SHUTDOWN_MASK);
            if g.cb.state == TcpState::Listen {
                orphan(g);
                self.sk.set_flag(sf::ACCEPTCONN, false);
                self.sk.net.tcp.listen_del(self.addr().sport, &self.arc());
                g.cb.set_closed(out);
                // Its children stop as the owner (Linux tcp_close ->
                // inet_csk_listen_stop under lock_sock, after TCP_CLOSE)
                let q = self.take_queue();
                if let Some(q) = q {
                    self.listen_stop(q);
                }
                return;
            }
            g.cb.close_start(linger0, monotonic_ms(), out);
            if linger.is_none() {
                adjudge(g, out);
            }
        });
        dev::netif_rx_flush_local();
        if let Some(ns) = linger {
            self.linger_wait(ns);
            self.step(adjudge);
            dev::netif_rx_flush_local();
        }
    }

    /// Linux inet_bind / inet6_bind for TCP
    fn bind(&self, a: &[u8]) -> Result<(), KernelError> {
        if self.sk_family == Family::Inet6 {
            return self.bind6(a);
        }
        let (addr, port, ty) = af_inet::bind_check(&self.sk, &self.inet, a)?;
        let me = self.arc();
        let mut g = self.lock_sock();
        if g.cb.state != TcpState::Closed || self.addr().sport != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let no_port = port == 0 && self.inet.flag(ipf::BIND_NO_PORT);
        let ip = IpAddr::V4(addr);
        // Like Linux inet_bind: the address is set before the bhash entry
        // is published (conflict checks read it under bhash), reset if
        // that fails
        let snap = {
            let mut ad = self.addr.lock();
            ad.rcv_saddr = ip;
            // Linux __inet_bind: a multicast or broadcast address is
            // the socket's name, not what it sends from ("Use device")
            ad.saddr = if matches!(ty, RouteType::Multicast | RouteType::Broadcast) {
                IpAddr::V4(Ipv4Addr::default())
            } else {
                ip
            };
            *ad
        };
        self.sync_inet_addr(&snap);
        let p = if no_port {
            0
        } else {
            let range = self.sk.net.port_range.get();
            match self.sk.net.tcp.bind(&me, &self.bind_info(ip), port, range) {
                Ok(p) => p,
                Err(e) => {
                    let unspec = IpAddr::V4(Ipv4Addr::default());
                    let snap = {
                        let mut ad = self.addr.lock();
                        ad.rcv_saddr = unspec;
                        ad.saddr = unspec;
                        *ad
                    };
                    self.sync_inet_addr(&snap);
                    return Err(e);
                }
            }
        };
        g.bound = !no_port;
        let snap = {
            let mut s = self.addr.lock();
            s.sport = p;
            s.addr_lock = !addr.is_unspecified();
            s.port_lock = port != 0;
            *s
        };
        self.sync_inet_addr(&snap);
        Ok(())
    }

    /// Linux __inet_stream_connect under lock_sock
    fn connect(&self, a: &[u8], nonblock: bool) -> Result<(), KernelError> {
        if af_inet::sa_family(a)? == AF_UNSPEC {
            self.disconnect();
            return Ok(());
        }
        let mut g = self.lock_sock();
        let mut out = self.owner_out();
        let next = self.connect_start(&mut g, &mut out, a);
        self.finish(&mut g, &mut out);
        let r = match next {
            Ok(pending) => self.connect_end(&mut g, pending, nonblock),
            Err(r) => r,
        };
        drop(g);
        dev::netif_rx_flush_local();
        r
    }

    /// Linux inet_listen (autobinds an unbound socket); a listening
    /// socket only gets its backlog updated
    fn listen(&self, backlog: i32) -> Result<(), KernelError> {
        // Linux __sys_listen: capped at net.core.somaxconn
        let backlog = (backlog as u32).min(self.sk.net.sysctl.somaxconn());
        let me = self.arc();
        let mut g = self.lock_sock();
        match g.cb.state {
            TcpState::Listen => {
                if let Some(q) = self.queue.lock().as_mut() {
                    q.backlog = backlog;
                }
                return Ok(());
            }
            // Linux inet_listen: SS_UNCONNECTED only
            TcpState::Closed if g.ss == Ss::Unconnected && g.tuple.is_none() => {}
            _ => return Err(KernelError::InvalidArgument),
        }
        // Linux inet_csk_listen_start: a listener to other sockets'
        // conflict checks before its own, so of two that share the port
        // at most one listens
        self.sk.set_flag(sf::ACCEPTCONN, true);
        let claimed = self.listen_port(&me, &mut g);
        if claimed.is_err() {
            self.sk.set_flag(sf::ACCEPTCONN, false);
            return claimed;
        }
        *self.queue.lock() = Some(Accept {
            backlog,
            ready: OwnedList::new(),
            tfo_qlen: 0,
            tfo_rst: alloc::collections::VecDeque::new(),
        });
        // Linux inet_listen: TFO_SERVER_WO_SOCKOPT1 gives a listener
        // without TCP_FASTOPEN a queue of its backlog
        let tfo = self.sk.net.sysctl.tcp_fastopen.load(Ordering::Relaxed);
        if tfo & TFO_SERVER_WO_SOCKOPT1 != 0
            && tfo & TFO_SERVER_ENABLE != 0
            && g.cb.live.fastopen.get() == 0
        {
            g.cb.live.fastopen.set(backlog);
            self.sk.net.tcp.fastopen_init_key_once();
        }
        g.cb.state = TcpState::Listen;
        // The options children copy, set before the listener can be
        // found: a SYN backlogged while this call owns the socket is
        // answered at its release, before `apply` would copy them
        // (Linux tcp_conn_request reads the listener itself)
        *self.listen_opts.lock() = g.cb.opts;
        let port = self.addr().sport;
        if let Err(e) = self.sk.net.tcp.listen_add(&me) {
            // Linux inet_csk_listen_start: closed, its port kept
            g.cb.state = TcpState::Closed;
            self.sk.set_flag(sf::ACCEPTCONN, false);
            drop(self.take_queue());
            return Err(e);
        }
        // Debug and LOCKDEP builds: a listener owns its port in bhash.
        // Checked here, as the owner (a close cannot race it), not on
        // the lockless SYN path, where one can
        if cfg!(any(debug_assertions, feature = "lockdep")) {
            assert!(
                self.sk.net.tcp.owns(port, &self.arc()),
                "tcp: listener on port {port} is no bhash owner"
            );
        }
        Ok(())
    }

    /// Linux inet_csk_accept: waits up to SO_RCVTIMEO
    fn accept(&self, nonblock: bool) -> Result<Arc<dyn ProtoOps>, KernelError> {
        if self.state() != TcpState::Listen {
            return Err(KernelError::InvalidArgument);
        }
        let mut timeo = self.sk.rcv_timeo(nonblock);
        loop {
            let c = self.queue.lock().as_mut().and_then(|q| {
                let c = q.ready.pop_front();
                // Under `queue` (Linux sk_acceptq_removed)
                self.ack_backlog
                    .store(q.ready.len() as u32, Ordering::Relaxed);
                c
            });
            if let Some(c) = c {
                // Linux __inet_accept, sock_graft
                let mut g = c.lock_sock();
                g.ss = Ss::Connected;
                g.cb.unaccepted = false;
                drop(g);
                return Ok(c);
            }
            if self.state() != TcpState::Listen {
                return Err(KernelError::InvalidArgument);
            }
            // Linux inet_csk_wait_for_connect: the queue's emptiness
            // read lock-free (reqsk_queue_empty)
            let ready = || {
                self.ack_backlog.load(Ordering::Relaxed) != 0 || self.state() != TcpState::Listen
            };
            timeo = self.sk.wait(timeo, ready)?;
        }
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        self.af_ops().fill_sockaddr(self, peer)
    }

    /// Linux tcp_poll: the lockless view (READ_ONCE fields)
    fn poll(&self) -> u16 {
        let state = self.state();
        if state == TcpState::Listen {
            // Linux inet_csk_listen_poll: reqsk_queue_empty, lock-free
            let ready = self.ack_backlog.load(Ordering::Relaxed) != 0;
            return if ready { POLLIN | POLLRDNORM } else { 0 };
        }
        let mut mask = 0;
        let sh = self.sk.shutdown();
        if sh == SHUTDOWN_MASK || state == TcpState::Closed {
            mask |= POLLHUP;
        }
        if sh & RCV_SHUTDOWN != 0 {
            mask |= POLLIN | POLLRDNORM | POLLRDHUP;
        }
        let tfo = self.snap.tfo.load(Ordering::Acquire);
        if state != TcpState::SynSent && (state != TcpState::SynReceived || tfo) {
            let mut inq = self.snap.rcvq.load(Ordering::Acquire);
            if !self.sk.flag(sf::OOBINLINE) && self.snap.urg_in_rcvq.load(Ordering::Acquire) {
                inq = inq.saturating_sub(1);
            }
            if inq >= self.sk.rcvlowat().max(1) as usize {
                mask |= POLLIN | POLLRDNORM;
            }
            if self.snap.urg_valid.load(Ordering::Acquire) {
                mask |= POLLPRI;
            }
            let writable = || self.snap.writable.load(Ordering::Acquire);
            if sh & SEND_SHUTDOWN != 0 || writable() {
                mask |= POLLOUT | POLLWRNORM | POLLWRBAND;
            } else {
                // SIGIO once there is room; room made before the bits
                // were set is seen by the second look (Linux tcp_poll:
                // SOCKWQ_ASYNC_NOSPACE and SOCK_NOSPACE)
                self.sk.set_nospace();
                self.live.nospace.store(true, Ordering::Release);
                if writable() {
                    mask |= POLLOUT | POLLWRNORM | POLLWRBAND;
                }
            }
        }
        if state == TcpState::SynSent && self.snap.defer.load(Ordering::Acquire) {
            // Linux tcp_poll: "Active TCP fastopen socket with
            // defer_connect: Return EPOLLOUT so application can call
            // write() in order for kernel to generate SYN+data"
            mask |= POLLOUT | POLLWRNORM;
        }
        // Read last, after the state and shutdown bits (Linux tcp_poll:
        // "Coupled with smp_wmb() in tcp_done_with_error()")
        if self.sk.err_pending() {
            mask |= POLLERR;
        }
        mask
    }

    /// Linux tcp_ioctl: SIOCINQ as the owner, SIOCOUTQ from the
    /// lockless view
    fn ioctl(&self, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        if matches!(cmd, SIOCINQ | SIOCOUTQ) && self.state() == TcpState::Listen {
            return Err(KernelError::InvalidArgument);
        }
        let v = match cmd {
            SIOCINQ => self.lock_sock().cb.rcvq_len(),
            SIOCOUTQ => self.snap.sndq.load(Ordering::Acquire),
            SIOCATMARK => usize::from(self.snap.at_mark.load(Ordering::Acquire)),
            _ => return Err(KernelError::NotTty),
        };
        crate::uaccess::ioctl_read(arg, || Ok(v as i32))
    }

    fn inq(&self) -> usize {
        self.snap.rcvq.load(Ordering::Acquire)
    }

    /// Linux inet_shutdown + tcp_shutdown: the state test and the
    /// shutdown change as the owner
    fn shutdown(&self, how: i32) -> Result<(), KernelError> {
        let bits = shut_bits(how)?;
        let (r, q) = self.step(|g, out| {
            // Linux inet_shutdown
            if g.ss == Ss::Connecting {
                g.ss = match g.cb.state {
                    TcpState::SynSent | TcpState::SynReceived | TcpState::Closed => {
                        Ss::Disconnecting
                    }
                    _ => Ss::Connected,
                };
            }
            match g.cb.state {
                TcpState::Closed => {
                    self.sk.or_shutdown(bits);
                    (Err(KernelError::NotConnected), false)
                }
                // Linux: a listener stops listening on SHUT_RD, a SYN_SENT
                // socket goes back to unconnected (disconnect)
                TcpState::Listen if bits & RCV_SHUTDOWN == 0 => (Ok(()), false),
                TcpState::Listen | TcpState::SynSent => {
                    self.disconnect_locked(g, out);
                    (Ok(()), true)
                }
                _ => {
                    self.sk.or_shutdown(bits);
                    if bits & RCV_SHUTDOWN != 0 {
                        g.cb.rcv_shut = true;
                    }
                    if bits & SEND_SHUTDOWN != 0 {
                        g.cb.shutdown_wr(monotonic_ms(), out);
                    }
                    (Ok(()), false)
                }
            }
        });
        if q {
            self.disconnect_done();
        } else {
            dev::netif_rx_flush_local();
        }
        self.sk.state_change();
        r
    }

    fn setsockopt(&self, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
        match level {
            SOL_SOCKET if opt == SO_KEEPALIVE => Some(self.set_keepalive(v)),
            SOL_SOCKET if opt == SO_RCVLOWAT => Some(self.set_rcvlowat(v)),
            SOL_SOCKET => None,
            PROTO_TCP => Some(self.set_tcp_opt(opt, v)),
            _ => Some(
                self.af_ops()
                    .setsockopt(self, level, opt, v)
                    .unwrap_or(Err(KernelError::NoProtocolOption)),
            ),
        }
    }

    fn getsockopt(&self, level: i32, opt: i32, _v: OptIn) -> Option<Result<OptOut, KernelError>> {
        match level {
            SOL_SOCKET if opt == SO_ERROR => Some(Ok(OptOut::Int(self.so_error()))),
            SOL_SOCKET => None,
            PROTO_TCP => Some(self.get_tcp_opt(opt)),
            // Linux do_ip_getsockopt: other levels are EOPNOTSUPP
            _ => Some(
                self.af_ops()
                    .getsockopt(self, level, opt)
                    .unwrap_or(Err(KernelError::OperationNotSupported)),
            ),
        }
    }

    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        tcp_sendmsg(self, m, flags)
    }

    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        tcp_recvmsg(self, m, flags)
    }

    /// SO_PEEK_OFF (Linux tcp_set_peek_off under lock_sock)
    fn peek_off(&self, set: Option<i32>) -> Result<i32, KernelError> {
        if let Some(val) = set {
            let _g = self.lock_sock();
            self.sk.set_peek_off(val);
        }
        Ok(self.sk.peek_off.load(Ordering::Relaxed))
    }

    fn set_incoming_cpu(&self, val: i32) {
        let _g = self.lock_sock();
        if self.reuse.is_none() {
            return self.sk.set_incoming_cpu(val);
        }
        self.reuse
            .set_incoming_cpu(self, val, &sock_reuseport::lock());
    }
}

impl TcpSock {
    /// Linux `inet6_bind` for TCP: supports native IPv6, `::`, link-local with
    /// `scope_id`, and `::ffff:a.b.c.d` when `!v6only`.
    fn bind6(&self, a: &[u8]) -> Result<(), KernelError> {
        let sa = af_inet6::parse_sin6(a)?;
        // Linux __inet6_bind: no stream socket on a multicast address
        if sa.addr.is_multicast() {
            return Err(KernelError::InvalidArgument);
        }
        if sa.port != 0
            && sa.port < af_inet::PROT_SOCK
            && !crate::task::capable(crate::task::CAP_NET_BIND_SERVICE)
        {
            return Err(KernelError::PermissionDenied);
        }
        let i6 = self.inet6.as_ref().ok_or(KernelError::InvalidArgument)?;
        let scope_id = if let Some(v4) = sa.addr.to_ipv4_mapped() {
            if i6.v6only() {
                return Err(KernelError::InvalidArgument);
            }
            // The AF_INET rule (Linux inet_addr_valid_or_nonlocal): a
            // multicast or broadcast address binds too
            if !v4.is_unspecified() && !self.inet.nonlocal_bind() {
                let ty = self.sk.net.fib.addr_type(v4);
                if !matches!(
                    ty,
                    RouteType::Local | RouteType::Multicast | RouteType::Broadcast
                ) {
                    return Err(KernelError::AddressNotAvailable);
                }
            }
            0
        } else {
            let scope = if sa.addr.needs_scope_id() {
                if sa.scope_id == 0 {
                    return Err(KernelError::InvalidArgument);
                }
                if self.sk.net.dev_get_by_index(sa.scope_id).is_none() {
                    return Err(KernelError::NoDevice);
                }
                let bif = self.oif();
                if bif != 0 && bif != sa.scope_id {
                    return Err(KernelError::InvalidArgument);
                }
                sa.scope_id
            } else {
                0
            };
            let nonlocal = af_inet6::can_nonlocal_bind(&self.sk.net, &self.inet);
            if !sa.addr.is_unspecified() && !nonlocal {
                let dev = (scope != 0)
                    .then(|| self.sk.net.dev_get_by_index(scope))
                    .flatten();
                if !crate::net::inet6::ifaddr::ipv6_chk_addr(
                    &self.sk.net,
                    sa.addr,
                    dev.as_deref(),
                    false,
                ) {
                    return Err(KernelError::AddressNotAvailable);
                }
            }
            scope
        };

        let me = self.arc();
        let mut g = self.lock_sock();
        if g.cb.state != TcpState::Closed || self.addr().sport != 0 {
            return Err(KernelError::InvalidArgument);
        }
        // Again as the owner, which a change of IPV6_V6ONLY is too
        // (Linux __inet6_bind looks under lock_sock)
        if sa.addr.is_ipv4_mapped() && i6.v6only() {
            return Err(KernelError::InvalidArgument);
        }
        let no_port = sa.port == 0 && self.inet.flag(ipf::BIND_NO_PORT);
        let ip = IpAddr::V6(sa.addr);
        let snap = {
            let mut ad = self.addr.lock();
            ad.rcv_saddr = ip;
            ad.saddr = ip;
            ad.lscope = scope_id;
            *ad
        };
        self.sync_inet_addr(&snap);
        let p = if no_port {
            0
        } else {
            let range = self.sk.net.port_range.get();
            match self
                .sk
                .net
                .tcp
                .bind(&me, &self.bind_info(ip), sa.port, range)
            {
                Ok(p) => p,
                Err(e) => {
                    let unspec = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
                    let snap = {
                        let mut ad = self.addr.lock();
                        ad.rcv_saddr = unspec;
                        ad.saddr = unspec;
                        ad.lscope = 0;
                        *ad
                    };
                    self.sync_inet_addr(&snap);
                    return Err(e);
                }
            }
        };
        g.bound = !no_port;
        let snap = {
            let mut s = self.addr.lock();
            s.sport = p;
            // Linux __inet6_bind: every address but `::`, so also
            // `::ffff:0.0.0.0`
            s.addr_lock = !sa.addr.is_unspecified();
            s.port_lock = sa.port != 0;
            *s
        };
        self.sync_inet_addr(&snap);
        Ok(())
    }

    /// SOL_IPV6 setsockopt (Linux `do_ipv6_setsockopt`), taking the socket
    /// lock for `IPV6_V6ONLY` so it cannot race with `bind()` / `listen()`.
    pub(crate) fn set_ipv6_opt(&self, opt: i32, v: OptIn) -> Result<(), KernelError> {
        let i6 = self.inet6.as_ref().ok_or(KernelError::NoProtocolOption)?;
        let _g = (opt == IPV6_V6ONLY).then(|| self.lock_sock());
        let num = self.addr().sport != 0;
        i6.setsockopt(&self.sk, &self.inet, opt, v, num)
    }

    /// SOL_IPV6 getsockopt (Linux `do_ipv6_getsockopt`).
    pub(crate) fn get_ipv6_opt(&self, opt: i32) -> Result<OptOut, KernelError> {
        let i6 = self.inet6.as_ref().ok_or(KernelError::NoProtocolOption)?;
        if opt == IPV6_ADDRFORM {
            return af_inet6::addrform(self.state() == TcpState::Established);
        }
        let mtu = (opt == IPV6_MTU).then(|| self.current_mtu()).flatten();
        i6.getsockopt(&self.inet, opt, mtu)
    }

    /// SOL_IP setsockopt (Linux `do_ip_setsockopt` + `icsk_sync_mss` on
    /// `IP_OPTIONS`)
    pub(crate) fn set_ip_opt(&self, opt: i32, v: OptIn) -> Result<(), KernelError> {
        if opt == af_inet::IP_OPTIONS {
            // Parse outside the socket lock (usercopy), then install
            // `inet.opt` and `cb.ext_hdr_len` atomically inside `step`.
            let o = af_inet::parse_ip_options(&self.sk.net, v)?;
            let ext = u32::from(o.m.optlen);
            self.step(|g, _| {
                self.inet.set_options(Some(o));
                g.cb.set_ext_hdr_len(ext);
            });
            return Ok(());
        }
        self.inet.setsockopt(&self.sk, opt, v)
    }

    /// IPPROTO_TCP setsockopt (Linux do_tcp_setsockopt)
    pub(super) fn set_tcp_opt(&self, opt: i32, v: OptIn) -> Result<(), KernelError> {
        if opt == TCP_CONGESTION {
            return self.set_congestion(v);
        }
        if opt == TCP_FASTOPEN_KEY {
            return self.set_fastopen_key(v);
        }
        let val = v.int()?;
        let bad = || Err(KernelError::InvalidArgument);
        let now = monotonic_ms();
        self.step(|g, out| {
            match opt {
                TCP_NODELAY => {
                    g.cb.opts.nodelay = val != 0;
                    if val != 0 {
                        g.cb.output(now, out);
                    }
                }
                TCP_CORK => {
                    g.cb.opts.cork = val != 0;
                    if val == 0 {
                        g.cb.output(now, out);
                    }
                }
                TCP_QUICKACK => g.cb.set_quickack(val, out),
                TCP_MAXSEG if val != 0 && !MAXSEG.contains(&val) => return bad(),
                TCP_MAXSEG => g.cb.opts.user_mss = val as u32,
                TCP_KEEPIDLE if !(1..=MAX_KEEPIDLE).contains(&val) => return bad(),
                TCP_KEEPIDLE => {
                    g.cb.opts.keepidle = val as u32;
                    g.cb.arm_keepalive(now);
                }
                TCP_KEEPINTVL if !(1..=MAX_KEEPIDLE).contains(&val) => return bad(),
                TCP_KEEPINTVL => g.cb.opts.keepintvl = val as u32,
                TCP_KEEPCNT if !(1..=MAX_KEEPCNT).contains(&val) => return bad(),
                TCP_KEEPCNT => g.cb.opts.keepcnt = val as u32,
                TCP_SYNCNT if !(1..=MAX_SYNCNT).contains(&val) => return bad(),
                TCP_SYNCNT => g.cb.opts.syncnt = val as u32,
                TCP_USER_TIMEOUT if val < 0 => return bad(),
                TCP_USER_TIMEOUT => g.cb.opts.user_timeout = val as u32,
                TCP_DEFER_ACCEPT => g.cb.opts.defer_accept = info::secs_to_retrans(val),
                TCP_WINDOW_CLAMP => g.cb.set_window_clamp(val)?,
                TCP_LINGER2 => {
                    g.cb.opts.linger2 = if val < 0 {
                        -1
                    } else {
                        val.min(FIN_TIMEOUT_MAX) * 1000
                    };
                }
                TCP_FASTOPEN => {
                    if val < 0 || !matches!(g.cb.state, TcpState::Closed | TcpState::Listen) {
                        return bad();
                    }
                    self.sk.net.tcp.fastopen_init_key_once();
                    g.cb.live
                        .fastopen
                        .set((val as u32).min(self.sk.net.sysctl.somaxconn()));
                }
                TCP_FASTOPEN_CONNECT => {
                    if !(0..=1).contains(&val) {
                        return bad();
                    }
                    let tfo = self.sk.net.sysctl.tcp_fastopen.load(Ordering::Relaxed);
                    if tfo & TFO_CLIENT_ENABLE == 0 {
                        return Err(KernelError::OperationNotSupported);
                    }
                    if g.cb.state != TcpState::Closed {
                        return bad();
                    }
                    g.cb.opts.tfo_connect = val != 0;
                }
                TCP_FASTOPEN_NO_COOKIE => {
                    if !(0..=1).contains(&val)
                        || !matches!(g.cb.state, TcpState::Closed | TcpState::Listen)
                    {
                        return bad();
                    }
                    g.cb.opts.tfo_no_cookie = val != 0;
                }
                TCP_NOTSENT_LOWAT => {
                    g.cb.opts.notsent_lowat = val as u32;
                    out.wake |= cb::wake::SPACE;
                }
                _ => return Err(KernelError::NoProtocolOption),
            }
            Ok(())
        })
    }

    /// TCP_FASTOPEN_KEY: a primary key, or a primary and a backup
    /// (Linux tcp_fastopen_reset_cipher on the socket)
    pub(super) fn set_fastopen_key(&self, v: OptIn) -> Result<(), KernelError> {
        if v.len != fastopen::KEY_LEN && v.len != fastopen::KEY_BUF_LEN {
            return Err(KernelError::InvalidArgument);
        }
        let b = v.bytes(fastopen::KEY_BUF_LEN)?;
        let k = |i: usize| -> [u8; fastopen::KEY_LEN] {
            b[i..i + fastopen::KEY_LEN].try_into().unwrap_or_default()
        };
        let backup = (b.len() == fastopen::KEY_BUF_LEN).then(|| k(fastopen::KEY_LEN));
        *self.fastopen_ctx.lock() = Some(fastopen::Ctx::new(&k(0), backup.as_ref()));
        Ok(())
    }

    /// TCP_CONGESTION: a NUL-terminated name of a built-in algorithm
    /// (Linux tcp_set_congestion_control: the current one is no change;
    /// ENOENT when none matches, EPERM for a restricted one without
    /// CAP_NET_ADMIN)
    pub(super) fn set_congestion(&self, v: OptIn) -> Result<(), KernelError> {
        if v.len < 1 {
            return Err(KernelError::InvalidArgument);
        }
        let b = v.bytes(cong::NAME_MAX - 1)?;
        let name = core::str::from_utf8(until_nul(&b)).map_err(|_| KernelError::NotFound)?;
        let i = cong::find(name);
        let mut g = self.lock_sock();
        if i != Some(g.cb.cong.algo()) {
            let i = i.ok_or(KernelError::NotFound)?;
            if !cong::allowed(i) && !crate::task::capable(crate::task::CAP_NET_ADMIN) {
                return Err(KernelError::NotPermitted);
            }
            g.cb.opts.ca = i;
            g.cb.set_cc(i);
        }
        g.cb.opts.ca_set = true;
        Ok(())
    }

    /// IPPROTO_TCP getsockopt (Linux do_tcp_getsockopt)
    pub(super) fn get_tcp_opt(&self, opt: i32) -> Result<OptOut, KernelError> {
        let g = self.lock_sock();
        let o = &g.cb.opts;
        let v = match opt {
            TCP_INFO => return Ok(OptOut::Bytes(self.info(&g))),
            TCP_CONGESTION => {
                let mut b = alloc::vec![0u8; cong::NAME_MAX];
                let name = g.cb.cong.name().as_bytes();
                b[..name.len()].copy_from_slice(name);
                return Ok(OptOut::Bytes(b));
            }
            TCP_MAXSEG => {
                // Linux: mss_cache, or the user's value when not connected
                let closed = matches!(g.cb.state, TcpState::Closed | TcpState::Listen);
                if closed && o.user_mss != 0 {
                    o.user_mss
                } else if closed {
                    cb::MSS_DEFAULT
                } else {
                    g.cb.live.mss.get()
                }
            }
            TCP_NODELAY => u32::from(o.nodelay),
            TCP_CORK => u32::from(o.cork),
            TCP_QUICKACK => u32::from(g.cb.quickack()),
            TCP_KEEPIDLE => g.cb.keep_idle() as u32 / 1000,
            TCP_KEEPINTVL => g.cb.keep_intvl() as u32 / 1000,
            TCP_KEEPCNT => g.cb.keep_cnt(),
            TCP_SYNCNT => self.syncnt(o),
            TCP_USER_TIMEOUT => o.user_timeout,
            TCP_DEFER_ACCEPT => info::retrans_to_secs(o.defer_accept),
            TCP_FASTOPEN => g.cb.live.fastopen.get(),
            TCP_FASTOPEN_NO_COOKIE => u32::from(o.tfo_no_cookie),
            TCP_FASTOPEN_CONNECT => u32::from(o.tfo_connect),
            TCP_FASTOPEN_KEY => {
                // Linux tcp_fastopen_get_cipher with the socket: its own
                // keys only (the namespace's go to the 0600 sysctl alone)
                let c = *self.fastopen_ctx.lock();
                return Ok(OptOut::Bytes(c.map_or_else(Vec::new, |c| c.bytes())));
            }
            TCP_NOTSENT_LOWAT => o.notsent_lowat,
            TCP_WINDOW_CLAMP => g.cb.window_clamp(),
            // Linux: the sysctl's when unset, -1 when negative
            TCP_LINGER2 => match o.linger2 {
                0 => self.sk.net.sysctl.tcp_fin_timeout.load(Ordering::Relaxed) as u32,
                l if l < 0 => l as u32,
                l => l as u32 / 1000,
            },
            _ => return Err(KernelError::NoProtocolOption),
        };
        Ok(OptOut::Int(v as i32))
    }

    /// SO_ERROR (Linux sk_getsockopt): the pending error, or with none
    /// the soft error (sk_err_soft); the read clears what it returns
    fn so_error(&self) -> i32 {
        match self.sk.take_errno() {
            0 => {
                let e = self.lock_sock().cb.soft_err.take();
                e.map_or(0, |e| e as i32)
            }
            e => e,
        }
    }

    /// SO_KEEPALIVE: the generic flag plus the keepalive timer (Linux
    /// sk_setsockopt -> tcp_set_keepalive), updated atomically inside `step`.
    pub(super) fn set_keepalive(&self, v: OptIn) -> Result<(), KernelError> {
        let on = v.int()? != 0;
        self.step(|g, _| {
            self.sk.set_flag(sf::KEEPALIVE, on);
            g.cb.set_keepalive(on, monotonic_ms());
        });
        Ok(())
    }

    /// SO_RCVLOWAT (Linux sock_setsockopt: negative is INT_MAX, then
    /// tcp_set_rcvlowat): at most half the buffer it may have, which
    /// grows to hold it; readers may have enough now (tcp_data_ready)
    pub(super) fn set_rcvlowat(&self, v: OptIn) -> Result<(), KernelError> {
        let val = v.int()?;
        let val = if val < 0 { i32::MAX } else { val };
        self.step(|g, _| {
            let val = g.cb.set_rcvlowat(val);
            self.sk.set_rcvlowat(val);
        });
        self.sk.data_ready();
        Ok(())
    }
}
