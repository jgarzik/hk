//! Protocol-independent socket state (Linux struct sock subset,
//! net/core/sock.c)
//!
//! Every protocol socket embeds a `Sock`: identity, namespace, opener
//! credentials, the wait queue, pending error, shutdown state, buffer
//! sizes, timeouts and the SOL_SOCKET flags. `sk_wait` implements the
//! Linux blocking rules once for all protocols.
//!
//! ## Locking
//!
//! `Sock` holds atomics, its `WaitQueue` (IrqSpinlock leaf) and the
//! error queue `errq` (`spin::Mutex<ErrQueue>`, spin leaf, thread only: the
//! skbs are built before it and freed after it). Wakeups
//! (`data_ready`, `write_space`, `state_change`, `error_report`) run
//! in thread context, where Linux makes them (TCP's under its socket
//! lock, either level): they also send the O_ASYNC owners' SIGIO
//! (`wake_async`, Linux sk_wake_async; `fasync`, RCU, spin locks held
//! or not).

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use crate::io::fasync::{FasyncList, POLL_ERR, POLL_IN, POLL_OUT, kill_fasync};
use crate::io::poll::{
    POLLERR, POLLIN, POLLOUT, POLLPRI, POLLRDBAND, POLLRDNORM, POLLWRBAND, POLLWRNORM,
};
use crate::net::NetRef;
use crate::net::skb::{SkBuff, SkbCb, SkbHead};
use crate::sync::waitqueue::WaitQueue;
use crate::task::Cred;
use crate::util::error::KernelError;

/// Linux rmem_default / wmem_default
pub const BUF_DEFAULT: u32 = 212_992;
/// Linux rmem_max / wmem_max (4 MiB since 6.18)
pub const BUF_MAX: u32 = 4 << 20;
/// Linux SOCK_MIN_RCVBUF / SOCK_MIN_SNDBUF (2048 + sizeof(sk_buff), x2)
pub const MIN_RCVBUF: u32 = 2304;
pub const MIN_SNDBUF: u32 = 4608;

/// shutdown bits (Linux RCV_SHUTDOWN / SEND_SHUTDOWN)
pub const RCV_SHUTDOWN: u8 = 1;
pub const SEND_SHUTDOWN: u8 = 2;
pub const SHUTDOWN_MASK: u8 = 3;

/// SOL_SOCKET boolean options (bits of `Sock.flags`)
pub mod sf {
    pub const REUSEADDR: u32 = 1 << 0;
    pub const REUSEPORT: u32 = 1 << 1;
    pub const KEEPALIVE: u32 = 1 << 2;
    pub const BROADCAST: u32 = 1 << 3;
    pub const DONTROUTE: u32 = 1 << 4;
    pub const OOBINLINE: u32 = 1 << 5;
    pub const TIMESTAMP: u32 = 1 << 6;
    pub const TIMESTAMPNS: u32 = 1 << 7;
    pub const PASSCRED: u32 = 1 << 8;
    pub const RXQ_OVFL: u32 = 1 << 9;
    pub const DEBUG: u32 = 1 << 10;
    pub const NO_CHECK: u32 = 1 << 11;
    pub const PASSSEC: u32 = 1 << 12;
    /// Listening (SO_ACCEPTCONN)
    pub const ACCEPTCONN: u32 = 1 << 14;
    /// SO_RCVBUF was set (Linux SOCK_RCVBUF_LOCK in sk_userlocks)
    pub const RCVBUF_LOCK: u32 = 1 << 15;
    /// SO_PASSPIDFD (Linux SOCK_PASSPIDFD)
    pub const PASSPIDFD: u32 = 1 << 16;
    /// SO_SNDBUF was set (Linux SOCK_SNDBUF_LOCK in sk_userlocks)
    pub const SNDBUF_LOCK: u32 = 1 << 17;
    /// SO_PASSRIGHTS cleared (Linux sk_scm_rights, which starts set)
    pub const NO_RIGHTS: u32 = 1 << 19;
}

/// Classic/eBPF socket filter slot protected by `Sock.filter` (Linux
/// `sk->sk_filter` + `SOCK_FILTER_LOCKED`). Keeping `locked` inside the
/// filter write lock prevents check-then-act races between `SO_LOCK_FILTER`
/// and `SO_ATTACH_FILTER`/`SO_DETACH_FILTER`/`SO_ATTACH_BPF`.
#[derive(Clone, Default)]
pub struct FilterSlot {
    pub prog: Option<Arc<crate::net::core::filter::Filter>>,
    pub locked: bool,
}

/// Extended error queue (`IP_RECVERR` / `MSG_ERRQUEUE`) and its memory
/// charge, serialized under one spinlock so the `rcvbuf` limit check and
/// charge update are atomic.
struct ErrQueue {
    q: SkbHead<Box<SkBuff>>,
    mem: usize,
}

impl ErrQueue {
    const fn new() -> Self {
        Self {
            q: SkbHead::new(),
            mem: 0,
        }
    }
}

/// sock_extended_err origins (SO_EE_ORIGIN_*)
pub const EE_ORIGIN_LOCAL: u8 = 1;
pub const EE_ORIGIN_ICMP: u8 = 2;
pub const EE_ORIGIN_ICMP6: u8 = 3;

/// An error-queue entry's `struct sock_extended_err` and what
/// recvmsg(MSG_ERRQUEUE) returns with it (Linux sock_exterr_skb, the
/// cb of an skb on `Sock.errq` whose data is the quoted payload)
#[derive(Clone, Copy, Debug, Default)]
pub struct ExtErr {
    pub errno: u32,
    pub origin: u8,
    pub ty: u8,
    pub code: u8,
    pub info: u32,
    /// msg_name: the offending packet's destination and port
    pub addr: crate::net::inet::ipv4::Ipv4Addr,
    pub port: u16,
    /// SO_EE_OFFENDER: who reported it (an ICMP error's sender)
    pub offender: crate::net::inet::ipv4::Ipv4Addr,
    /// Receive metadata of the ICMP message (for IP_PKTINFO etc.)
    pub rx: Option<crate::net::inet::af_inet::RxInfo>,
}

/// The `ExtErr` of an error-queue skb
pub fn exterr(skb: &SkBuff) -> ExtErr {
    match skb.cb {
        SkbCb::Exterr(e) => e,
        _ => ExtErr::default(),
    }
}

/// Async notification state (Linux socket_wq.flags bits, set and
/// cleared atomically like Linux's bitops)
mod wqf {
    /// A send found no room: the next write_space raises SIGIO (Linux
    /// SOCKWQ_ASYNC_NOSPACE)
    pub const NOSPACE: u32 = 1;
    /// A reader sleeps for data: data_ready raises no SIGIO (Linux
    /// SOCKWQ_ASYNC_WAITDATA)
    pub const WAITDATA: u32 = 2;
}

/// Which SIGIO rule a wakeup follows (Linux SOCK_WAKE_*)
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WakeHow {
    /// Always (SOCK_WAKE_IO)
    Io,
    /// Unless a reader waits for data (SOCK_WAKE_WAITD)
    WaitData,
    /// Only after a send found no room (SOCK_WAKE_SPACE)
    Space,
}

/// Timeout "never" (MAX_SCHEDULE_TIMEOUT in ns)
pub const TIMEO_FOREVER: u64 = u64::MAX;

/// SO_LINGER switch bit of `Sock.linger` (the rest is the time)
const LINGER_ON: u64 = 1 << 63;
/// The time of a wait without limit (Linux MAX_SCHEDULE_TIMEOUT / HZ)
const LINGER_MAX: u64 = i64::MAX as u64 / 1000;

/// This CPU's number as SO_INCOMING_CPU gives it; the caller may move
/// at once (Linux raw_smp_processor_id)
fn this_cpu() -> i32 {
    // A CPU number is far below i32::MAX
    crate::cpu::this_id() as i32
}

/// Common socket state
pub struct Sock {
    pub family: u16,
    pub stype: i32,
    pub protocol: i32,
    /// Namespace (Linux sock_net)
    pub net: NetRef,
    /// Credentials of the creator (the socket file's f_cred)
    pub cred: Cred,
    /// Readers, writers, connect/accept waiters and pollers
    pub wq: WaitQueue,
    /// Pending error (positive errno; SO_ERROR reads and clears)
    err: AtomicI32,
    shutdown: AtomicU8,
    rcvbuf: AtomicU32,
    sndbuf: AtomicU32,
    /// Truesize of its skbs in flight, and one for the socket until
    /// `free` (Linux sk_wmem_alloc, `net/wmem.rs`)
    pub(super) wmem_alloc: AtomicUsize,
    /// `free` ran
    pub(super) freed: AtomicBool,
    rcvlowat: AtomicI32,
    /// SO_RCVTIMEO / SO_SNDTIMEO in ns (`TIMEO_FOREVER` = none)
    rcvtimeo: AtomicU64,
    sndtimeo: AtomicU64,
    flags: AtomicU32,
    /// SO_LINGER as one word, `LINGER_ON | seconds`, so readers never see
    /// the switch and the time from different setsockopt calls.
    linger: AtomicU64,
    bound_dev_if: AtomicU32,
    pub priority: AtomicU32,
    pub mark: AtomicU32,
    /// SO_INCOMING_CPU: the CPU that last received for it, or the one
    /// setsockopt named; -1 none (Linux sk_incoming_cpu, WRITE_ONCE /
    /// READ_ONCE): a hint lookups prefer a socket by
    incoming_cpu: AtomicI32,
    /// Datagrams dropped on a full receive queue
    pub drops: AtomicU32,
    /// sockfs inode number (0 until the file exists)
    pub ino: AtomicU64,
    /// The sockfs inode's permission bits, kept by its setattr (Linux
    /// SOCK_INODE(sk_socket)->i_mode): a bound AF_UNIX file gets them
    pub mode: AtomicU16,
    /// Error queue (IP_RECVERR, MSG_ERRQUEUE; Linux sk_error_queue)
    /// and its memory charge
    errq: crate::sync::Spinlock<ErrQueue>,
    /// O_ASYNC files of the socket (Linux socket_wq.fasync_list)
    pub fasync: FasyncList,
    /// The socket file's owner (F_SETOWN; Linux sk->sk_socket->file's
    /// f_owner), set with the file: SIGURG goes to it
    pub fown: spin::Once<alloc::sync::Arc<crate::io::fasync::FOwner>>,
    /// `wqf` bits
    wq_flags: AtomicU32,
    /// In its namespace's INUSE_ALL: `INUSE_*` (`inuse_start`,
    /// `inuse_end`)
    inuse: AtomicU8,
    /// SO_PEEK_OFF: where the next MSG_PEEK reads from, -1 when off
    /// (Linux sk_peek_off; READ_ONCE/WRITE_ONCE, no lock)
    pub peek_off: AtomicI32,
    /// Classic/eBPF socket filter and `SO_LOCK_FILTER` state (Linux
    /// `sk->sk_filter` + `SOCK_FILTER_LOCKED`). Spin RwLock leaf: readers
    /// clone the `Arc` and drop the guard before executing the filter;
    /// writers drop the replaced `Arc` after unlock.
    pub filter: crate::sync::SpinRwLock<FilterSlot>,
    /// Optional dual-stack parent socket to forward wakeups to (set once on
    /// internal IPv4 shadow sockets created by AF_INET6 dual-stack sockets).
    wake_peer: spin::Once<Weak<dyn crate::net::socket::ProtoOps>>,
}

/// `Sock.inuse`: not counted yet, counted, counted no more (for good)
const INUSE_NOT_YET: u8 = 0;
const INUSE_COUNTED: u8 = 1;
const INUSE_ENDED: u8 = 2;

impl Drop for Sock {
    /// A socket whose protocol never called `inuse_end` (one Linux
    /// frees from an RCU callback, as netlink, or one never released)
    /// leaves the count here
    fn drop(&mut self) {
        self.inuse_end();
    }
}

impl Sock {
    /// New socket state in `net`, created by the current task; counted
    /// in its namespace while it lives (Linux sk_alloc's sock_inuse_add)
    pub fn new(net: NetRef, family: u16, stype: i32, protocol: i32) -> Self {
        Self::with_cred(net, family, stype, protocol, crate::task::current_cred())
    }

    /// `new`, created by a task with `cred`
    pub fn with_cred(net: NetRef, family: u16, stype: i32, protocol: i32, cred: Cred) -> Self {
        let s = Self::uncounted(net, family, stype, protocol, cred);
        s.inuse_start();
        s
    }

    /// Counted from now on, once (Linux sk_alloc, or sk_clone_lock for
    /// a TCP child, which Linux makes only when its handshake completes)
    pub fn inuse_start(&self) {
        if self
            .inuse
            .compare_exchange(
                INUSE_NOT_YET,
                INUSE_COUNTED,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            self.net.mib.inuse_add(crate::net::mib::INUSE_ALL, true);
        }
    }

    /// Its last reference went (Linux __sk_free's sock_inuse_add, run
    /// at sk_free before the memory's RCU-deferred release with
    /// SOCK_RCU_FREE): out of the count, once, never counted again. hk's
    /// table references are released a grace period after unhashing,
    /// so the protocols call `free` where Linux drops the last
    /// sk_refcnt (datagram release, TCP destroy of an orphan), and this
    /// runs then or as the last skb in flight goes
    pub(super) fn inuse_end(&self) {
        if self.inuse.swap(INUSE_ENDED, Ordering::Relaxed) == INUSE_COUNTED {
            self.net.mib.inuse_add(crate::net::mib::INUSE_ALL, false);
        }
    }

    /// Whether it is counted in its namespace
    #[cfg(test)]
    pub fn in_use(&self) -> bool {
        self.inuse.load(Ordering::Relaxed) == INUSE_COUNTED
    }

    /// `with_cred`, not yet counted
    fn uncounted(net: NetRef, family: u16, stype: i32, protocol: i32, cred: Cred) -> Self {
        Self {
            family,
            stype,
            protocol,
            net,
            cred,
            wq: WaitQueue::new(),
            err: AtomicI32::new(0),
            shutdown: AtomicU8::new(0),
            rcvbuf: AtomicU32::new(BUF_DEFAULT),
            sndbuf: AtomicU32::new(BUF_DEFAULT),
            wmem_alloc: AtomicUsize::new(1),
            freed: AtomicBool::new(false),
            rcvlowat: AtomicI32::new(1),
            rcvtimeo: AtomicU64::new(TIMEO_FOREVER),
            sndtimeo: AtomicU64::new(TIMEO_FOREVER),
            flags: AtomicU32::new(0),
            linger: AtomicU64::new(0),
            bound_dev_if: AtomicU32::new(0),
            priority: AtomicU32::new(0),
            mark: AtomicU32::new(0),
            incoming_cpu: AtomicI32::new(-1),
            drops: AtomicU32::new(0),
            ino: AtomicU64::new(0),
            mode: AtomicU16::new(super::socket::SOCK_MODE),
            errq: crate::sync::Spinlock::new(ErrQueue::new()),
            fasync: FasyncList::new(),
            fown: spin::Once::new(),
            wq_flags: AtomicU32::new(0),
            inuse: AtomicU8::new(INUSE_NOT_YET),
            peek_off: AtomicI32::new(-1),
            filter: crate::sync::SpinRwLock::new(FilterSlot {
                prog: None,
                locked: false,
            }),
            wake_peer: spin::Once::new(),
        }
    }

    /// Register a dual-stack parent socket whose waitqueue mirrors wakeups on
    /// this shadow IPv4 socket (lockless `spin::Once`).
    pub fn set_wake_peer(&self, peer: Weak<dyn crate::net::socket::ProtoOps>) {
        self.wake_peer.call_once(|| peer);
    }

    /// The flow keys of this socket's output lookups (Linux
    /// flowi4_init_output's sk_mark and sk_uid: the socket inode's
    /// owner, the creator's fsuid), with `proto` and the ports
    pub fn out_key(&self, proto: u8, sport: u16, dport: u16) -> crate::net::inet::route::OutKey {
        crate::net::inet::route::OutKey {
            tos: 0,
            mark: self.mark.load(Ordering::Relaxed),
            uid: self.cred.fsuid,
            proto,
            sport,
            dport,
            anysrc: false,
        }
    }

    /// A child (accept) inheriting the listener's options and owner
    /// (Linux sk_clone_lock: sk_uid comes from the listener, never from
    /// whatever task runs the receive path); not counted until
    /// `inuse_start`
    pub fn clone_from(p: &Sock) -> Self {
        let cred = p.cred.clone();
        let mut s = Self::uncounted(p.net.clone(), p.family, p.stype, p.protocol, cred);
        s.rcvbuf.store(p.rcvbuf(), Ordering::Relaxed);
        s.sndbuf.store(p.sndbuf(), Ordering::Relaxed);
        s.rcvtimeo
            .store(p.rcvtimeo.load(Ordering::Relaxed), Ordering::Relaxed);
        s.sndtimeo
            .store(p.sndtimeo.load(Ordering::Relaxed), Ordering::Relaxed);
        let inherit = p.flags.load(Ordering::Relaxed) & !sf::ACCEPTCONN;
        s.flags.store(inherit, Ordering::Relaxed);
        s.linger
            .store(p.linger.load(Ordering::Relaxed), Ordering::Relaxed);
        s.bound_dev_if.store(p.bound_dev_if(), Ordering::Relaxed);
        s.peek_off
            .store(p.peek_off.load(Ordering::Relaxed), Ordering::Relaxed);
        s.incoming_cpu_update();
        // Linux sk_clone_lock: accepted child inherits listener's filter.
        *s.filter.get_mut() = p.filter.read().clone();
        s
    }

    /// Clone the attached socket filter, if any, without holding the lock
    /// across filter execution.
    pub fn filter_clone(&self) -> Option<Arc<crate::net::core::filter::Filter>> {
        self.filter.read().prog.clone()
    }

    /// Whether a socket filter is currently attached.
    pub fn has_filter(&self) -> bool {
        self.filter.read().prog.is_some()
    }

    /// Whether `SO_LOCK_FILTER` has locked this socket's filter.
    pub fn filter_locked(&self) -> bool {
        self.filter.read().locked
    }

    /// `SO_LOCK_FILTER`: once locked, unlocking returns `EPERM` and
    /// concurrent calls cannot clear the lock bit.
    pub fn lock_filter(&self, lock: bool) -> Result<(), KernelError> {
        let mut slot = self.filter.write();
        if !lock && slot.locked {
            return Err(KernelError::NotPermitted);
        }
        if lock {
            slot.locked = true;
        }
        Ok(())
    }

    /// Run any attached classic or eBPF socket filter (`SO_ATTACH_FILTER` /
    /// `SO_ATTACH_BPF`) against `skb` (Linux `sk_filter_trim_cap`): returns
    /// `false` to drop (`res == 0`), otherwise trims `skb` to `max(cap, res)`
    /// when smaller than `skb.len()`.
    pub fn filter_trim_cap(
        &self,
        skb: &mut crate::net::skb::SkBuff,
        cap: usize,
        protocol: u16,
    ) -> bool {
        let filter = self.filter_clone();
        let Some(f) = filter else {
            return true;
        };
        let data = skb.view();
        let (frame, net_off) = match (skb.mac_view(), skb.network_view()) {
            (Some(mac), Some(nh)) => (mac, mac.len().saturating_sub(nh.len())),
            (Some(mac), None) => (mac, 0),
            (None, Some(nh)) => (nh, 0),
            (None, None) => (data, 0),
        };
        let ifindex = skb.dev.as_ref().map_or(0, |d| d.ifindex());
        let res = f.run(&crate::net::core::filter::Ctx {
            data,
            frame,
            net_off,
            protocol,
            pkt_type: skb.pkt_type.num(),
            ifindex,
            ingress_ifindex: ifindex,
            hatype: skb.dev.as_ref().map_or(0, |d| d.link().dev_type),
            mark: skb.mark,
            priority: skb.priority,
            ..Default::default()
        });
        if res == 0 {
            return false;
        }
        let keep = (res as usize).max(cap);
        if keep < data.len() {
            skb.set_len(keep);
        }
        true
    }

    pub fn flag(&self, f: u32) -> bool {
        self.flags.load(Ordering::Acquire) & f != 0
    }

    /// Atomically update `SO_TIMESTAMP` / `SO_TIMESTAMPNS` flags in one CAS
    /// (switching either off clears both, switching one on sets it and clears
    /// the other).
    pub fn set_timestamp_flag(&self, ns: bool, on: bool) {
        let _ = self
            .flags
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let mut next = cur & !(sf::TIMESTAMP | sf::TIMESTAMPNS);
                if on {
                    next |= if ns { sf::TIMESTAMPNS } else { sf::TIMESTAMP };
                }
                Some(next)
            });
    }

    pub fn set_flag(&self, f: u32, on: bool) {
        if on {
            self.flags.fetch_or(f, Ordering::AcqRel);
        } else {
            self.flags.fetch_and(!f, Ordering::AcqRel);
        }
    }

    pub fn incoming_cpu(&self) -> i32 {
        self.incoming_cpu.load(Ordering::Relaxed)
    }

    pub fn set_incoming_cpu(&self, cpu: i32) {
        self.incoming_cpu.store(cpu, Ordering::Relaxed);
    }

    /// Its packets come in on this CPU (Linux
    /// sk_incoming_cpu_update): written only when it changed, so a
    /// steady flow keeps the cache line shared
    pub fn incoming_cpu_update(&self) {
        let cpu = this_cpu();
        if self.incoming_cpu() != cpu {
            self.set_incoming_cpu(cpu);
        }
    }

    /// It prefers packets of this CPU (Linux compute_score's
    /// sk_incoming_cpu == raw_smp_processor_id())
    pub fn on_incoming_cpu(&self) -> bool {
        self.incoming_cpu() == this_cpu()
    }

    /// Linux sk_set_peek_off
    pub fn set_peek_off(&self, val: i32) {
        self.peek_off.store(val, Ordering::Relaxed);
    }

    /// Where a read with `flags` starts (Linux sk_peek_offset): the
    /// peek offset for MSG_PEEK (-1 when off), else 0
    pub fn peek_offset(&self, flags: i32) -> i32 {
        if flags & crate::net::msg::MSG_PEEK != 0 {
            return self.peek_off.load(Ordering::Relaxed);
        }
        0
    }

    /// `n` bytes were consumed: an enabled offset moves back by them,
    /// not below 0 (Linux sk_peek_offset_bwd). Uses CAS so a concurrent
    /// `SO_PEEK_OFF(-1)` cannot be clobbered and concurrent UDP `recvmsg`
    /// calls do not lose updates.
    pub fn peek_offset_bwd(&self, n: i32) {
        let _ = self
            .peek_off
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |off| {
                (off >= 0).then(|| off.wrapping_sub(n).max(0))
            });
    }

    /// `n` bytes were peeked: an enabled offset moves past them (Linux
    /// sk_peek_offset_fwd)
    pub fn peek_offset_fwd(&self, n: i32) {
        self.peek_offset_bwd(n.wrapping_neg());
    }

    /// Record an asynchronous error and report it (Linux
    /// sk_error_report)
    pub fn set_err(&self, e: KernelError) {
        self.err.store(e as i32, Ordering::Release);
        self.error_report();
    }

    pub fn has_err(&self) -> bool {
        self.err.load(Ordering::Acquire) != 0
    }

    /// Set the pending error without a wakeup (callers report later)
    pub fn store_err(&self, errno: u32) {
        self.err.store(errno as i32, Ordering::Release);
    }

    /// POLLERR condition (Linux datagram_poll): a pending error or a
    /// queued extended error
    pub fn err_pending(&self) -> bool {
        self.has_err() || !self.errq.lock().q.is_empty()
    }

    /// Queue an extended error, an skb built by the caller with
    /// `SkbCb::Exterr` (Linux sock_queue_err_skb): dropped when it would
    /// exceed the receive buffer
    pub fn queue_err(&self, skb: Box<SkBuff>) -> bool {
        let ts = skb.truesize();
        let rcvbuf = self.rcvbuf() as usize;
        {
            let mut eq = self.errq.lock();
            if eq.mem + ts >= rcvbuf {
                drop(eq);
                drop(skb);
                return false;
            }
            eq.mem += ts;
            eq.q.push_back(skb);
        }
        self.error_report();
        true
    }

    /// Take the oldest extended error (Linux sock_dequeue_err_skb): the
    /// pending error follows the next queued ICMP error, or is cleared
    /// when the taken one was an ICMP error and no other follows
    pub fn dequeue_err(&self) -> Option<Box<SkBuff>> {
        let (skb, next) = {
            let mut eq = self.errq.lock();
            let skb = eq.q.pop_front()?;
            eq.mem = eq.mem.saturating_sub(skb.truesize());
            let next = eq.q.front().map(|n| {
                let e = exterr(n);
                (e.origin, e.errno)
            });
            (skb, next)
        };
        match next {
            Some((EE_ORIGIN_ICMP, errno)) => self.store_err(errno),
            _ if exterr(&skb).origin == EE_ORIGIN_ICMP => self.store_err(0),
            _ => {}
        }
        if next.is_some() {
            self.error_report();
        }
        Some(skb)
    }

    /// Drop all queued extended errors (close), uncharging exactly what
    /// was taken; they are freed after the queue lock
    pub fn purge_err(&self) {
        let q = {
            let mut eq = self.errq.lock();
            eq.mem = 0;
            core::mem::take(&mut eq.q)
        };
        drop(q);
    }

    /// Take the pending error (Linux sock_error)
    pub fn take_err(&self) -> Option<KernelError> {
        let e = self.err.swap(0, Ordering::AcqRel);
        if e == 0 {
            None
        } else {
            Some(KernelError::from_errno(e).unwrap_or(KernelError::Io))
        }
    }

    /// Pending error as a positive errno, cleared (SO_ERROR)
    pub fn take_errno(&self) -> i32 {
        self.err.swap(0, Ordering::AcqRel)
    }

    pub fn shutdown(&self) -> u8 {
        self.shutdown.load(Ordering::Acquire)
    }

    /// Reset after a disconnect (Linux tcp_disconnect)
    pub fn clear_shutdown(&self) {
        self.shutdown.store(0, Ordering::Release);
    }

    /// Set shutdown bits without a wakeup (callers holding a protocol
    /// lock wake after dropping it)
    pub fn or_shutdown(&self, how: u8) {
        self.shutdown.fetch_or(how, Ordering::AcqRel);
    }

    pub fn set_shutdown(&self, how: u8) {
        self.shutdown.fetch_or(how, Ordering::AcqRel);
        self.wq.wake_all();
    }

    pub fn rcvbuf(&self) -> u32 {
        self.rcvbuf.load(Ordering::Acquire)
    }

    pub fn sndbuf(&self) -> u32 {
        self.sndbuf.load(Ordering::Acquire)
    }

    /// SO_RCVBUF: Linux doubles the request (for bookkeeping overhead),
    /// caps it at rmem_max unless `force`, floors it at SOCK_MIN_RCVBUF;
    /// no wakeup (Linux __sock_set_rcvbuf)
    pub fn set_rcvbuf(&self, v: i32, force: bool) {
        self.rcvbuf
            .store(buf_size(v, force, MIN_RCVBUF), Ordering::Release);
        self.set_flag(sf::RCVBUF_LOCK, true);
    }

    /// SO_SNDBUF: as SO_RCVBUF; writers may have room now (Linux
    /// sk_write_space)
    pub fn set_sndbuf(&self, v: i32, force: bool) {
        self.sndbuf
            .store(buf_size(v, force, MIN_SNDBUF), Ordering::Release);
        self.set_flag(sf::SNDBUF_LOCK, true);
        self.write_space();
    }

    /// A protocol's initial buffers (Linux tcp_init_sock: tcp_rmem[1],
    /// tcp_wmem[1])
    pub fn init_bufs(&self, rcv: u32, snd: u32) {
        self.rcvbuf.store(rcv, Ordering::Release);
        self.sndbuf.store(snd, Ordering::Release);
    }

    /// A protocol tuned the receive buffer from `old` to `new` (Linux
    /// WRITE_ONCE(sk->sk_rcvbuf) under the socket lock): unless
    /// SO_RCVBUF changed it meanwhile, which wins
    pub fn tune_rcvbuf(&self, old: u32, new: u32) {
        let _ = self
            .rcvbuf
            .compare_exchange(old, new, Ordering::AcqRel, Ordering::Relaxed);
    }

    /// As `tune_rcvbuf`, the send buffer (Linux tcp_sndbuf_expand,
    /// sk_stream_moderate_sndbuf)
    pub fn tune_sndbuf(&self, old: u32, new: u32) {
        let _ = self
            .sndbuf
            .compare_exchange(old, new, Ordering::AcqRel, Ordering::Relaxed);
    }

    pub fn rcvlowat(&self) -> i32 {
        self.rcvlowat.load(Ordering::Acquire)
    }

    /// SO_RCVLOWAT: negative = INT_MAX, 0 = 1 (Linux sk_setsockopt); no
    /// wakeup (TCP's own makes one)
    pub fn set_rcvlowat(&self, v: i32) {
        let v = if v < 0 { i32::MAX } else { v.max(1) };
        self.rcvlowat.store(v, Ordering::Release);
    }

    /// SO_LINGER: the time in seconds when switched on (one atomic
    /// snapshot of both), `LINGER_MAX` for a wait without limit
    pub fn linger(&self) -> Option<u64> {
        let v = self.linger.load(Ordering::Acquire);
        (v & LINGER_ON != 0).then_some(v & !LINGER_ON)
    }

    /// SO_LINGER (l_onoff, l_linger) as getsockopt gives them
    pub fn linger_opt(&self) -> (bool, i32) {
        let v = self.linger.load(Ordering::Acquire);
        (v & LINGER_ON != 0, v as i32)
    }

    /// Set SO_LINGER (Linux sk_setsockopt): switched off, the time
    /// stays; a negative one has no limit
    pub fn set_linger(&self, on: bool, secs: i32) {
        if on {
            let secs = u64::try_from(secs).unwrap_or(LINGER_MAX);
            self.linger.store(LINGER_ON | secs, Ordering::Release);
        } else {
            self.linger.fetch_and(!LINGER_ON, Ordering::AcqRel);
        }
    }

    pub fn bound_dev_if(&self) -> u32 {
        self.bound_dev_if.load(Ordering::Acquire)
    }

    pub fn set_bound_dev_if(&self, i: u32) {
        self.bound_dev_if.store(i, Ordering::Release);
    }

    /// Atomically bind `bound_dev_if` when `privileged` (`CAP_NET_RAW`) or
    /// currently unbound (`0`), closing the check-then-act race on unprivileged
    /// concurrent `SO_BINDTODEVICE`.
    pub fn try_set_bound_dev_if(&self, i: u32, privileged: bool) -> bool {
        if privileged {
            self.bound_dev_if.store(i, Ordering::Release);
            return true;
        }
        self.bound_dev_if
            .compare_exchange(0, i, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub fn rcvtimeo(&self) -> u64 {
        self.rcvtimeo.load(Ordering::Acquire)
    }

    pub fn sndtimeo(&self) -> u64 {
        self.sndtimeo.load(Ordering::Acquire)
    }

    pub fn set_timeo(&self, rcv: bool, ns: u64) {
        let t = if rcv { &self.rcvtimeo } else { &self.sndtimeo };
        t.store(ns, Ordering::Release);
    }

    /// Effective receive timeout of one call (Linux sock_rcvtimeo):
    /// 0 when non-blocking
    pub fn rcv_timeo(&self, nonblock: bool) -> u64 {
        if nonblock { 0 } else { self.rcvtimeo() }
    }

    pub fn snd_timeo(&self, nonblock: bool) -> u64 {
        if nonblock { 0 } else { self.sndtimeo() }
    }

    /// Linux sock_def_readable: wakes pollers/waiters for read events.
    pub fn data_ready(&self) {
        self.wq
            .wake_poll(u32::from(POLLIN | POLLPRI | POLLRDNORM | POLLRDBAND));
        self.wake_async(WakeHow::WaitData, POLL_IN);
        if let Some(p) = self.wake_peer.get().and_then(Weak::upgrade) {
            p.sk().data_ready();
        }
    }

    /// Linux sock_def_write_space / unix_write_space (the caller found
    /// the socket writable)
    pub fn write_space(&self) {
        self.wq
            .wake_poll(u32::from(POLLOUT | POLLWRNORM | POLLWRBAND));
        self.wake_async(WakeHow::Space, POLL_OUT);
        if let Some(p) = self.wake_peer.get().and_then(Weak::upgrade) {
            p.sk().write_space();
        }
    }

    /// Linux sk_stream_write_space: as `write_space`, no SIGIO once
    /// sending is shut down
    pub fn stream_write_space(&self) {
        if self.shutdown() & SEND_SHUTDOWN != 0 {
            self.wq
                .wake_poll(u32::from(POLLOUT | POLLWRNORM | POLLWRBAND));
            if let Some(p) = self.wake_peer.get().and_then(Weak::upgrade) {
                p.sk().stream_write_space();
            }
        } else {
            self.write_space();
        }
    }

    /// Linux sock_def_wakeup
    pub fn state_change(&self) {
        self.wq.wake_all();
        if let Some(p) = self.wake_peer.get().and_then(Weak::upgrade) {
            p.sk().state_change();
        }
    }

    /// Linux sock_def_error_report
    pub fn error_report(&self) {
        self.wq.wake_poll(u32::from(POLLERR));
        self.wake_async(WakeHow::Io, POLL_ERR);
        if let Some(p) = self.wake_peer.get().and_then(Weak::upgrade) {
            p.sk().error_report();
        }
    }

    /// SIGIO to the O_ASYNC files for `band` (a POLL_* code) under rule
    /// `how` (Linux sk_wake_async / sock_wake_async): any context but
    /// hardirq, spin locks held or not (`kill_fasync`)
    pub fn wake_async(&self, how: WakeHow, band: i32) {
        if !self.fasync.armed() {
            return;
        }
        let skip = match how {
            WakeHow::Io => false,
            WakeHow::WaitData => self.wq_flags.load(Ordering::Acquire) & wqf::WAITDATA != 0,
            WakeHow::Space => {
                self.wq_flags.fetch_and(!wqf::NOSPACE, Ordering::AcqRel) & wqf::NOSPACE == 0
            }
        };
        if !skip {
            kill_fasync(&self.fasync, crate::signal::SIGIO, band);
        }
    }

    /// Linux sk_send_sigurg: SIGURG to the file's owner, then, if it
    /// has one, to the O_ASYNC files that chose a signal (SOCK_WAKE_URG)
    pub fn send_sigurg(&self) {
        if let Some(o) = self.fown.get()
            && crate::io::fasync::send_sigurg(o)
        {
            kill_fasync(
                &self.fasync,
                crate::signal::SIGURG,
                crate::io::fasync::POLL_PRI,
            );
        }
        if let Some(p) = self.wake_peer.get().and_then(Weak::upgrade) {
            p.sk().send_sigurg();
        }
    }

    /// Poll found the socket unwritable: the next `write_space` raises
    /// SIGIO (Linux tcp_poll / unix_dgram_poll sk_set_bit(NOSPACE))
    pub fn set_nospace(&self) {
        self.wq_flags.fetch_or(wqf::NOSPACE, Ordering::AcqRel);
    }

    /// A sender found no room with `timeo` left: one that will not wait
    /// (0) sets NOSPACE, one about to sleep clears it (Linux
    /// sk_stream_wait_memory, sock_alloc_send_pskb / sock_wait_for_wmem)
    pub fn send_nospace(&self, timeo: u64) {
        if timeo == 0 {
            self.set_nospace();
        } else {
            self.wq_flags.fetch_and(!wqf::NOSPACE, Ordering::AcqRel);
        }
    }

    /// Wait for data until `cond()` with WAITDATA set (Linux sk_wait_data
    /// / unix_stream_data_wait): no SIGIO for data a sleeping reader
    /// takes
    #[track_caller]
    pub fn wait_data<F: FnMut() -> bool>(&self, timeo: u64, cond: F) -> Result<u64, KernelError> {
        if timeo == 0 {
            return self.wait(timeo, cond);
        }
        self.wq_flags.fetch_or(wqf::WAITDATA, Ordering::AcqRel);
        let r = self.wait(timeo, cond);
        self.wq_flags.fetch_and(!wqf::WAITDATA, Ordering::AcqRel);
        r
    }

    /// Wait on this socket's queue until `cond()` (`wait_on`)
    #[track_caller]
    pub fn wait<F: FnMut() -> bool>(&self, timeo: u64, cond: F) -> Result<u64, KernelError> {
        crate::sync::might_sleep();
        wait_on(&self.wq, timeo, cond)
    }
}

/// Wait on `wq` until `cond()` (Linux sk_wait_event + sock_intr_errno):
/// `timeo` ns (0 = do not wait: EAGAIN; `TIMEO_FOREVER`). Returns the
/// time left. A timeout is EAGAIN; a signal is ERESTARTSYS when waiting
/// forever, EINTR with a socket timeout (never restarted, like Linux).
/// `wq` may belong to another socket (AF_UNIX waits for room in its
/// peer's queue); the caller keeps that socket alive.
pub fn wait_on<F: FnMut() -> bool>(
    wq: &WaitQueue,
    timeo: u64,
    mut cond: F,
) -> Result<u64, KernelError> {
    if cond() {
        return Ok(timeo);
    }
    if timeo == 0 {
        return Err(KernelError::WouldBlock);
    }
    if timeo == TIMEO_FOREVER {
        return match wq.wait_event_interruptible(&mut cond) {
            Ok(()) => Ok(timeo),
            Err(_) => Err(KernelError::RestartSys),
        };
    }
    let deadline = crate::time::monotonic_ns().saturating_add(timeo);
    let mono = crate::time::hrtimer::HrClock::Monotonic;
    match wq.wait_event_interruptible_deadline(&mut cond, Some(deadline), mono) {
        Ok(true) => Ok(deadline.saturating_sub(crate::time::monotonic_ns()).max(1)),
        Ok(false) => Err(KernelError::WouldBlock),
        Err(_) => Err(KernelError::Interrupted),
    }
}

/// Linux __sock_set_rcvbuf/sndbuf size rule
fn buf_size(v: i32, force: bool, min: u32) -> u32 {
    // Linux: min_t(u32, val, sysctl_*mem_max) treats negatives as huge
    let v = if force {
        v.max(0) as u32
    } else {
        (v as u32).min(BUF_MAX)
    };
    let v = v.min(i32::MAX as u32 / 2);
    (v * 2).max(min)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buf_sizes() {
        assert_eq!(buf_size(0, false, MIN_RCVBUF), MIN_RCVBUF);
        assert_eq!(buf_size(4096, false, MIN_RCVBUF), 8192);
        assert_eq!(buf_size(-1, false, MIN_RCVBUF), BUF_MAX * 2);
        assert_eq!(buf_size(i32::MAX, false, MIN_SNDBUF), BUF_MAX * 2);
        assert_eq!(buf_size(-5, true, MIN_RCVBUF), MIN_RCVBUF);
        assert_eq!(
            buf_size(i32::MAX, true, MIN_RCVBUF),
            (i32::MAX as u32 / 2) * 2
        );
    }
}
