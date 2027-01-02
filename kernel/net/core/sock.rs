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
//! error queue `errq` (`sync::Spinlock<ErrQueue>`, a leaf, thread only: the
//! skbs are built before it and freed after it). Wakeups
//! (`data_ready`, `write_space`, `state_change`, `error_report`) run
//! in thread context, where Linux makes them (TCP's under its socket
//! lock, either level): they also send the O_ASYNC owners' SIGIO
//! (`wake_async`, Linux sk_wake_async; `fasync`, RCU, spin locks held
//! or not).

use crate::util::kmem::TryReserveExt;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use crate::io::fasync::{FasyncList, POLL_ERR, POLL_IN, POLL_OUT, kill_fasync};
use crate::io::poll::{
    POLLERR, POLLIN, POLLOUT, POLLPRI, POLLRDBAND, POLLRDNORM, POLLWRBAND, POLLWRNORM,
};
use crate::net::NetRef;
use crate::net::core::skb::{SkBuff, SkbHead};
use crate::net::socket::{AF_INET, AF_INET6, AF_UNIX, OptIn, OptOut, ProtoOps, SOCK_STREAM};
use crate::sync::waitqueue::WaitQueue;
use crate::task::Cred;
use crate::uaccess::{UserPtr, copy_to_user, get_user};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use crate::util::string::until_nul;

/// Linux rmem_default / wmem_default
const BUF_DEFAULT: u32 = 212_992;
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
struct FilterSlot {
    prog: Option<Arc<crate::net::core::filter::Filter>>,
    locked: bool,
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

use crate::net::errqueue::{EE_ORIGIN_ICMP, EE_ORIGIN_ICMP6, exterr};

/// Family-neutral output routing flow metadata of a socket (Linux
/// `flowi4_init_output` / `flowi6` common fields: TOS/traffic-class,
/// `SO_MARK`, owner UID, protocol, ports, and `FLOWI_FLAG_ANYSRC`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutKey {
    /// IPv4 TOS / IPv6 Traffic Class
    pub tos: u8,
    pub mark: u32,
    pub uid: u32,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    /// `saddr` may be an address that is not local (Linux
    /// `FLOWI_FLAG_ANYSRC`: `IP_TRANSPARENT`, `IP_HDRINCL`)
    pub anysrc: bool,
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
    pub cred: Arc<Cred>,
    /// Socket lock (Linux `sk_lock`, sleeping owner + `slock` spinlock), with
    /// per-family lockdep classes (`sk_lock` / `sk_slock`, Linux
    /// `af_family_keys` / `af_family_slock_keys`).
    pub lock: crate::net::core::sock_lock::SockLock,
    /// Readers, writers, connect/accept waiters and pollers
    pub wq: WaitQueue,
    /// Receive queue (Linux `sk_receive_queue`), with a per-family lockdep
    /// class (`sk_rxq`, matching Linux `af_family_slock_keys` separation).
    pub rxq: crate::net::core::skb::SkbOwnedQueue,
    /// Receive buffer bytes charged (Linux `sk_rmem_alloc`).
    rmem_alloc: AtomicUsize,
    /// Pending error (positive errno; SO_ERROR reads and clears)
    err: AtomicI32,
    shutdown: AtomicU8,
    rcvbuf: AtomicU32,
    sndbuf: AtomicU32,
    /// Truesize of its skbs in flight, and one for the socket until
    /// `free` (Linux sk_wmem_alloc, `net/core/wmem.rs`)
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
    /// `sk->sk_filter` + `SOCK_FILTER_LOCKED`). `SpinRwLock` leaf: readers
    /// clone the `Arc` and drop the guard before executing the filter;
    /// writers drop the replaced `Arc` after unlock.
    filter: crate::sync::SpinRwLock<FilterSlot>,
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
        Self::with_cred(
            net,
            family,
            stype,
            protocol,
            crate::task::current_cred_arc(),
        )
    }

    /// `new`, created by a task with `cred`
    pub fn with_cred(net: NetRef, family: u16, stype: i32, protocol: i32, cred: Arc<Cred>) -> Self {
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
    fn uncounted(net: NetRef, family: u16, stype: i32, protocol: i32, cred: Arc<Cred>) -> Self {
        Self {
            family,
            stype,
            protocol,
            net,
            cred,
            lock: crate::net::core::sock_lock::SockLock::new_with_class(
                crate::sync::lockdep::Class::from_named("sk_lock", u64::from(family)),
                crate::sync::lockdep::Class::from_named("sk_slock", u64::from(family)),
            ),
            wq: WaitQueue::new(),
            rxq: crate::net::core::skb::SkbOwnedQueue::new_with_class(
                crate::sync::lockdep::Class::from_named("sk_rxq", u64::from(family)),
            ),
            rmem_alloc: AtomicUsize::new(0),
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
            mode: AtomicU16::new(crate::net::socket::SOCK_MODE),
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
        }
    }

    /// The family-neutral flow keys of this socket's output lookups (Linux
    /// `flowi4_init_output` / `flowi6`'s `sk_mark` and `sk_uid`: the socket
    /// inode's owner, the creator's fsuid), with `proto` and the ports.
    pub fn out_key(&self, proto: u8, sport: u16, dport: u16) -> OutKey {
        OutKey {
            tos: 0,
            mark: self.mark.load(Ordering::Relaxed),
            uid: self.cred.fsuid.raw(),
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
        s.mark
            .store(p.mark.load(Ordering::Relaxed), Ordering::Relaxed);
        s.priority
            .store(p.priority.load(Ordering::Relaxed), Ordering::Relaxed);
        s.peek_off
            .store(p.peek_off.load(Ordering::Relaxed), Ordering::Relaxed);
        s.incoming_cpu_update();
        // Linux sk_clone_lock: accepted child inherits listener's filter.
        *s.filter.get_mut() = p.filter.read().clone();
        s
    }

    /// Receive buffer bytes charged (Linux `sk_rmem_alloc`).
    pub fn rmem(&self) -> usize {
        self.rmem_alloc.load(Ordering::Relaxed)
    }

    /// Receive buffer bytes charged with `Acquire` ordering (for admission checks).
    pub fn rmem_acquire(&self) -> usize {
        self.rmem_alloc.load(Ordering::Acquire)
    }

    /// Charge `n` bytes to `sk_rmem_alloc`, returning the previous count.
    pub fn rmem_add(&self, n: usize) -> usize {
        self.rmem_alloc.fetch_add(n, Ordering::AcqRel)
    }

    /// Uncharge `n` bytes from `sk_rmem_alloc`.
    pub fn rmem_sub(&self, n: usize) {
        self.rmem_alloc.fetch_sub(n, Ordering::AcqRel);
    }

    /// Publish an authoritative receive-memory total (used by TCP's receive
    /// accounting under `Sock.lock`).
    pub fn set_rmem(&self, n: usize) {
        self.rmem_alloc.store(n, Ordering::Release);
    }

    /// True if `self.rxq` holds no queued skbs.
    pub fn rxq_is_empty(&self) -> bool {
        self.rxq.is_empty()
    }

    /// Payload length of the first skb on `self.rxq` (Linux `first_packet_length`).
    pub fn rxq_inq(&self) -> usize {
        self.rxq
            .lock()
            .first()
            .map_or(0, crate::net::core::skb::SkBuff::len)
    }

    /// Whether `rmem_alloc < rcvbuf` (Linux `packet_rcv` / netlink admission check).
    pub fn rxq_has_room(&self) -> bool {
        self.rmem_acquire() < self.rcvbuf() as usize
    }

    /// Charge `skb.truesize()` to `rmem_alloc`, append `skb` to `self.rxq`,
    /// and wake readers (`data_ready`).
    pub fn rxq_push(&self, skb: Arc<crate::net::core::skb::SkBuff>) {
        self.rmem_add(skb.truesize());
        self.rxq_enqueue_charged(skb);
    }

    /// Append an already-charged `skb` to `self.rxq` and wake readers (`data_ready`).
    pub fn rxq_enqueue_charged(&self, skb: Arc<crate::net::core::skb::SkBuff>) {
        self.rxq.lock().push_back(skb);
        self.data_ready();
    }

    /// Dequeue the front skb (uncharging its `truesize`), or return a cloned
    /// reference without removing it when `peek` is true.
    pub fn rxq_dequeue(&self, peek: bool) -> Option<Arc<crate::net::core::skb::SkBuff>> {
        if peek {
            return self.rxq.peek();
        }
        let skb = self.rxq.dequeue()?;
        self.rmem_sub(skb.truesize());
        Some(skb)
    }

    /// Purge all queued skbs, uncharging the exact sum of their `truesize`s
    /// and dropping the skbs outside the queue lock.
    pub fn rxq_purge(&self) {
        let q = self.rxq.purge();
        let n: usize = q.iter().map(crate::net::core::skb::SkBuff::truesize).sum();
        if n != 0 {
            self.rmem_sub(n);
        }
        drop(q);
    }

    /// Wait for and dequeue (or peek) one datagram from `self.rxq` (Linux
    /// `__skb_recv_datagram`): returns any pending socket error first,
    /// `WouldBlock` on non-blocking/timeout, or `Ok(None)` when `check_shutdown`
    /// is true and `RCV_SHUTDOWN` is set.
    pub fn rxq_recv(
        &self,
        flags: i32,
        check_shutdown: bool,
    ) -> Result<Option<Arc<crate::net::core::skb::SkBuff>>, KernelError> {
        let mut timeo = self.rcv_timeo(flags & crate::net::msg::MSG_DONTWAIT != 0);
        loop {
            if let Some(e) = self.take_err() {
                return Err(e);
            }
            if let Some(skb) = self.rxq_dequeue(flags & crate::net::msg::MSG_PEEK != 0) {
                return Ok(Some(skb));
            }
            if timeo == 0 {
                return Err(KernelError::WouldBlock);
            }
            if check_shutdown && self.shutdown() & RCV_SHUTDOWN != 0 {
                return Ok(None);
            }
            timeo = self.wait(timeo, || {
                !self.rxq_is_empty()
                    || self.has_err()
                    || (check_shutdown && self.shutdown() & RCV_SHUTDOWN != 0)
            })?;
        }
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
    fn lock_filter(&self, lock: bool) -> Result<(), KernelError> {
        let mut slot = self.filter.write();
        if !lock && slot.locked {
            return Err(KernelError::NotPermitted);
        }
        if lock {
            slot.locked = true;
        }
        Ok(())
    }

    /// Attach (`Some`) or detach (`None`) the socket filter
    /// (`SO_ATTACH_FILTER`, `SO_ATTACH_BPF`, `SO_DETACH_FILTER`), returning
    /// `EPERM` if `SO_LOCK_FILTER` is set. Returns `true` if a filter was
    /// previously attached.
    ///
    /// Both a replaced filter and a rejected `prog` are dropped after the
    /// `SpinRwLock` guard so `Arc` teardown never runs under a spinlock.
    pub fn set_filter(
        &self,
        prog: Option<Arc<crate::net::core::filter::Filter>>,
    ) -> Result<bool, KernelError> {
        let mut slot = self.filter.write();
        if slot.locked {
            drop(slot);
            drop(prog);
            return Err(KernelError::NotPermitted);
        }
        let old = match prog {
            Some(f) => slot.prog.replace(f),
            None => slot.prog.take(),
        };
        drop(slot);
        let had = old.is_some();
        drop(old);
        Ok(had)
    }

    /// Run any attached classic or eBPF socket filter (`SO_ATTACH_FILTER` /
    /// `SO_ATTACH_BPF`) against `skb` (Linux `sk_filter_trim_cap`): returns
    /// `false` to drop (`res == 0`), otherwise trims `skb` to `max(cap, res)`
    /// when smaller than `skb.len()`.
    pub fn filter_trim_cap(
        &self,
        skb: &mut crate::net::core::skb::SkBuff,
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

    /// Update `SO_TIMESTAMP` / `SO_TIMESTAMPNS` flags under `Sock.lock`
    /// (switching either off clears both; switching one on sets the new bit
    /// before clearing the old; atomic bitops preserved because
    /// `UnixSock::listen` sets `sf::ACCEPTCONN` under `UnixSock.st`).
    fn set_timestamp_flag(&self, ns: bool, on: bool) {
        if on {
            let (set, clr) = if ns {
                (sf::TIMESTAMPNS, sf::TIMESTAMP)
            } else {
                (sf::TIMESTAMP, sf::TIMESTAMPNS)
            };
            self.flags.fetch_or(set, Ordering::AcqRel);
            self.flags.fetch_and(!clr, Ordering::AcqRel);
        } else {
            self.flags
                .fetch_and(!(sf::TIMESTAMP | sf::TIMESTAMPNS), Ordering::AcqRel);
        }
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
            Some((EE_ORIGIN_ICMP | EE_ORIGIN_ICMP6, errno)) => self.store_err(errno),
            _ if exterr(&skb).is_icmp() => self.store_err(0),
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

    /// SO_SNDBUF: as SO_RCVBUF; when `wake` is true, notify writers that room
    /// may be available now (Linux `sk_write_space`). TCP passes `wake = false`
    /// and wakes via `TcpSock::release_cb` after `snap.store` publishes the new
    /// `writable` bit.
    fn set_sndbuf(&self, v: i32, force: bool, wake: bool) {
        self.sndbuf
            .store(buf_size(v, force, MIN_SNDBUF), Ordering::Release);
        self.set_flag(sf::SNDBUF_LOCK, true);
        if wake {
            self.write_space();
        }
    }

    /// A protocol's initial buffers (Linux tcp_init_sock: tcp_rmem[1],
    /// tcp_wmem[1])
    pub fn init_bufs(&self, rcv: u32, snd: u32) {
        self.rcvbuf.store(rcv, Ordering::Release);
        self.sndbuf.store(snd, Ordering::Release);
    }

    /// Store a protocol-autotuned receive buffer size under `Sock.lock`
    /// (Linux `WRITE_ONCE(sk->sk_rcvbuf)`).
    pub fn store_rcvbuf(&self, new: u32) {
        self.rcvbuf.store(new, Ordering::Release);
    }

    /// Store a protocol-autotuned send buffer size under `Sock.lock`
    /// (Linux `WRITE_ONCE(sk->sk_sndbuf)`).
    pub fn store_sndbuf(&self, new: u32) {
        self.sndbuf.store(new, Ordering::Release);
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
    fn linger_opt(&self) -> (bool, i32) {
        let v = self.linger.load(Ordering::Acquire);
        (v & LINGER_ON != 0, v as i32)
    }

    /// Set SO_LINGER (Linux sk_setsockopt): switched off, the time
    /// stays; a negative one has no limit
    fn set_linger(&self, on: bool, secs: i32) {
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

    fn rcvtimeo(&self) -> u64 {
        self.rcvtimeo.load(Ordering::Acquire)
    }

    fn sndtimeo(&self) -> u64 {
        self.sndtimeo.load(Ordering::Acquire)
    }

    pub(crate) fn set_timeo(&self, rcv: bool, ns: u64) {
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
    }

    /// Linux sock_def_write_space / unix_write_space (the caller found
    /// the socket writable)
    pub fn write_space(&self) {
        self.wq
            .wake_poll(u32::from(POLLOUT | POLLWRNORM | POLLWRBAND));
        self.wake_async(WakeHow::Space, POLL_OUT);
    }

    /// Linux sk_stream_write_space: as `write_space`, no SIGIO once
    /// sending is shut down
    pub fn stream_write_space(&self) {
        if self.shutdown() & SEND_SHUTDOWN != 0 {
            self.wq
                .wake_poll(u32::from(POLLOUT | POLLWRNORM | POLLWRBAND));
        } else {
            self.write_space();
        }
    }

    /// Linux sock_def_wakeup
    pub fn state_change(&self) {
        self.wq.wake_all();
    }

    /// Linux sock_def_error_report
    pub fn error_report(&self) {
        self.wq.wake_poll(u32::from(POLLERR));
        self.wake_async(WakeHow::Io, POLL_ERR);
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
    }

    /// Poll found the socket unwritable: the next `write_space` raises
    /// SIGIO (Linux tcp_poll / unix_dgram_poll / datagram_poll
    /// sk_set_bit(NOSPACE))
    pub fn set_nospace(&self) {
        self.wq_flags.fetch_or(wqf::NOSPACE, Ordering::AcqRel);
    }

    #[cfg(test)]
    pub fn nospace(&self) -> bool {
        self.wq_flags.load(Ordering::Acquire) & wqf::NOSPACE != 0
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

    /// A sender's wait for room, `timeo` left, until `cond()` (Linux
    /// sock_wait_for_wmem and the loop of sock_alloc_send_pskb around
    /// it, sk_stream_wait_memory): asleep it wants no SIGIO for the
    /// room that wakes it, but one that gives up, out of time or
    /// interrupted, leaves as one that never waited does, with NOSPACE
    /// set for the room that comes later
    #[track_caller]
    pub fn wait_room<F: FnMut() -> bool>(&self, timeo: u64, cond: F) -> Result<u64, KernelError> {
        self.send_nospace(timeo);
        let r = self.wait(timeo, cond);
        if r.is_err() {
            self.set_nospace();
        }
        r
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

/// SOL_SOCKET options (Linux sk_setsockopt / sk_getsockopt)
pub const SOL_SOCKET: i32 = 1;
const SO_DEBUG: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
pub const SO_ERROR: i32 = 4;
const SO_DONTROUTE: i32 = 5;
const SO_BROADCAST: i32 = 6;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
pub const SO_KEEPALIVE: i32 = 9;
const SO_OOBINLINE: i32 = 10;
const SO_NO_CHECK: i32 = 11;
pub const SO_PRIORITY: i32 = 12;
const SO_LINGER: i32 = 13;
const SO_REUSEPORT: i32 = 15;
const SO_PASSCRED: i32 = 16;
pub const SO_PEERCRED: i32 = 17;
pub const SO_RCVLOWAT: i32 = 18;
const SO_SNDLOWAT: i32 = 19;
const SO_RCVTIMEO_OLD: i32 = 20;
const SO_SNDTIMEO_OLD: i32 = 21;
const SO_BINDTODEVICE: i32 = 25;
const SO_ATTACH_FILTER: i32 = 26;
pub const SO_GET_FILTER: i32 = SO_ATTACH_FILTER;
const SO_DETACH_FILTER: i32 = 27;
const SO_INCOMING_CPU: i32 = 49;
const SO_ATTACH_BPF: i32 = 50;
const SO_TIMESTAMP_OLD: i32 = 29;
const SO_ACCEPTCONN: i32 = 30;
const SO_SNDBUFFORCE: i32 = 32;
const SO_RCVBUFFORCE: i32 = 33;
const SO_PASSSEC: i32 = 34;
const SO_TIMESTAMPNS_OLD: i32 = 35;
pub const SO_MARK: i32 = 36;
const SO_PROTOCOL: i32 = 38;
const SO_DOMAIN: i32 = 39;
pub const SO_RXQ_OVFL: i32 = 40;
const SO_PEEK_OFF: i32 = 42;
const SO_LOCK_FILTER: i32 = 44;
const SO_COOKIE: i32 = 57;
pub const SO_PEERGROUPS: i32 = 59;
const SO_PASSPIDFD: i32 = 76;
const SO_PASSRIGHTS: i32 = 83;
pub const SO_INQ: i32 = 84;
pub const SO_RIGHTS_NOTRUNC: i32 = 85;
pub const SO_PEERPIDFD: i32 = 77;
const SO_BINDTOIFINDEX: i32 = 62;
const SO_RCVTIMEO_NEW: i32 = 66;
const SO_SNDTIMEO_NEW: i32 = 67;

/// Boolean SOL_SOCKET options and their flag
fn bool_opt(opt: i32) -> Option<u32> {
    Some(match opt {
        SO_REUSEADDR => sf::REUSEADDR,
        SO_KEEPALIVE => sf::KEEPALIVE,
        SO_BROADCAST => sf::BROADCAST,
        SO_DONTROUTE => sf::DONTROUTE,
        SO_OOBINLINE => sf::OOBINLINE,
        SO_TIMESTAMP_OLD => sf::TIMESTAMP,
        SO_TIMESTAMPNS_OLD => sf::TIMESTAMPNS,
        SO_PASSCRED => sf::PASSCRED,
        SO_RXQ_OVFL => sf::RXQ_OVFL,
        SO_NO_CHECK => sf::NO_CHECK,
        SO_PASSSEC => sf::PASSSEC,
        _ => return None,
    })
}

/// An option only AF_UNIX takes (Linux sk_is_unix): EOPNOTSUPP on
/// others
fn unix_only(family: u16) -> Result<(), KernelError> {
    if family == AF_UNIX {
        Ok(())
    } else {
        Err(KernelError::OperationNotSupported)
    }
}

fn cap(c: crate::task::Cap) -> bool {
    crate::task::capable(c)
}

/// Linux sk_is_tcp
fn sk_is_tcp(sk: &Sock) -> bool {
    matches!(sk.family, AF_INET | AF_INET6)
        && sk.stype == SOCK_STREAM
        && sk.protocol == crate::net::uapi::SOL_TCP
}

/// SO_PRIORITY `val`: TC_PRIO_BESTEFFORT..=TC_PRIO_INTERACTIVE for
/// anyone, others with CAP_NET_RAW or CAP_NET_ADMIN (Linux
/// sk_set_prio_allowed)
pub fn prio_allowed(val: i32) -> bool {
    (0..=6).contains(&val) || mark_allowed()
}

/// SO_MARK needs CAP_NET_RAW or CAP_NET_ADMIN
pub fn mark_allowed() -> bool {
    cap(crate::task::CAP_NET_RAW) || cap(crate::task::CAP_NET_ADMIN)
}

/// setsockopt(SOL_SOCKET) (Linux `sk_setsockopt`: `SO_PEEK_OFF` and
/// `SO_{RCV,SND}TIMEO_*` run without `Sock.lock`; all other options serialize
/// under `sk.lock.lock_ops(s)`).
pub fn sock_setsockopt(s: &dyn ProtoOps, opt: i32, v: OptIn) -> Result<(), KernelError> {
    let sk = s.sk();
    if opt == SO_PEEK_OFF {
        let val = v.int()?;
        return s.peek_off(Some(val)).map(|_| ());
    }
    if matches!(
        opt,
        SO_RCVTIMEO_OLD | SO_RCVTIMEO_NEW | SO_SNDTIMEO_OLD | SO_SNDTIMEO_NEW
    ) {
        // Match Linux sk_setsockopt: validate `optlen >= 4` and readable `val`
        // (EFAULT before EINVAL on NULL/short timeval) before read_timeval.
        let _ = v.int()?;
        let rcv = opt == SO_RCVTIMEO_OLD || opt == SO_RCVTIMEO_NEW;
        sk.set_timeo(rcv, read_timeval(v)?);
        return Ok(());
    }
    if opt == SO_BINDTODEVICE {
        return bindtodevice(s, v);
    }
    if opt == SO_ATTACH_FILTER {
        // A filter would tell a TCP socket's owner the sequence numbers
        if sk_is_tcp(sk) && !cap(crate::task::CAP_NET_ADMIN) {
            return Err(KernelError::NotPermitted);
        }
        // Match Linux sk_attach_filter: copy_bpf_fprog_from_user runs before
        // SOCK_FILTER_LOCKED (EPERM), which runs before fprog validation.
        let (n, ptr) = crate::net::core::filter::read_fprog_hdr(v)?;
        let _g = sk.lock.lock_ops(s);
        if sk.filter_locked() {
            return Err(KernelError::NotPermitted);
        }
        let f = try_arc(crate::net::core::filter::load_fprog(n, ptr)?)?;
        sk.set_filter(Some(f))?;
        return Ok(());
    }
    if opt == SO_ATTACH_BPF {
        // Match SO_ATTACH_FILTER: an eBPF filter with bpf_skb_load_bytes
        // would expose TCP sequence numbers on a TCP socket (CVE-2026-53236).
        if sk_is_tcp(sk) && !cap(crate::task::CAP_NET_ADMIN) {
            return Err(KernelError::NotPermitted);
        }
        let val = v.int()?;
        if v.len != 4 {
            return Err(KernelError::InvalidArgument);
        }
        // Match Linux sk_attach_bpf -> __get_bpf: check SOCK_FILTER_LOCKED
        // before bpf_prog_get_type so a bad fd on a locked socket returns EPERM.
        // Resolve the fd and drop its FileRef OUTSIDE `Sock.lock` so a
        // concurrent close on `val` never runs FileOps::release under `sk.lock`.
        if sk.filter_locked() {
            return Err(KernelError::NotPermitted);
        }
        let (prog, prog_type) =
            crate::bpf::fd::get_bpf_prog_info_from_fd(crate::task::Fd::from_raw(val))?;
        if prog_type != crate::bpf::syscall::BPF_PROG_TYPE_SOCKET_FILTER {
            return Err(KernelError::InvalidArgument);
        }
        let f = try_arc(crate::net::core::filter::Filter::from_ebpf(prog))?;
        let _g = sk.lock.lock_ops(s);
        sk.set_filter(Some(f))?;
        return Ok(());
    }
    if opt == SO_DETACH_FILTER {
        let _ = v.int()?;
        let _g = sk.lock.lock_ops(s);
        if !sk.set_filter(None)? {
            return Err(KernelError::NotFound);
        }
        return Ok(());
    }
    let val = v.int()?;
    let _g = sk.lock.lock_ops(s);
    match opt {
        SO_LOCK_FILTER => sk.lock_filter(val != 0)?,
        SO_DEBUG => {
            if val != 0 && !cap(crate::task::CAP_NET_ADMIN) {
                return Err(KernelError::PermissionDenied);
            }
            sk.set_flag(sf::DEBUG, val != 0);
        }
        SO_REUSEPORT => {
            if val != 0 && sk.family != AF_INET && sk.family != AF_INET6 {
                return Err(KernelError::OperationNotSupported);
            }
            sk.set_flag(sf::REUSEPORT, val != 0);
        }
        SO_SNDBUF | SO_SNDBUFFORCE | SO_RCVBUF | SO_RCVBUFFORCE => {
            let force = opt == SO_SNDBUFFORCE || opt == SO_RCVBUFFORCE;
            if force && !cap(crate::task::CAP_NET_ADMIN) {
                return Err(KernelError::NotPermitted);
            }
            if opt == SO_SNDBUF || opt == SO_SNDBUFFORCE {
                sk.set_sndbuf(val, force, !sk_is_tcp(sk));
            } else {
                sk.set_rcvbuf(val, force);
            }
        }
        SO_PRIORITY => {
            if !prio_allowed(val) {
                return Err(KernelError::NotPermitted);
            }
            sk.priority.store(val as u32, Ordering::Release);
        }
        SO_LINGER => {
            if v.len < 8 {
                return Err(KernelError::InvalidArgument);
            }
            let secs = get_user::<i32>(v.ptr + 4).map_err(|_| KernelError::BadAddress)?;
            sk.set_linger(val != 0, secs);
        }
        SO_RCVLOWAT => sk.set_rcvlowat(val),
        SO_MARK => {
            if !mark_allowed() {
                return Err(KernelError::NotPermitted);
            }
            sk.mark.store(val as u32, Ordering::Release);
        }
        SO_INCOMING_CPU => s.set_incoming_cpu(val),
        SO_BINDTOIFINDEX => bind_ifindex_locked(sk, val)?,
        SO_PASSPIDFD => {
            unix_only(sk.family)?;
            sk.set_flag(sf::PASSPIDFD, val != 0);
        }
        SO_PASSRIGHTS => {
            unix_only(sk.family)?;
            sk.set_flag(sf::NO_RIGHTS, val == 0);
        }
        // One state in two units (Linux sock_set_timestamp); serialized under
        // `Sock.lock`.
        SO_TIMESTAMP_OLD | SO_TIMESTAMPNS_OLD => {
            sk.set_timestamp_flag(opt == SO_TIMESTAMPNS_OLD, val != 0);
        }
        o => {
            let f = bool_opt(o).ok_or(KernelError::NoProtocolOption)?;
            sk.set_flag(f, val != 0);
        }
    }
    Ok(())
}

/// struct timeval of SO_RCVTIMEO/SO_SNDTIMEO -> ns (Linux
/// sock_set_timeout: EDOM for bad usec, negative = 0, zero = forever)
fn read_timeval(v: OptIn) -> Result<u64, KernelError> {
    use crate::time::uapi::{LinuxTimeval, USEC_PER_SEC};
    if v.len < core::mem::size_of::<LinuxTimeval>() {
        return Err(KernelError::InvalidArgument);
    }
    let tv = LinuxTimeval::read_user(UserPtr::new(v.ptr))?;
    if !(0..USEC_PER_SEC).contains(&tv.tv_usec) {
        return Err(KernelError::MathDomain);
    }
    if tv.tv_sec < 0 {
        return Ok(0);
    }
    if tv.tv_sec == 0 && tv.tv_usec == 0 {
        return Ok(TIMEO_FOREVER);
    }
    Ok(tv.to_duration_ns()?.min(TIMEO_FOREVER - 1))
}

fn timeval_bytes(ns: u64) -> Vec<u8> {
    use crate::time::uapi::LinuxTimeval;
    use crate::util::pod::IntoBytes;
    let tv = if ns == TIMEO_FOREVER {
        LinuxTimeval::default()
    } else {
        LinuxTimeval::from_ns(ns)
    };
    tv.as_bytes().to_vec()
}

/// SO_BINDTODEVICE: copy interface name and resolve device before taking
/// `Sock.lock`; empty unbinds; changing an existing binding needs `CAP_NET_RAW`
/// (Linux `sock_bindtoindex_locked`).
fn bindtodevice(s: &dyn ProtoOps, v: OptIn) -> Result<(), KernelError> {
    let sk = s.sk();
    let b = v.bytes(crate::net::uapi::IFNAMSIZ - 1)?;
    let name = core::str::from_utf8(until_nul(&b)).map_err(|_| KernelError::NoDevice)?;
    let idx = if name.is_empty() {
        0
    } else {
        sk.net
            .get_device(name)
            .ok_or(KernelError::NoDevice)?
            .ifindex()
    };
    let _g = sk.lock.lock_ops(s);
    bind_ifindex_locked(sk, idx as i32)
}

/// Bind `sk.bound_dev_if` under `Sock.lock`.
fn bind_ifindex_locked(sk: &Sock, idx: i32) -> Result<(), KernelError> {
    if idx < 0 {
        return Err(KernelError::InvalidArgument);
    }
    if idx != 0 && sk.net.dev_get_by_index(idx as u32).is_none() {
        return Err(KernelError::NoDevice);
    }
    if !cap(crate::task::CAP_NET_RAW) && sk.bound_dev_if() != 0 {
        return Err(KernelError::NotPermitted);
    }
    sk.set_bound_dev_if(idx as u32);
    Ok(())
}

/// getsockopt(SOL_SOCKET, SO_GET_FILTER) (Linux `sk_get_filter`):
/// `in_len` and the returned count are in `struct sock_filter` blocks (8 bytes
/// each), not bytes. Returns 0 when no filter is attached, `EACCES` for an
/// eBPF filter (`SO_ATTACH_BPF`), `orig.len()` without copying when
/// `in_len == 0`, `EINVAL` when `0 < in_len < orig.len()`, or copies the
/// classic instructions and returns `orig.len()`.
pub fn sock_get_filter(
    s: &dyn ProtoOps,
    val: UserPtr<u8>,
    in_len: usize,
) -> Result<usize, KernelError> {
    let filter = s.sk().filter_clone();
    let Some(f) = filter else {
        return Ok(0);
    };
    let Some(orig) = f.orig_insns() else {
        return Err(KernelError::PermissionDenied);
    };
    let n = orig.len();
    if in_len == 0 {
        return Ok(n);
    }
    if in_len < n {
        return Err(KernelError::InvalidArgument);
    }
    let byte_len = n * 8;
    let mut raw = Vec::new();
    raw.ktry_reserve_exact(byte_len)?;
    for insn in orig {
        raw.extend_from_slice(&insn.to_bytes());
    }
    copy_to_user(val.addr(), &raw).map_err(|_| KernelError::BadAddress)?;
    Ok(n)
}

/// getsockopt(SOL_SOCKET)
pub fn sock_getsockopt(s: &dyn ProtoOps, opt: i32) -> Result<OptOut, KernelError> {
    let sk = s.sk();
    let int = |v: i32| Ok(OptOut::Int(v));
    match opt {
        SO_TYPE => int(sk.stype),
        SO_PROTOCOL => int(sk.protocol),
        SO_DOMAIN => int(i32::from(sk.family)),
        SO_ERROR => int(sk.take_errno()),
        SO_ACCEPTCONN => int(i32::from(sk.flag(sf::ACCEPTCONN))),
        SO_REUSEPORT => int(i32::from(sk.flag(sf::REUSEPORT))),
        SO_DEBUG => int(i32::from(sk.flag(sf::DEBUG))),
        SO_SNDBUF => int(sk.sndbuf() as i32),
        SO_RCVBUF => int(sk.rcvbuf() as i32),
        SO_PRIORITY => int(sk.priority.load(Ordering::Acquire) as i32),
        SO_MARK => int(sk.mark.load(Ordering::Acquire) as i32),
        SO_INCOMING_CPU => int(sk.incoming_cpu()),
        SO_RCVLOWAT => int(sk.rcvlowat()),
        SO_SNDLOWAT => int(1),
        SO_BINDTOIFINDEX => int(sk.bound_dev_if() as i32),
        SO_PASSPIDFD => {
            unix_only(sk.family)?;
            int(i32::from(sk.flag(sf::PASSPIDFD)))
        }
        SO_PASSRIGHTS => {
            unix_only(sk.family)?;
            int(i32::from(!sk.flag(sf::NO_RIGHTS)))
        }
        // Linux sock_getsockopt: only with a set_peek_off
        SO_PEEK_OFF => s.peek_off(None).map(OptOut::Int),
        SO_LOCK_FILTER => int(i32::from(sk.filter_locked())),
        SO_COOKIE => Ok(OptOut::Bytes(
            sk.ino.load(Ordering::Acquire).to_ne_bytes().to_vec(),
        )),
        SO_LINGER => {
            let mut b = Vec::with_capacity(8);
            let (on, secs) = sk.linger_opt();
            b.extend_from_slice(&i32::from(on).to_ne_bytes());
            b.extend_from_slice(&secs.to_ne_bytes());
            Ok(OptOut::Bytes(b))
        }
        SO_RCVTIMEO_OLD | SO_RCVTIMEO_NEW => Ok(OptOut::Bytes(timeval_bytes(sk.rcvtimeo()))),
        SO_SNDTIMEO_OLD | SO_SNDTIMEO_NEW => Ok(OptOut::Bytes(timeval_bytes(sk.sndtimeo()))),
        SO_PEERCRED => Ok(OptOut::Bytes(peercred_bytes(None))),
        // Only AF_UNIX (and Linux's Bluetooth) has peer credentials
        SO_PEERGROUPS | SO_PEERPIDFD => Err(KernelError::NoData),
        SO_BINDTODEVICE => {
            let i = sk.bound_dev_if();
            let mut b = Vec::new();
            if let Some(d) = sk.net.dev_get_by_index(i) {
                b.extend_from_slice(d.name().as_bytes());
                b.push(0);
            }
            Ok(OptOut::Bytes(b))
        }
        o => {
            let f = bool_opt(o).ok_or(KernelError::NoProtocolOption)?;
            int(i32::from(sk.flag(f)))
        }
    }
}

/// struct ucred of SO_PEERCRED (Linux cred_to_ucred): without peer
/// credentials pid 0 and uid/gid -1
pub fn peercred_bytes(c: Option<(i32, u32, u32)>) -> Vec<u8> {
    let (pid, uid, gid) = c.unwrap_or((0, u32::MAX, u32::MAX));
    let mut b = Vec::with_capacity(12);
    b.extend_from_slice(&pid.to_ne_bytes());
    b.extend_from_slice(&uid.to_ne_bytes());
    b.extend_from_slice(&gid.to_ne_bytes());
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::socket::AF_NETLINK;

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

    /// Linux sk_setsockopt / sk_getsockopt SO_PASSPIDFD: AF_UNIX only
    #[test]
    fn passpidfd_unix_only() {
        assert_eq!(unix_only(AF_UNIX), Ok(()));
        assert_eq!(unix_only(AF_INET), Err(KernelError::OperationNotSupported));
        assert_eq!(
            unix_only(AF_NETLINK),
            Err(KernelError::OperationNotSupported)
        );
    }

    /// Shared `Sock.rxq` + `Sock.rmem_alloc`: push, peek, dequeue, and purge
    /// account `truesize` accurately and leave zero leaked bytes.
    #[test]
    fn rxq_push_peek_dequeue_purge() {
        crate::net::core::netns::net_ns_init();
        let net = crate::net::NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let sk = Sock::with_cred(
            net,
            AF_INET,
            crate::net::socket::SOCK_DGRAM,
            0,
            Arc::new(Cred::root()),
        );
        assert!(sk.rxq_is_empty());
        assert_eq!(sk.rmem(), 0);
        assert_eq!(sk.rxq_inq(), 0);

        let make = |n: usize| {
            let mut s = crate::net::core::skb::SkBuff::alloc(
                0,
                n,
                crate::mm::alloc::page_alloc::Gfp::KERNEL,
            )
            .unwrap();
            s.put(n).unwrap().fill(0xab);
            Arc::new(*s)
        };

        let a = make(16);
        let b = make(32);
        let ta = a.truesize();
        let tb = b.truesize();

        sk.rxq_push(a);
        sk.rxq_push(b);
        assert!(!sk.rxq_is_empty());
        assert_eq!(sk.rxq_inq(), 16);
        assert_eq!(sk.rmem(), ta + tb);

        // Peek leaves the skb queued and preserves rmem.
        let p = sk.rxq_dequeue(true).unwrap();
        assert_eq!(p.len(), 16);
        assert_eq!(sk.rmem(), ta + tb);
        drop(p);

        // Dequeue pops front and uncharges its truesize.
        let d = sk.rxq_dequeue(false).unwrap();
        assert_eq!(d.len(), 16);
        assert_eq!(sk.rmem(), tb);
        assert_eq!(sk.rxq_inq(), 32);

        // Purge drains remaining skbs and uncharges back to 0.
        sk.rxq_purge();
        assert!(sk.rxq_is_empty());
        assert_eq!(sk.rmem(), 0);
        assert_eq!(sk.rxq_inq(), 0);
    }
}
