//! IPv6 interface addresses and `Inet6Dev` state (Linux `net/ipv6/addrconf.c`).
//!
//! Each device carries an [`Inet6Dev`] (`NetDevice.ip6_ptr`), sibling to
//! `InDevice`. Its `addr_list` is an `RcuList<Ifa6List>` of [`Inet6Ifaddr`]
//! entries, read locklessly under RCU (source selection, local delivery,
//! netlink dumps, `/proc/net/if_inet6`) and mutated under RTNL.
//!
//! ## Locking (thread context only; see `doc/LOCKING.md`)
//!
//! Order: `RTNL` -> `Inet6Dev.addr_list` writer lock -> `Inet6Ifaddr.meta`
//! (`SpinRwLock`, leaf). Readers take RCU only (plus `Inet6Ifaddr.meta` read
//! when inspecting lifetimes/origin) and never allocate under a lock.

use crate::util::kmem::TryReserveExt;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, Ordering::Relaxed};

use crate::net::NetNamespace;
use crate::net::core::device::{NetDevice, flags as dev_flags};
use crate::net::core::neigh::NeighParms;
use crate::net::core::rtnl::{self, RtnlGuard};
use crate::net::inet::ifaddr::{IFA_F_DEPRECATED, IFA_F_PERMANENT};
use crate::net::inet6::devconf::{DevConf6, addr_gen, ci};
use crate::net::inet6::ipv6::{IPV6_MIN_MTU, Ipv6Addr, addr_type};
use crate::net::uapi::INFINITY_LIFE_TIME;
use crate::sync::IrqSpinlock;
use crate::sync::rcu::{RcuHead, RcuReadGuard};
use crate::task::workqueue::{DelayedWork, SYSTEM_WQ};
use crate::util::error::KernelError;
use crate::util::list::Link;
use crate::util::rculist::{RcuIter, RcuList};

pub const IFA_F_NODAD: u32 = 0x02;
pub const IFA_F_OPTIMISTIC: u32 = 0x04;
pub const IFA_F_DADFAILED: u32 = 0x08;
pub const IFA_F_TENTATIVE: u32 = 0x40;

/// Address originating protocol (`IFAPROT_*`, Linux `include/uapi/linux/if_addr.h`).
const IFAPROT_UNSPEC: u8 = 0;
const IFAPROT_KERNEL_LO: u8 = 1;
const IFAPROT_KERNEL_RA: u8 = 2;
const IFAPROT_KERNEL_LL: u8 = 3;

/// The least an advertisement leaves of an address's valid lifetime,
/// seconds (Linux MIN_VALID_LIFETIME: two hours)
const MIN_VALID_LIFETIME: u32 = 2 * 3600;

/// Where an address is in duplicate address detection (Linux
/// INET6_IFADDR_STATE_PREDAD, _DAD, _POSTDAD; an address taken off its
/// device is _DEAD). It changes with `Inet6Ifaddr.meta` held.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Dad {
    /// To run when the device is up: not begun, or the device went
    /// down under it
    Pre,
    /// This run is under way: only its own timer ends it
    Run(u32),
    /// Over: no duplicate, one found, or none to run
    Post,
}

/// Mutable non-hot-path metadata of an [`Inet6Ifaddr`] (leaf `SpinRwLock`).
#[derive(Clone, Copy)]
struct Ifa6Meta {
    dad: Dad,
    /// How many runs of duplicate detection were begun: the number of
    /// the last one
    dad_runs: u32,
    rt_priority: u32,
    proto: u8,
    valid_lft: u32,
    prefered_lft: u32,
    cstamp_ms: u64,
    tstamp_ms: u64,
}

/// One IPv6 address on a device (Linux `struct inet6_ifaddr`).
pub struct Inet6Ifaddr {
    pub addr: Ipv6Addr,
    pub prefixlen: u8,
    /// Scope in `RT_SCOPE_*` values (`HOST`, `LINK`, `SITE`, `UNIVERSE`).
    pub scope: u8,
    /// `IFA_F_*` flags read locklessly under RCU.
    flags: AtomicU32,
    /// Lifetimes, protocol, and prefix-route priority.
    meta: crate::sync::SpinRwLock<Ifa6Meta>,
    /// The device made it from an advertised prefix
    /// ([`Inet6Ifaddr::autoconf`])
    autoconf: bool,
    link: Link,
    rcu: RcuHead,
}

crate::adapter!(pub Ifa6List, Inet6Ifaddr, link);
crate::rcu_head!(Inet6Ifaddr, rcu);

use crate::time::monotonic_ms;

impl Inet6Ifaddr {
    pub fn new(addr: Ipv6Addr, prefixlen: u8) -> Self {
        let now = monotonic_ms();
        Self {
            addr,
            prefixlen,
            scope: addr.rt_scope(),
            flags: AtomicU32::new(IFA_F_PERMANENT),
            meta: crate::sync::SpinRwLock::new(Ifa6Meta {
                dad: Dad::Pre,
                dad_runs: 0,
                rt_priority: 0,
                proto: IFAPROT_UNSPEC,
                valid_lft: INFINITY_LIFE_TIME,
                prefered_lft: INFINITY_LIFE_TIME,
                cstamp_ms: now,
                tstamp_ms: now,
            }),
            autoconf: false,
            link: Link::new(),
            rcu: RcuHead::new(),
        }
    }

    /// The address a device makes itself from an advertised prefix
    /// (Linux addrconf_prefix_rcv_add_addr). Unlike one set by hand it
    /// brings no on-link route (Linux ipv6_add_addr adds none,
    /// inet6_addr_add does): whether the prefix is on-link is the
    /// router's to say, with a route of its own. It is not permanent,
    /// whatever lifetimes the router gives it; its first ones,
    /// `prefered` and `valid`, are the advertisement's as they are.
    pub fn autoconf(addr: Ipv6Addr, prefixlen: u8, prefered: u32, valid: u32) -> Self {
        let mut ifa = Self::new(addr, prefixlen);
        ifa.autoconf = true;
        ifa.set_flags(0);
        ifa.set_proto(IFAPROT_KERNEL_RA);
        ifa.lifetime(prefered, valid, 0, 0);
        ifa
    }

    /// Made by [`Inet6Ifaddr::autoconf`]
    fn is_autoconf(&self) -> bool {
        self.autoconf
    }

    pub fn flags(&self) -> u32 {
        self.flags.load(Ordering::Acquire)
    }

    pub fn set_flags(&self, f: u32) {
        self.flags.store(f, Ordering::Release);
    }

    pub fn set_flag(&self, bit: u32) {
        self.flags.fetch_or(bit, Ordering::AcqRel);
    }

    pub fn clear_flag(&self, bit: u32) {
        self.flags.fetch_and(!bit, Ordering::AcqRel);
    }

    pub fn is_tentative(&self) -> bool {
        self.flags() & IFA_F_TENTATIVE != 0
    }

    /// Where it is in duplicate address detection
    fn dad(&self) -> Dad {
        self.meta.read().dad
    }

    /// Begin a run of duplicate detection (Linux addrconf_dad_work:
    /// PREDAD to DAD): the address is tentative until [`Self::dad_end`]
    /// is given the run's number, which is returned
    pub fn dad_begin(&self) -> u32 {
        let mut m = self.meta.write();
        m.dad_runs = m.dad_runs.wrapping_add(1);
        m.dad = Dad::Run(m.dad_runs);
        self.set_flag(IFA_F_TENTATIVE);
        m.dad_runs
    }

    /// The time of run `run` is up (Linux addrconf_dad_work with no
    /// probe left): if it is still the run under way the address has
    /// no duplicate and is no longer tentative; true then. A run that a
    /// duplicate, the device going down or a later run ended ends
    /// nothing: the address stays as that left it (Linux cancels the
    /// run's work: addrconf_del_dad_work).
    pub fn dad_end(&self, run: u32) -> bool {
        let mut m = self.meta.write();
        if m.dad != Dad::Run(run) {
            return false;
        }
        m.dad = Dad::Post;
        self.clear_flag(IFA_F_TENTATIVE | IFA_F_DADFAILED);
        true
    }

    /// It runs no duplicate detection: usable at once (Linux
    /// addrconf_dad_begin for IFA_F_NODAD, a loopback or NOARP device)
    pub fn dad_skip(&self) {
        let mut m = self.meta.write();
        m.dad = Dad::Post;
        self.clear_flag(IFA_F_TENTATIVE | IFA_F_DADFAILED);
    }

    /// Another node has the address (Linux addrconf_dad_failure,
    /// addrconf_dad_stop): the run under way is over, and the address
    /// stays tentative and says why; true then. With no run under way
    /// nothing changes (Linux addrconf_dad_end finds no
    /// INET6_IFADDR_STATE_DAD): the caller saw the address tentative
    /// with no lock, and the run has ended or the device gone down
    /// since.
    pub fn dad_fail(&self) -> bool {
        let mut m = self.meta.write();
        if !matches!(m.dad, Dad::Run(_)) {
            return false;
        }
        m.dad = Dad::Post;
        self.set_flag(IFA_F_TENTATIVE | IFA_F_DADFAILED);
        true
    }

    /// The device went down under an address that stays on it (Linux
    /// addrconf_ifdown: addrconf_del_dad_work, PREDAD): a run under way
    /// is off, and the address is tentative, unless it runs no
    /// detection, until a run begun after the device is up ends
    fn dad_park(&self) {
        let mut m = self.meta.write();
        m.dad = Dad::Pre;
        if self.flags() & IFA_F_NODAD == 0 {
            self.set_flag(IFA_F_TENTATIVE);
        }
    }

    fn is_deprecated(&self) -> bool {
        self.flags() & IFA_F_DEPRECATED != 0
    }

    /// True if usable for normal communication (not tentative and not DAD-failed).
    fn is_usable(&self) -> bool {
        self.flags() & (IFA_F_TENTATIVE | IFA_F_DADFAILED) == 0
    }

    pub fn rt_priority(&self) -> u32 {
        self.meta.read().rt_priority
    }

    pub fn set_rt_priority(&self, v: u32) {
        self.meta.write().rt_priority = v;
    }

    pub fn proto(&self) -> u8 {
        self.meta.read().proto
    }

    pub fn set_proto(&self, v: u8) {
        self.meta.write().proto = v;
    }

    /// The lifetimes an administrator gives it (Linux
    /// inet6_rtm_newaddr): one valid for ever is permanent, any other
    /// is not
    pub fn set_lifetime(&self, prefered: u32, valid: u32) {
        let perm = match valid {
            INFINITY_LIFE_TIME => IFA_F_PERMANENT,
            _ => 0,
        };
        self.lifetime(prefered, valid, IFA_F_PERMANENT, perm);
    }

    /// The lifetimes a later advertisement of its prefix gives an
    /// address that is there (Linux addrconf_prefix_rcv_add_addr, RFC
    /// 4862 5.5.3 e): none once its valid lifetime has run out. Else
    /// the preferred lifetime is the advertised one, and the valid
    /// lifetime too unless that would cut it below two hours, or below
    /// what it has left if that is less: an advertisement, which any
    /// node on the link can send, does not expire an address. Whether
    /// the address is permanent stays as it is. True if they were set.
    pub fn ra_lifetime(&self, prefered: u32, valid: u32) -> bool {
        let left = {
            let m = self.meta.read();
            let age = monotonic_ms().saturating_sub(m.tstamp_ms) / 1000;
            u64::from(m.valid_lft).saturating_sub(age)
        };
        if left == 0 {
            return false;
        }
        let floor = u32::try_from(left).map_or(MIN_VALID_LIFETIME, |l| l.min(MIN_VALID_LIFETIME));
        self.lifetime(prefered, valid.max(floor), 0, 0);
        true
    }

    /// Set the lifetimes from now; of the flags, IFA_F_DEPRECATED
    /// follows `prefered` and those in `clear` become `set`
    fn lifetime(&self, prefered: u32, valid: u32, clear: u32, set: u32) {
        let now = monotonic_ms();
        {
            let mut m = self.meta.write();
            m.valid_lft = valid;
            m.prefered_lft = prefered;
            let mut add = set;
            if prefered == 0 {
                add |= IFA_F_DEPRECATED;
            }
            // Atomic CAS update so concurrent DAD flag transitions (IFA_F_TENTATIVE /
            // IFA_F_DADFAILED) are never overwritten.
            let _ = self
                .flags
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    Some((cur & !(clear | IFA_F_DEPRECATED)) | add)
                });
            m.tstamp_ms = now;
            if m.cstamp_ms == 0 {
                m.cstamp_ms = now;
            }
        }
        if let Some(delay) = self.next_event_ms(now) {
            schedule_lifetime_check6(delay);
        }
    }

    /// When its valid lifetime ends, monotonic ms (Linux tstamp +
    /// valid_lft)
    pub fn valid_until(&self) -> u64 {
        let m = self.meta.read();
        m.tstamp_ms
            .saturating_add(u64::from(m.valid_lft).saturating_mul(1000))
    }

    /// When its on-link route expires, monotonic ms; 0, never, for a
    /// permanent address (Linux inet6_rtm_newaddr: RTF_EXPIRES only
    /// with a finite valid lifetime)
    pub fn route_expires(&self) -> u64 {
        let forever = self.meta.read().valid_lft == INFINITY_LIFE_TIME;
        if forever || self.flags() & IFA_F_PERMANENT != 0 {
            0
        } else {
            self.valid_until()
        }
    }

    /// Milliseconds until the next lifetime event (deprecation or expiration),
    /// or `None` if permanent / no remaining timer event.
    pub fn next_event_ms(&self, now: u64) -> Option<u64> {
        let flags = self.flags();
        if flags & IFA_F_PERMANENT != 0 {
            return None;
        }
        let (tstamp_ms, valid_lft, prefered_lft) = {
            let m = self.meta.read();
            (m.tstamp_ms, m.valid_lft, m.prefered_lft)
        };
        let age = now.saturating_sub(tstamp_ms);
        let mut rem: Option<u64> = None;
        if valid_lft != INFINITY_LIFE_TIME {
            let d = u64::from(valid_lft)
                .saturating_mul(1000)
                .saturating_sub(age);
            rem = Some(rem.map_or(d, |cur| cur.min(d)));
        }
        if prefered_lft != INFINITY_LIFE_TIME && flags & IFA_F_DEPRECATED == 0 {
            let d = u64::from(prefered_lft)
                .saturating_mul(1000)
                .saturating_sub(age);
            rem = Some(rem.map_or(d, |cur| cur.min(d)));
        }
        rem
    }

    /// Remaining `(prefered, valid)` seconds and `(cstamp, tstamp)` centiseconds.
    pub fn cacheinfo(&self) -> (u32, u32, u32, u32) {
        let (m, flags) = {
            let g = self.meta.read();
            (*g, self.flags())
        };
        if flags & IFA_F_PERMANENT != 0 {
            return (
                INFINITY_LIFE_TIME,
                INFINITY_LIFE_TIME,
                (m.cstamp_ms / 10) as u32,
                (m.tstamp_ms / 10) as u32,
            );
        }
        let elapsed_s =
            (monotonic_ms().saturating_sub(m.tstamp_ms) / 1000).min(u64::from(u32::MAX)) as u32;
        let pref = if m.prefered_lft == INFINITY_LIFE_TIME {
            INFINITY_LIFE_TIME
        } else {
            m.prefered_lft.saturating_sub(elapsed_s)
        };
        let valid = if m.valid_lft == INFINITY_LIFE_TIME {
            INFINITY_LIFE_TIME
        } else {
            m.valid_lft.saturating_sub(elapsed_s)
        };
        (
            pref,
            valid,
            (m.cstamp_ms / 10) as u32,
            (m.tstamp_ms / 10) as u32,
        )
    }
}

/// Per-device IPv6 state (Linux `struct inet6_dev`).
pub struct Inet6Dev {
    pub addr_list: RcuList<Ifa6List>,
    pub cnf: DevConf6,
    pub nd_parms: NeighParms,
    /// IPv6 multicast group subscriptions (`ff02::1`, solicited-node, `IPV6_ADD_MEMBERSHIP`).
    mc_list: crate::sync::SpinRwLock<Vec<(Ipv6Addr, u32)>>,
    /// Whether this device currently holds its own `ff01::1` / `ff02::1` memberships.
    all_nodes: AtomicBool,
    /// Whether this device currently holds its own `ff02::2` / `ff05::2` router memberships.
    all_routers: AtomicBool,
    /// `IF_RS_SENT` / `IF_RA_RCVD` / `IF_READY` flags (Linux `idev->if_flags`).
    if_flags: AtomicU32,
    /// Sysctl registration handle for `net/ipv6/{conf,neigh}/<dev>`.
    sysctl: crate::sync::Spinlock<Option<Arc<crate::net::core::sysctl::DevSysctl>>>,
    /// Router advertisements received and not yet applied
    pub(crate) ra_queue: crate::sync::Spinlock<crate::net::inet6::ndisc::RaQueue>,
    /// The work that applies them, made at the device's registration
    /// (`ndisc::ra_init`): softnet only queues it
    pub(crate) ra_work: spin::Once<Arc<IrqSpinlock<crate::task::workqueue::Work>>>,
    /// PMTU exceptions for synthesized link-local/interface-local routes on
    /// this device (allocated lazily on first exception).
    pub exceptions: crate::net::inet6::route::Rt6Exceptions,
}

/// `Inet6Dev.if_flags` bits (Linux `include/net/if_inet6.h`).
pub mod if_flags {
    pub const RS_SENT: u32 = 0x10;
    pub const RA_RCVD: u32 = 0x20;
    pub const READY: u32 = 0x8000_0000;
}

impl Default for Inet6Dev {
    fn default() -> Self {
        Self {
            addr_list: RcuList::new(),
            cnf: DevConf6::dflt(),
            nd_parms: NeighParms::arp_default(),
            mc_list: crate::sync::SpinRwLock::new(Vec::new()),
            all_nodes: AtomicBool::new(false),
            all_routers: AtomicBool::new(false),
            if_flags: AtomicU32::new(0),
            sysctl: crate::sync::Spinlock::new(None),
            ra_queue: crate::sync::Spinlock::new(crate::net::inet6::ndisc::RaQueue::new()),
            ra_work: spin::Once::new(),
            exceptions: crate::net::inet6::route::Rt6Exceptions::default(),
        }
    }
}

impl Inet6Dev {
    pub fn init(&self, net: &NetNamespace, dev_mtu: u32, name: &str) {
        self.cnf.copy_from(&net.devconf6_dflt);
        self.cnf.set(ci::MTU6, dev_mtu.max(IPV6_MIN_MTU) as i32);
        if let Some(tbl) = crate::net::inet6::ndisc::nd_tbl_get() {
            self.nd_parms.copy_from(&tbl.parms);
        }
        self.sysctl_register(name);
        self.if_flags.store(0, Relaxed);
    }

    pub fn if_flags(&self) -> u32 {
        self.if_flags.load(Ordering::Acquire)
    }

    pub fn set_if_flag(&self, bit: u32) {
        self.if_flags.fetch_or(bit, Ordering::AcqRel);
    }

    fn clear_if_flags(&self) {
        self.if_flags.store(0, Ordering::Release);
    }

    pub fn sysctl_register(&self, name: &str) {
        use crate::net::core::sysctl::DevSysctl;
        let reg = crate::util::kalloc::try_arc(DevSysctl::new(alloc::string::String::from(name)));
        let old = core::mem::replace(&mut *self.sysctl.lock(), reg.ok());
        if let Some(o) = old {
            o.start_unregistering();
        }
    }

    pub fn sysctl_reg(&self) -> Option<Arc<crate::net::core::sysctl::DevSysctl>> {
        self.sysctl.lock().clone()
    }

    pub fn sysctl_unregister(&self) {
        let old = self.sysctl.lock().take();
        if let Some(o) = old {
            o.start_unregistering();
        }
    }

    pub fn addrs_rcu<'a>(&'a self, g: &'a RcuReadGuard) -> RcuIter<'a, Ifa6List> {
        self.addr_list.iter(g)
    }

    pub fn addrs(&self) -> Vec<Arc<Inet6Ifaddr>> {
        self.addr_list.snapshot()
    }

    /// Increment refcount for IPv6 multicast group `mc` on this device.
    pub fn mc_join(&self, mc: Ipv6Addr) {
        if !mc.is_multicast() {
            return;
        }
        let mut l = self.mc_list.write();
        if let Some(e) = l.iter_mut().find(|(a, _)| *a == mc) {
            e.1 = e.1.saturating_add(1);
        } else {
            crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
                if l.ktry_reserve(1).is_ok() {
                    l.push((mc, 1));
                }
            });
        }
    }

    /// Decrement refcount for IPv6 multicast group `mc`.
    pub fn mc_leave(&self, mc: Ipv6Addr) {
        let mut l = self.mc_list.write();
        if let Some(pos) = l.iter().position(|(a, _)| *a == mc) {
            if l[pos].1 <= 1 {
                l.swap_remove(pos);
            } else {
                l[pos].1 -= 1;
            }
        }
    }

    /// True if this device is joined to multicast group `mc`.
    pub fn mc_check(&self, mc: Ipv6Addr) -> bool {
        self.mc_list.read().iter().any(|(a, _)| *a == mc)
    }

    fn mc_clear(&self) {
        self.mc_list.write().clear();
    }

    /// Join or leave the all-routers multicast groups (`ff02::2`, `ff05::2`)
    /// according to `forwarding` (Linux `addrconf_forward_change`).
    pub fn sync_all_routers(&self, forwarding: bool) {
        if forwarding {
            if !self.all_routers.swap(true, Ordering::AcqRel) {
                self.mc_join(Ipv6Addr::ALL_ROUTERS_LINK_LOCAL);
                self.mc_join(Ipv6Addr::ALL_ROUTERS_SITE_LOCAL);
            }
        } else if self.all_routers.swap(false, Ordering::AcqRel) {
            self.mc_leave(Ipv6Addr::ALL_ROUTERS_LINK_LOCAL);
            self.mc_leave(Ipv6Addr::ALL_ROUTERS_SITE_LOCAL);
        }
    }

    /// The device's link-local address that is in use (Linux
    /// ipv6_get_lladdr, tentative ones banned)
    pub fn lladdr(&self) -> Option<Ipv6Addr> {
        let g = crate::sync::rcu::read_lock();
        self.addrs_rcu(&g)
            .find(|ifa| ifa.addr.is_link_local() && ifa.is_usable())
            .map(|ifa| ifa.addr)
    }

    /// Is `addr` in the prefix of an address of this device (Linux
    /// ipv6_chk_prefix)?
    pub fn chk_prefix(&self, addr: Ipv6Addr) -> bool {
        let g = crate::sync::rcu::read_lock();
        self.addrs_rcu(&g)
            .any(|ifa| addr.prefix(ifa.prefixlen) == ifa.addr.prefix(ifa.prefixlen))
    }

    /// Find an address matching `addr` on this device.
    pub fn find_addr(&self, addr: Ipv6Addr) -> Option<Arc<Inet6Ifaddr>> {
        self.addr_list.find(|ifa| ifa.addr == addr)
    }
}

/// Insert an IPv6 address onto `dev` under RTNL.
/// Returns `Err(FileExists)` if `ifa.addr` is already present on `dev`.
pub fn inet6_insert_ifa(
    _rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    ifa: Inet6Ifaddr,
) -> Result<Arc<Inet6Ifaddr>, KernelError> {
    if ifa.prefixlen > 128 {
        return Err(KernelError::InvalidArgument);
    }
    if ifa.addr.is_unspecified() || ifa.addr.is_multicast() {
        return Err(KernelError::InvalidArgument);
    }
    let idev = dev.in6_dev();
    if idev.find_addr(ifa.addr).is_some() {
        return Err(KernelError::AlreadyExists);
    }
    let arc = crate::util::kalloc::try_arc(ifa)?;
    idev.addr_list.push_back(Arc::clone(&arc));
    idev.mc_join(arc.addr.solicited_node_multicast());
    net.fib6
        .add_ifaddr(_rtnl, net, dev, &arc, !arc.is_autoconf());
    net.dev6_addr_genid.fetch_add(1, Relaxed);
    if let Some(delay) = arc.next_event_ms(monotonic_ms()) {
        schedule_lifetime_check6(delay);
    }
    Ok(arc)
}

/// Remove `addr` from `dev` under RTNL, returning the unlinked entry (to be
/// deferred via RCU) or `Err(AddrNotAvailable)`.
pub fn inet6_del_ifa(
    _rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    addr: Ipv6Addr,
) -> Result<Arc<Inet6Ifaddr>, KernelError> {
    let idev = dev.in6_dev();
    let Some(arc) = idev.find_addr(addr) else {
        return Err(KernelError::AddressNotAvailable);
    };
    if let Some(removed) = idev.addr_list.remove_first(|ifa| ifa.addr == addr) {
        removed.defer();
    }
    idev.mc_leave(addr.solicited_node_multicast());
    net.fib6.del_ifaddr(_rtnl, net, dev, &arc);
    net.dev6_addr_genid.fetch_add(1, Relaxed);
    Ok(arc)
}

/// Remove every IPv6 address on `dev` under RTNL.
fn inet6_flush_addrs(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>) {
    let addrs = dev.in6_dev().addrs();
    for ifa in addrs {
        let _ = inet6_del_ifa(rtnl, net, dev, ifa.addr);
    }
}

/// Configure automatic IPv6 addresses when `dev` comes up (Linux `addrconf_notify(NETDEV_UP)`):
/// - `lo` gets `::1/128` (`IFAPROT_KERNEL_LO`, permanent, no DAD)
/// - Ethernet devices with valid MAC get `fe80::EUI-64/64` (`IFAPROT_KERNEL_LL`)
///   unless `disable_ipv6` is set or `addr_gen_mode == NONE`.
pub fn inet6dev_up(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>) {
    let idev = dev.in6_dev();
    if crate::net::inet6::devconf::disabled(net, dev) || dev.mtu() < IPV6_MIN_MTU {
        return;
    }
    if !idev.all_nodes.swap(true, Ordering::AcqRel) {
        idev.mc_join(Ipv6Addr::ALL_NODES_IF_LOCAL);
        idev.mc_join(Ipv6Addr::ALL_NODES_LINK_LOCAL);
    }
    idev.sync_all_routers(crate::net::inet6::devconf::forwarding(dev));
    net.fib6.add_multicast_route(rtnl, dev);
    // The addresses the device has from before (Linux
    // addrconf_permanent_addr, fixup_permanent_addr): each gets its
    // local route back, a permanent one its on-link route too, and one
    // that waits for the device runs duplicate detection. Their
    // solicited-node multicast memberships were retained in mc_list
    // across down/up.
    idev.set_if_flag(if_flags::READY);
    for kept in idev.addrs() {
        let perm = kept.flags() & IFA_F_PERMANENT != 0;
        net.fib6.add_ifaddr(rtnl, net, dev, &kept, perm);
        if kept.dad() == Dad::Pre {
            crate::net::inet6::ndisc::start_dad(net, dev, &kept);
        }
    }

    let flags = dev.admin_flags();
    if flags & dev_flags::IFF_LOOPBACK != 0 {
        if idev.find_addr(Ipv6Addr::LOOPBACK).is_none() {
            let ifa = Inet6Ifaddr::new(Ipv6Addr::LOOPBACK, 128);
            ifa.set_flags(IFA_F_PERMANENT);
            ifa.set_proto(IFAPROT_KERNEL_LO);
            let _ = inet6_insert_ifa(rtnl, net, dev, ifa);
        }
        return;
    }

    if idev.cnf.get(ci::ADDR_GEN_MODE) == addr_gen::NONE {
        return;
    }
    let mac = dev.mac();
    if mac == [0; 6] {
        return;
    }
    let ll = Ipv6Addr::link_local_from_mac(mac);
    if idev.find_addr(ll).is_none() {
        let ifa = Inet6Ifaddr::new(ll, 64);
        ifa.set_flags(IFA_F_PERMANENT);
        ifa.set_proto(IFAPROT_KERNEL_LL);
        if let Ok(added) = inet6_insert_ifa(rtnl, net, dev, ifa) {
            crate::net::inet6::ndisc::start_dad(net, dev, &added);
        }
    }
}

/// Tear down IPv6 state when `dev` goes down (Linux `addrconf_ifdown(..., false)`).
/// Preserves socket multicast memberships (`IPV6_ADD_MEMBERSHIP`) and kept
/// addresses' solicited-node groups in `mc_list` across down/up cycles.
pub fn inet6dev_down(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>) {
    let idev = dev.in6_dev();
    idev.clear_if_flags();
    idev.exceptions.flush();
    net.fib6.sync_down_dev(rtnl, dev);
    if let Some(tbl) = crate::net::inet6::ndisc::nd_tbl_get() {
        tbl.flush_dev(dev);
    }
    let keep = keep_on_down(net, idev);
    for ifa in idev.addrs() {
        if keep && kept_on_down(&ifa) {
            park_addr(rtnl, net, dev, &ifa);
        } else if let Ok(gone) = inet6_del_ifa(rtnl, net, dev, ifa.addr) {
            crate::net::inet6::rtnetlink::notify_addr6(
                net,
                dev,
                &gone,
                crate::net::netlink::rtnetlink::RTM_DELADDR,
                crate::net::netlink::NlInfo::default(),
            );
        }
    }
    if idev.all_nodes.swap(false, Ordering::AcqRel) {
        idev.mc_leave(Ipv6Addr::ALL_NODES_IF_LOCAL);
        idev.mc_leave(Ipv6Addr::ALL_NODES_LINK_LOCAL);
    }
    idev.sync_all_routers(false);
}

/// Whether a device that goes down keeps addresses at all (Linux
/// addrconf_ifdown): keep_addr_on_down of all devices, or else its own,
/// is positive, and IPv6 is not disabled on it
fn keep_on_down(net: &NetNamespace, idev: &Inet6Dev) -> bool {
    if idev.cnf.get(ci::DISABLE_IPV6) != 0 {
        return false;
    }
    let keep = match net.devconf6_all.get(ci::KEEP_ADDR_ON_DOWN) {
        0 => idev.cnf.get(ci::KEEP_ADDR_ON_DOWN),
        all => all,
    };
    keep > 0
}

/// The addresses such a device keeps (Linux addrconf_ifdown): the
/// permanent ones that are not link-local or loopback
fn kept_on_down(ifa: &Inet6Ifaddr) -> bool {
    ifa.flags() & IFA_F_PERMANENT != 0 && !ifa.addr.is_link_local() && !ifa.addr.is_loopback()
}

/// An address stays on a device that goes down (Linux addrconf_ifdown,
/// INET6_IFADDR_STATE_PREDAD): its local route goes, unless a device
/// that is up has the address, and duplicate detection is to run again
/// when the device is up ([`Inet6Ifaddr::dad_park`])
fn park_addr(rtnl: &RtnlGuard, net: &NetNamespace, dev: &NetDevice, ifa: &Inet6Ifaddr) {
    ifa.dad_park();
    if !routed_elsewhere(net, ifa.addr, Some(dev)) {
        net.fib6.del_local(rtnl, ifa.addr);
    }
    net.dev6_addr_genid.fetch_add(1, Relaxed);
}

/// Whether IPv6 is up on `dev`: only then do its addresses have routes
/// (Linux takes an address's local route out in addrconf_ifdown and
/// puts it back in fixup_permanent_addr, and fib6_nh_init refuses an
/// on-link route to a device that is not IFF_UP)
pub fn dev_ready(dev: &NetDevice) -> bool {
    dev.is_up() && dev.in6_dev().if_flags() & if_flags::READY != 0
}

/// Whether a device IPv6 is up on, `but` aside, has `addr`: the
/// address's local route, one for all the devices that have it, is
/// that device's too (Linux has one such route for each: ifp->rt). An
/// address a device that is down keeps holds no route.
pub fn routed_elsewhere(net: &NetNamespace, addr: Ipv6Addr, but: Option<&NetDevice>) -> bool {
    net.devices().iter().any(|d| {
        but.is_none_or(|b| d.ifindex() != b.ifindex())
            && dev_ready(d)
            && d.in6_dev().find_addr(addr).is_some()
    })
}

/// Permanently tear down IPv6 state on `NETDEV_UNREGISTER`.
fn inet6dev_destroy(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>) {
    let idev = dev.in6_dev();
    idev.clear_if_flags();
    idev.exceptions.flush();
    net.fib6.sync_down_dev(rtnl, dev);
    if let Some(tbl) = crate::net::inet6::ndisc::nd_tbl_get() {
        tbl.flush_dev(dev);
    }
    inet6_flush_addrs(rtnl, net, dev);
    idev.all_nodes.store(false, Ordering::Release);
    idev.all_routers.store(false, Ordering::Release);
    idev.mc_clear();
    idev.ra_queue.lock().clear();
    idev.sysctl_unregister();
    crate::net::inet6::rtnetlink::notify_netconf6_del(net, dev);
}

/// Handle `NETDEV_CHANGEMTU` for IPv6 (Linux `addrconf_notify`): below
/// `IPV6_MIN_MTU` tear down IPv6; at or above `IPV6_MIN_MTU` update `MTU6`
/// and bring IPv6 back up if the device is up and was not ready.
fn inet6dev_changemtu(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>) {
    let mtu = dev.mtu();
    if mtu < IPV6_MIN_MTU {
        inet6dev_down(rtnl, net, dev);
    } else {
        let idev = dev.in6_dev();
        let orig = crate::net::inet6::devconf::mtu6(dev);
        idev.cnf.set(ci::MTU6, mtu as i32);
        net.fib6.sync_mtu(rtnl, dev, mtu, orig);
        idev.exceptions.update_mtu(mtu, orig);
        if dev.is_up() && idev.if_flags() & if_flags::READY == 0 {
            inet6dev_up(rtnl, net, dev);
        }
    }
}

/// Handle `NETDEV_CHANGENAME` for IPv6 (Linux `addrconf_notify`): move its
/// sysctl directories to the new name and re-announce IPv6 netconf.
fn inet6dev_changename(_rtnl: &RtnlGuard, net: &NetNamespace, dev: &NetDevice) {
    let dev_name = dev.name();
    let idev = dev.in6_dev();
    idev.sysctl_unregister();
    crate::net::inet6::rtnetlink::notify_netconf6_del(net, dev);
    idev.sysctl_register(&dev_name);
    crate::net::inet6::rtnetlink::notify_netconf6_new(net, dev);
}

#[cfg(not(test))]
static ADDR6_CHK_WORK: spin::Once<Arc<IrqSpinlock<DelayedWork>>> = spin::Once::new();
#[cfg(not(test))]
static NEXT_WAKE6_MS: AtomicU64 = AtomicU64::new(u64::MAX);

#[cfg(not(test))]
fn lifetime_work6() -> &'static Arc<IrqSpinlock<DelayedWork>> {
    ADDR6_CHK_WORK.call_once(|| {
        crate::util::kalloc::arc_nofail(IrqSpinlock::new(DelayedWork::new(check_lifetimes6)))
    })
}

/// Schedule `check_lifetimes6` to run after at most `delay_ms` milliseconds.
#[cfg(not(test))]
fn schedule_lifetime_check6(delay_ms: u64) {
    let now = monotonic_ms();
    let target = now.saturating_add(delay_ms);
    let mut cur = NEXT_WAKE6_MS.load(Ordering::Acquire);
    while target < cur {
        match NEXT_WAKE6_MS.compare_exchange_weak(cur, target, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {
                let ticks = crate::task::sched::ms_to_ticks(delay_ms.max(50)).max(1);
                SYSTEM_WQ.mod_delayed_work(lifetime_work6(), ticks);
                return;
            }
            Err(v) => cur = v,
        }
    }
}

#[cfg(test)]
fn schedule_lifetime_check6(_delay_ms: u64) {}

/// Periodic IPv6 address lifetime verification (Linux `addrconf_verify`):
/// deprecates addresses past `prefered_lft` (`IFA_F_DEPRECATED` + `RTM_NEWADDR`),
/// deletes addresses past `valid_lft` (`RTM_DELADDR`), and re-arms itself for
/// the next earliest temporary address deadline.
#[cfg(not(test))]
fn check_lifetimes6() {
    let r = rtnl::lock();
    NEXT_WAKE6_MS.store(u64::MAX, Ordering::Release);
    let now = monotonic_ms();
    let mut next_delay: Option<u64> = None;

    for net in crate::net::core::netns::all_net_ns() {
        for dev in net.devices() {
            let addrs = dev.in6_dev().addrs();
            for ifa in addrs {
                let flags = ifa.flags();
                if flags & IFA_F_PERMANENT != 0 {
                    continue;
                }
                let (age, valid, pref) = {
                    let m = *ifa.meta.read();
                    (now.saturating_sub(m.tstamp_ms), m.valid_lft, m.prefered_lft)
                };
                if valid != INFINITY_LIFE_TIME && age >= u64::from(valid).saturating_mul(1000) {
                    if let Ok(removed) = inet6_del_ifa(&r, &net, &dev, ifa.addr) {
                        crate::net::inet6::rtnetlink::notify_addr6(
                            &net,
                            &dev,
                            &removed,
                            crate::net::netlink::rtnetlink::RTM_DELADDR,
                            crate::net::netlink::NlInfo::default(),
                        );
                    }
                    continue;
                }
                if pref != INFINITY_LIFE_TIME
                    && age >= u64::from(pref).saturating_mul(1000)
                    && (flags & IFA_F_DEPRECATED) == 0
                {
                    ifa.set_flag(IFA_F_DEPRECATED);
                    crate::net::inet6::rtnetlink::notify_addr6(
                        &net,
                        &dev,
                        &ifa,
                        crate::net::netlink::rtnetlink::RTM_NEWADDR,
                        crate::net::netlink::NlInfo::default(),
                    );
                }
                if let Some(rem) = ifa.next_event_ms(now) {
                    next_delay = Some(next_delay.map_or(rem, |d| d.min(rem)));
                }
            }
        }
    }
    if let Some(delay) = next_delay {
        schedule_lifetime_check6(delay);
    }
    drop(r);
}

/// Check if `addr` is configured on `dev` (or any device in `net` if `dev` is `None`).
/// Matches Linux `ipv6_chk_addr_and_flags`: skips tentative/DAD-failed unless
/// `skip_dev_check` / flags permit.
pub fn ipv6_chk_addr(
    net: &NetNamespace,
    addr: Ipv6Addr,
    dev: Option<&NetDevice>,
    strict: bool,
) -> bool {
    let g = crate::sync::rcu::read_lock();
    let check_dev = |d: &NetDevice| {
        d.in6_dev()
            .addrs_rcu(&g)
            .any(|ifa| ifa.addr == addr && (!strict || ifa.is_usable()))
    };
    if let Some(d) = dev {
        check_dev(d)
    } else {
        net.devices_rcu(&g).any(check_dev)
    }
}

/// RFC 6724 section 5 source address selection (Linux `ipv6_dev_get_saddr`).
/// Selects the best usable local source address in `net` for `dst` leaving via `dst_dev`.
pub fn ipv6_dev_get_saddr(
    net: &NetNamespace,
    dst_dev: Option<&NetDevice>,
    dst: Ipv6Addr,
) -> Option<Ipv6Addr> {
    let dst_scope = dst.src_scope();
    let dst_ifindex = dst_dev.map(|d| d.ifindex()).unwrap_or(0);
    let oif_only = dst_dev.is_some_and(|d| d.in6_dev().cnf.get(ci::USE_OIF_ADDRS_ONLY) != 0);

    let mut best: Option<(Ipv6Addr, Score)> = None;
    let g = crate::sync::rcu::read_lock();
    for d in net.devices_rcu(&g) {
        if oif_only && dst_ifindex != 0 && d.ifindex() != dst_ifindex {
            continue;
        }
        // Link-local destinations must pick an address on the outgoing device.
        let same_dev = dst_ifindex != 0 && d.ifindex() == dst_ifindex;
        if dst.needs_scope_id() && dst_ifindex != 0 && !same_dev {
            continue;
        }
        for ifa in d.in6_dev().addrs_rcu(&g) {
            if !ifa.is_usable() {
                continue;
            }
            if ifa.addr.is_link_local() && dst_ifindex != 0 && !same_dev {
                continue;
            }
            let sc = score_candidate(ifa.addr, ifa.is_deprecated(), same_dev, dst, dst_scope);
            if best.is_none_or(|(_, b)| sc > b) {
                best = Some((ifa.addr, sc));
            }
        }
    }
    best.map(|(a, _)| a)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Score {
    /// Rule 1: prefer same address.
    same_addr: bool,
    /// Rule 2: prefer appropriate scope (smallest scope >= dst_scope, else largest < dst_scope).
    scope_rank: u8,
    /// Rule 3: avoid deprecated addresses.
    not_deprecated: bool,
    /// Rule 5: prefer outgoing interface.
    same_dev: bool,
    /// Rule 6: prefer matching label.
    same_label: bool,
    /// Rule 8: longest matching prefix with destination.
    common_plen: u8,
}

fn rfc6724_label(a: Ipv6Addr) -> u8 {
    if a.is_loopback() {
        0
    } else if a.is_ipv4_mapped() {
        4
    } else if a.is_unique_local() {
        13
    } else if a.addr_type() & addr_type::SITELOCAL != 0 {
        11
    } else {
        1
    }
}

fn score_candidate(
    cand: Ipv6Addr,
    deprecated: bool,
    same_dev: bool,
    dst: Ipv6Addr,
    dst_scope: u8,
) -> Score {
    let cand_scope = cand.src_scope();
    // Higher scope_rank is better: scopes >= dst_scope outrank smaller scopes,
    // and among scopes >= dst_scope, the smallest (tightest) wins.
    let scope_rank = if cand_scope >= dst_scope {
        128 + (16u8.saturating_sub(cand_scope))
    } else {
        cand_scope
    };
    Score {
        same_addr: cand == dst,
        scope_rank,
        not_deprecated: !deprecated,
        same_dev,
        same_label: rfc6724_label(cand) == rfc6724_label(dst),
        common_plen: cand.common_prefix_len(dst),
    }
}

/// Netdev lifecycle subscriber for IPv6 `Inet6Dev` state (Linux
/// `addrconf_notify`).
pub fn inet6dev_event(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    event: crate::net::core::dev::NetdevEvent,
) {
    use crate::net::core::dev::NetdevEvent;
    match event {
        NetdevEvent::Register => {
            dev.in6_dev().init(net, dev.mtu(), &dev.name());
            crate::net::inet6::ndisc::ra_init(dev);
            crate::net::inet6::rtnetlink::notify_netconf6_new(net, dev);
        }
        NetdevEvent::Up => inet6dev_up(rtnl, net, dev),
        NetdevEvent::Down => inet6dev_down(rtnl, net, dev),
        NetdevEvent::Unregister => inet6dev_destroy(rtnl, net, dev),
        NetdevEvent::ChangeMtu { old_mtu: _ } => inet6dev_changemtu(rtnl, net, dev),
        NetdevEvent::ChangeName => inet6dev_changename(rtnl, net, dev),
        NetdevEvent::ChangeAddr
        | NetdevEvent::ChangeFlags { .. }
        | NetdevEvent::ChangeCarrier
        | NetdevEvent::ChangeFeatures => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(nodad: bool) -> Inet6Ifaddr {
        let ifa = Inet6Ifaddr::new(
            Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]),
            64,
        );
        if nodad {
            ifa.set_flag(IFA_F_NODAD);
        }
        ifa
    }

    fn failed(ifa: &Inet6Ifaddr) -> bool {
        ifa.flags() & IFA_F_DADFAILED != 0
    }

    #[test]
    fn only_the_run_under_way_ends_duplicate_detection() {
        let ifa = addr(false);
        assert_eq!(ifa.dad(), Dad::Pre);
        let old = ifa.dad_begin();
        assert!(ifa.is_tentative());
        // The device goes down: the run's timer, when it fires, ends
        // nothing, down or up again with a new run under way
        ifa.dad_park();
        assert_eq!(ifa.dad(), Dad::Pre);
        assert!(!ifa.dad_end(old));
        assert!(ifa.is_tentative());
        let new = ifa.dad_begin();
        assert_ne!(new, old);
        assert!(!ifa.dad_end(old));
        assert!(ifa.is_tentative());
        assert!(ifa.dad_end(new));
        assert!(!ifa.is_tentative());
        assert_eq!(ifa.dad(), Dad::Post);
        // A run ends once
        assert!(!ifa.dad_end(new));
    }

    #[test]
    fn a_duplicate_ends_the_run_and_a_later_run_clears_it() {
        let ifa = addr(false);
        let run = ifa.dad_begin();
        ifa.dad_fail();
        assert!(!ifa.dad_end(run));
        assert!(ifa.is_tentative() && failed(&ifa));
        // Down and up: detection runs again, and may pass
        ifa.dad_park();
        let run = ifa.dad_begin();
        assert!(failed(&ifa));
        assert!(ifa.dad_end(run));
        assert!(!ifa.is_tentative() && !failed(&ifa));
    }

    #[test]
    fn a_duplicate_ends_only_a_run_under_way() {
        // Seen as the run's time was up: the address is good
        let ifa = addr(false);
        let run = ifa.dad_begin();
        assert!(ifa.dad_end(run));
        assert!(!ifa.dad_fail());
        assert_eq!(ifa.dad(), Dad::Post);
        assert!(!ifa.is_tentative() && !failed(&ifa));
        // Seen as the device went down: detection runs when it is up
        let ifa = addr(false);
        ifa.dad_begin();
        ifa.dad_park();
        assert!(!ifa.dad_fail());
        assert_eq!(ifa.dad(), Dad::Pre);
        assert!(ifa.is_tentative() && !failed(&ifa));
        // Before any run: nothing to end
        let ifa = addr(false);
        assert!(!ifa.dad_fail());
        assert_eq!(ifa.dad(), Dad::Pre);
        assert!(!failed(&ifa));
        // A run under way ends, the address tentative and failed
        let run = ifa.dad_begin();
        assert!(ifa.dad_fail());
        assert!(ifa.is_tentative() && failed(&ifa));
        assert!(!ifa.dad_end(run));
    }

    #[test]
    fn an_address_without_detection_is_not_tentative_when_parked() {
        let ifa = addr(true);
        ifa.dad_skip();
        assert_eq!(ifa.dad(), Dad::Post);
        ifa.dad_park();
        assert_eq!(ifa.dad(), Dad::Pre);
        assert!(!ifa.is_tentative());
    }

    #[test]
    fn rfc6724_prefers_matching_scope_and_prefix() {
        let dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 1, 0, 0, 0, 0, 99]);
        let dst_scope = dst.src_scope();
        let ll = Ipv6Addr::from_segments([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let g1 = Ipv6Addr::from_segments([0x2001, 0xdb8, 1, 0, 0, 0, 0, 1]);
        let g2 = Ipv6Addr::from_segments([0x2001, 0xdb8, 2, 0, 0, 0, 0, 1]);

        let s_ll = score_candidate(ll, false, true, dst, dst_scope);
        let s_g1 = score_candidate(g1, false, true, dst, dst_scope);
        let s_g2 = score_candidate(g2, false, true, dst, dst_scope);
        let s_g1_dep = score_candidate(g1, true, true, dst, dst_scope);

        assert!(s_g1 > s_ll);
        assert!(s_g1 > s_g2);
        assert!(s_g1 > s_g1_dep);

        // For link-local destination, link-local source outranks global.
        let ll_dst = Ipv6Addr::from_segments([0xfe80, 0, 0, 0, 0, 0, 0, 2]);
        let s_ll2 = score_candidate(ll, false, true, ll_dst, ll_dst.src_scope());
        let s_g1_for_ll = score_candidate(g1, false, true, ll_dst, ll_dst.src_scope());
        assert!(s_ll2 > s_g1_for_ll);
    }
}
