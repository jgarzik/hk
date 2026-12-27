//! IPv4 interface addresses (Linux net/ipv4/devinet.c)
//!
//! Each device keeps its IPv4 addresses on its [`InDevice`]'s
//! `ifa_list` (Linux in_device; IPv6 gets an `inet6_dev` sibling). An
//! address is an [`InIfaddr`]: local address, prefix, optional
//! broadcast, label, scope and flags. Within a subnet the first address
//! is primary and later ones are `IFA_F_SECONDARY`, like Linux: the
//! list holds the primaries (by scope, in insertion order) and then the
//! secondaries. Every address is also on the namespace-keyed hash
//! `INET_ADDR_LST` by local address (Linux inet_addr_lst), for
//! `ip_dev_find`.
//!
//! Adding an address installs its FIB routes (`fib_add_ifaddr`): a local
//! /32 in table local always, and while the device is up the subnet
//! broadcast (local) and the prefix route (main, scope link). Deleting it
//! removes them again (`fib_inetaddr_down`); deleting a primary also deletes
//! its secondaries unless `promote_secondaries` is enabled.
//!
//! ## Locking
//!
//! Writers hold RTNL (callers pass the `RtnlGuard`) and the lists' own
//! leaf writer locks; readers (source selection on transmit, possibly
//! under a socket lock, `ip_dev_find`, dumps) walk the lists under
//! `rcu::read_lock`, with no lock and no copy (Linux
//! in_dev_for_each_ifa_rcu). An address deleted is freed a grace period
//! later (`RcuUnlinked::defer_with`, Linux inet_free_ifa's call_rcu).
//! Its address fields never change once it is listed; `flags` is an
//! `AtomicU32` read locklessly (Linux READ_ONCE), and `label`,
//! `rt_priority`, `proto`, and lifetimes live under the per-address leaf
//! `SpinRwLock` (`meta`), updated under RTNL. Order: RTNL -> address
//! lists -> FIB -> netlink socket queues (notifications).

use crate::util::string::until_nul;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, Ordering::Relaxed};

use crate::net::NetNamespace;
use crate::net::core::device::NetDevice;
use crate::net::core::rtnl::{self, RtnlGuard};
use crate::net::inet::devconf::{self, ci};
use crate::net::inet::fib;
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet::netconf;
use crate::net::inet::rtnetlink as inet_rtnl;
use crate::net::netlink::rtnetlink;
use crate::net::netlink::{ExtAck, NlInfo};
use crate::sync::IrqSpinlock;
use crate::sync::rcu::{RcuHead, RcuReadGuard};
use crate::task::workqueue::{DelayedWork, SYSTEM_WQ};
use crate::util::error::KernelError;
use crate::util::hash::hash_32;
use crate::util::list::Link;
use crate::util::rculist::{RcuIter, RcuList, RcuUnlinked};

/// Address flags (Linux IFA_F_*)
pub const IFA_F_SECONDARY: u32 = 0x01;
pub const IFA_F_DEPRECATED: u32 = 0x20;
pub const IFA_F_NOPREFIXROUTE: u32 = 0x200;
pub const IFA_F_PERMANENT: u32 = 0x80;
/// Flags that only make sense for IPv6 (cleared on IPv4 addresses)
const IPV6ONLY_FLAGS: u32 = 0x02 | 0x04 | 0x08 | 0x10 | 0x40 | 0x100 | 0x800;

use crate::net::uapi::{
    IFNAMSIZ, INFINITY_LIFE_TIME, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE,
};
use crate::time::monotonic_ms;

/// An address label (Linux ifa_label[IFNAMSIZ]): at most 15 bytes,
/// NUL-padded, held inline
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IfaLabel([u8; IFNAMSIZ]);

impl IfaLabel {
    /// `s`, cut at 15 bytes (on a character boundary)
    pub fn new(s: &str) -> Self {
        let mut n = s.len().min(IFNAMSIZ - 1);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        let mut b = [0; IFNAMSIZ];
        b[..n].copy_from_slice(&s.as_bytes()[..n]);
        Self(b)
    }

    pub fn as_str(&self) -> &str {
        // Built from a str cut on a character boundary
        core::str::from_utf8(until_nul(&self.0)).unwrap_or("")
    }
}

impl core::fmt::Debug for IfaLabel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Mutable non-TX metadata of an [`InIfaddr`], updated under RTNL and read
/// coherently under the per-address leaf `SpinRwLock` (avoids 5-field
/// lifetime tearing across `cacheinfo`, `next_event_ms`, and `dup`).
#[derive(Clone, Copy)]
struct IfaMeta {
    label: IfaLabel,
    rt_priority: u32,
    proto: u8,
    valid_lft: u32,
    prefered_lft: u32,
    cstamp_ms: u64,
    tstamp_ms: u64,
}

/// One IPv4 address on a device (Linux struct in_ifaddr). Built
/// unlinked, then given to `inet_insert_ifa`, which shares it.
pub struct InIfaddr {
    /// Local address
    pub local: Ipv4Addr,
    /// Peer/prefix address (equal to `local` except point-to-point)
    pub address: Ipv4Addr,
    /// Prefix length
    pub prefixlen: u8,
    /// Broadcast address (unspecified = none)
    pub broadcast: Ipv4Addr,
    /// Scope (RT_SCOPE_*)
    pub scope: u8,
    /// IFA_F_* flags (Linux ifa_flags, READ_ONCE by lock-free RCU readers)
    flags: AtomicU32,
    /// Label, prefix-route priority, originating protocol, and lifetime
    /// timestamps (all read/written coherently under a leaf `SpinRwLock`).
    meta: crate::sync::SpinRwLock<IfaMeta>,
    /// The device it is on (Linux ifa_dev), set when inserted
    dev: Weak<NetDevice>,
    /// Its device's namespace (`NetNamespace::id`), the hash key's half
    net_id: u64,
    /// On its device's `ifa_list`
    ifa_link: Link,
    /// On its `INET_ADDR_LST` chain (Linux ifa->hash)
    hash: Link,
    /// Freed through it a grace period after it leaves both lists
    rcu: RcuHead,
}

crate::adapter!(pub IfaList, InIfaddr, ifa_link);
crate::adapter!(IfaHash, InIfaddr, hash);
crate::rcu_head!(InIfaddr, rcu);

impl InIfaddr {
    /// A permanent address `local/prefixlen` labelled `label`
    pub fn new(local: Ipv4Addr, prefixlen: u8, label: &str) -> Self {
        let now = monotonic_ms();
        Self {
            local,
            address: local,
            prefixlen,
            broadcast: Ipv4Addr(0),
            scope: RT_SCOPE_UNIVERSE,
            flags: AtomicU32::new(IFA_F_PERMANENT),
            meta: crate::sync::SpinRwLock::new(IfaMeta {
                label: IfaLabel::new(label),
                rt_priority: 0,
                proto: 0,
                valid_lft: INFINITY_LIFE_TIME,
                prefered_lft: INFINITY_LIFE_TIME,
                cstamp_ms: now,
                tstamp_ms: now,
            }),
            dev: Weak::new(),
            net_id: 0,
            ifa_link: Link::new(),
            hash: Link::new(),
            rcu: RcuHead::new(),
        }
    }

    /// Current label copy (under leaf read lock).
    pub fn label(&self) -> IfaLabel {
        self.meta.read().label
    }

    /// Set label before insertion on an unlinked `InIfaddr`.
    pub fn init_label(&mut self, label: IfaLabel) {
        self.meta.get_mut().label = label;
    }

    /// Update label under RTNL (Linux `inetdev_changename`).
    pub fn set_label(&self, _rtnl: &RtnlGuard, label: IfaLabel) {
        self.meta.write().label = label;
    }

    /// An unlinked copy, to build a changed address from
    pub fn dup(&self) -> Self {
        let (m, flags) = {
            let g = self.meta.read();
            (*g, self.flags())
        };
        let mut n = Self::new(self.local, self.prefixlen, m.label.as_str());
        n.address = self.address;
        n.broadcast = self.broadcast;
        n.scope = self.scope;
        n.set_flags(flags);
        *n.meta.get_mut() = m;
        n
    }

    /// IFA_F_* flags
    pub fn flags(&self) -> u32 {
        self.flags.load(Relaxed)
    }

    pub fn set_flags(&self, v: u32) {
        self.flags.store(v, Relaxed);
    }

    /// Metric of the prefix route
    pub fn rt_priority(&self) -> u32 {
        self.meta.read().rt_priority
    }

    pub fn set_rt_priority(&self, v: u32) {
        self.meta.write().rt_priority = v;
    }

    /// Originating protocol (IFA_PROTO)
    pub fn proto(&self) -> u8 {
        self.meta.read().proto
    }

    pub fn set_proto(&self, v: u8) {
        self.meta.write().proto = v;
    }

    pub fn valid_lft(&self) -> u32 {
        self.meta.read().valid_lft
    }

    pub fn prefered_lft(&self) -> u32 {
        self.meta.read().prefered_lft
    }

    /// Set preferred and valid lifetimes in seconds (Linux `set_ifa_lifetime`):
    /// clears `IFA_F_PERMANENT | IFA_F_DEPRECATED`, sets `IFA_F_PERMANENT` if
    /// `valid == INFINITY_LIFE_TIME`, sets `IFA_F_DEPRECATED` if
    /// `prefered == 0`, and updates `tstamp` (preserving non-zero `cstamp`).
    pub fn set_lifetime(&self, prefered: u32, valid: u32) {
        let mut m = self.meta.write();
        let mut f = self.flags() & !(IFA_F_PERMANENT | IFA_F_DEPRECATED);
        m.valid_lft = valid;
        if valid == INFINITY_LIFE_TIME {
            f |= IFA_F_PERMANENT;
        }
        m.prefered_lft = prefered;
        if prefered == 0 {
            f |= IFA_F_DEPRECATED;
        }
        self.set_flags(f);
        let now = monotonic_ms();
        m.tstamp_ms = now;
        if m.cstamp_ms == 0 {
            m.cstamp_ms = now;
        }
    }

    /// Remaining `(prefered, valid)` lifetimes in seconds and
    /// `(cstamp, tstamp)` in centiseconds (1/100 s since boot) for
    /// `IFA_CACHEINFO` (Linux `inet_fill_ifaddr` -> `put_cacheinfo`).
    pub fn cacheinfo(&self) -> (u32, u32, u32, u32) {
        let (m, flags) = {
            let g = self.meta.read();
            (*g, self.flags())
        };
        let tstamp = m.tstamp_ms;
        let cstamp = m.cstamp_ms;
        if flags & IFA_F_PERMANENT != 0 {
            return (
                INFINITY_LIFE_TIME,
                INFINITY_LIFE_TIME,
                (cstamp / 10) as u32,
                (tstamp / 10) as u32,
            );
        }
        let now = monotonic_ms();
        let elapsed_s = (now.saturating_sub(tstamp) / 1000).min(u64::from(u32::MAX)) as u32;
        let pref = m.prefered_lft;
        let valid = m.valid_lft;
        let pref_rem = if pref == INFINITY_LIFE_TIME {
            INFINITY_LIFE_TIME
        } else {
            pref.saturating_sub(elapsed_s)
        };
        let valid_rem = if valid == INFINITY_LIFE_TIME {
            INFINITY_LIFE_TIME
        } else {
            valid.saturating_sub(elapsed_s)
        };
        (
            pref_rem,
            valid_rem,
            (cstamp / 10) as u32,
            (tstamp / 10) as u32,
        )
    }

    /// Milliseconds until this address next needs a lifetime event (deprecation
    /// or expiry), or `None` if permanent / infinite.
    fn next_event_ms(&self, now: u64) -> Option<u64> {
        let (m, flags) = {
            let g = self.meta.read();
            (*g, self.flags())
        };
        if flags & IFA_F_PERMANENT != 0 {
            return None;
        }
        let age = now.saturating_sub(m.tstamp_ms);
        let valid = m.valid_lft;
        let pref = m.prefered_lft;
        let mut soonest: Option<u64> = None;
        if valid != INFINITY_LIFE_TIME {
            let rem = u64::from(valid).saturating_mul(1000).saturating_sub(age);
            soonest = Some(rem);
        }
        if pref != INFINITY_LIFE_TIME && (flags & IFA_F_DEPRECATED) == 0 {
            let rem = u64::from(pref).saturating_mul(1000).saturating_sub(age);
            soonest = Some(soonest.map_or(rem, |s| s.min(rem)));
        }
        soonest
    }

    /// Netmask for the prefix
    pub fn mask(&self) -> Ipv4Addr {
        inet_make_mask(self.prefixlen)
    }

    /// Network prefix (address & mask)
    pub fn prefix(&self) -> Ipv4Addr {
        self.address.mask(self.mask())
    }

    /// Linux inet_ifa_match: `addr` lies in this address's subnet
    pub fn matches(&self, addr: Ipv4Addr) -> bool {
        (addr.0 ^ self.address.0) & self.mask().0 == 0
    }

    /// Secondary address
    pub fn is_secondary(&self) -> bool {
        self.flags() & IFA_F_SECONDARY != 0
    }

    /// Same subnet as `o` (Linux: equal ifa_mask, inet_ifa_match)
    pub fn same_subnet(&self, o: &InIfaddr) -> bool {
        self.prefixlen == o.prefixlen && self.matches(o.address)
    }
}

/// Netmask with `prefixlen` leading ones
pub fn inet_make_mask(prefixlen: u8) -> Ipv4Addr {
    match prefixlen {
        0 => Ipv4Addr(0),
        n if n >= 32 => Ipv4Addr(u32::MAX),
        n => Ipv4Addr(u32::MAX << (32 - u32::from(n))),
    }
}

/// Prefix length of a contiguous netmask, or None (Linux bad_mask)
pub fn inet_mask_len(mask: Ipv4Addr) -> Option<u8> {
    let ones = mask.0.leading_ones();
    if mask.0.checked_shl(ones).unwrap_or(0) != 0 {
        return None;
    }
    Some(ones as u8)
}

/// A device's IPv4 state (Linux struct in_device)
pub struct InDevice {
    /// Addresses: primaries (by scope) then secondaries (Linux
    /// ifa_list); read under RCU, changed under RTNL
    pub ifa_list: RcuList<IfaList>,
    /// Configuration (Linux in_dev->cnf): net/ipv4/conf/<dev>
    pub cnf: crate::net::inet::devconf::DevConf,
    /// ARP parameters (Linux in_dev->arp_parms): net/ipv4/neigh/<dev>
    pub arp_parms: crate::net::core::neigh::NeighParms,
    /// The registration of its net/ipv4/{conf,neigh}/<name> directories
    /// (Linux cnf.sysctl, arp_parms->sysctl_table): set and taken
    /// under RTNL, read by /proc lookups (spin leaf)
    sysctl: crate::sync::Spinlock<Option<Arc<crate::net::core::sysctl::DevSysctl>>>,
    /// IPv4 left the device: it is unregistered or its MTU is too small
    /// (Linux dev->ip_ptr NULL). Written under RTNL; a reader may act
    /// on the old value as one of Linux's on the old in_device.
    off: AtomicBool,
    /// How many times IPv4 was put on the device: a route held since
    /// before the last one is dead (`route::HeldRt`; Linux finds those
    /// in rt_flush_dev). Written under RTNL while `off`.
    genid: AtomicU32,

    /// The device is in the all-hosts group (ip_mc_up); serialized by RTNL
    all_hosts: crate::sync::Spinlock<bool>,
}

/// The least MTU IPv4 works on a device with (Linux IPV4_MIN_MTU,
/// inetdev_valid_mtu)
pub const IPV4_MIN_MTU: u32 = 68;

impl Default for InDevice {
    fn default() -> Self {
        Self {
            ifa_list: RcuList::new(),
            cnf: crate::net::inet::devconf::DevConf::dflt(),
            arp_parms: crate::net::core::neigh::NeighParms::arp_default(),
            sysctl: crate::sync::Spinlock::new(None),
            off: AtomicBool::new(false),
            genid: AtomicU32::new(0),
            all_hosts: crate::sync::Spinlock::new(false),
        }
    }
}

impl InDevice {
    /// Registration of `dev` (this device) in `net` (Linux
    /// inetdev_init): the namespace's default configuration, state
    /// bits included, ARP's default parameters without theirs
    /// (neigh_parms_alloc), and
    /// its sysctl directories (devinet_sysctl_register)
    pub fn init(&self, net: &crate::net::NetNamespace, name: &str) {
        self.cnf.copy_from(&net.devconf_dflt);
        if let Some(tbl) = crate::net::inet::arp::arp_tbl_get() {
            self.arp_parms.copy_from(&tbl.parms);
        }
        self.sysctl_register(name);
        self.genid.fetch_add(1, Ordering::Relaxed);
        // Last, as Linux sets ip_ptr: packets may come in from now on
        // (Release: who sees it on sees the new `genid`)
        self.off.store(false, Ordering::Release);
    }

    /// The device does IPv4 (Linux __in_dev_get_rcu(dev) != NULL)
    pub fn is_on(&self) -> bool {
        !self.off.load(Ordering::Acquire)
    }

    /// Which time it is that IPv4 is on the device
    pub fn genid(&self) -> u32 {
        self.genid.load(Ordering::Relaxed)
    }

    /// Register its net/ipv4/{conf,neigh}/`name` directories (Linux
    /// devinet_sysctl_register: neigh_sysctl_register and
    /// __devinet_sysctl_register), replacing any registration; without
    /// memory it has none (Linux fails the device's registration)
    pub fn sysctl_register(&self, name: &str) {
        use crate::net::core::sysctl::DevSysctl;
        let reg = crate::util::kalloc::try_arc(DevSysctl::new(alloc::string::String::from(name)));
        let old = core::mem::replace(&mut *self.sysctl.lock(), reg.ok());
        if let Some(o) = old {
            o.start_unregistering();
        }
    }

    /// Take its directories back (Linux devinet_sysctl_unregister):
    /// their lookups and open files are ENOENT from now on
    pub fn sysctl_unregister(&self) {
        let old = self.sysctl.lock().take();
        if let Some(o) = old {
            o.start_unregistering();
        }
    }

    /// Its registration, if any
    pub fn sysctl_reg(&self) -> Option<Arc<crate::net::core::sysctl::DevSysctl>> {
        self.sysctl.lock().clone()
    }

    /// The addresses, while `g` is held (Linux in_dev_for_each_ifa_rcu)
    pub fn addrs<'a>(&'a self, g: &'a RcuReadGuard) -> RcuIter<'a, IfaList> {
        self.ifa_list.iter(g)
    }

    /// Any address
    pub fn has_addrs(&self) -> bool {
        !self.ifa_list.is_empty()
    }
}

/// Buckets of `INET_ADDR_LST` (Linux IN4_ADDR_HSIZE)
const IN4_ADDR_HSIZE_SHIFT: u32 = 8;
const IN4_ADDR_HSIZE: usize = 1 << IN4_ADDR_HSIZE_SHIFT;

/// Every namespace's addresses by (namespace, local address) (Linux
/// inet_addr_lst): read under RCU, changed under RTNL
static INET_ADDR_LST: [RcuList<IfaHash>; IN4_ADDR_HSIZE] =
    [const { RcuList::new() }; IN4_ADDR_HSIZE];

/// Linux inet_addr_hash: the address mixed with the namespace, hash_32
fn inet_addr_hash(net_id: u64, addr: Ipv4Addr) -> usize {
    // The low 32 bits of `net_id` mix enough.
    let val = addr.0 ^ (net_id as u32);
    hash_32(val, IN4_ADDR_HSIZE_SHIFT) as usize
}

fn hash_chain(ifa: &InIfaddr) -> &'static RcuList<IfaHash> {
    &INET_ADDR_LST[inet_addr_hash(ifa.net_id, ifa.local)]
}

/// Linux inet_select_addr: a source address on `dev` with scope <= `scope`
/// (preferring one in `dst`'s subnet), else any non-link-scope primary of
/// another device in the namespace; walked under RCU, no copy
pub fn inet_select_addr(
    net: &NetNamespace,
    dev: &NetDevice,
    dst: Ipv4Addr,
    scope: u8,
) -> Option<Ipv4Addr> {
    let g = crate::sync::rcu::read_lock();
    let mut first = None;
    for ifa in dev.in_dev().addrs(&g) {
        if ifa.is_secondary() || ifa.scope > scope {
            continue;
        }
        if dst.is_unspecified() || ifa.matches(dst) {
            return Some(ifa.local);
        }
        if first.is_none() {
            first = Some(ifa.local);
        }
    }
    if first.is_some() {
        return first;
    }
    // Any device (lo first, so 127.0.0.1 is never preferred here: its
    // scope is host); Linux in_dev_select_addr
    net.devices_rcu(&g).find_map(|d| {
        d.in_dev()
            .addrs(&g)
            .find(|ifa| !ifa.is_secondary() && ifa.scope != RT_SCOPE_LINK && ifa.scope <= scope)
            .map(|ifa| ifa.local)
    })
}

/// `a`, and `b` unless it is 0, are in one subnet of `dev` (Linux
/// inet_addr_onlink)
pub fn inet_addr_onlink(dev: &NetDevice, a: Ipv4Addr, b: Ipv4Addr) -> bool {
    let g = crate::sync::rcu::read_lock();
    dev.in_dev()
        .addrs(&g)
        .any(|ifa| ifa.matches(a) && (b.is_unspecified() || ifa.matches(b)))
}

/// Our address `local` (0: any) of scope `scope` or wider, on `dev` (None:
/// on any device) with `dst`, unless that is 0, in its subnet (Linux
/// inet_confirm_addr)
pub fn inet_confirm_addr(
    net: &NetNamespace,
    dev: Option<&NetDevice>,
    dst: Ipv4Addr,
    local: Ipv4Addr,
    scope: u8,
) -> Option<Ipv4Addr> {
    let g = crate::sync::rcu::read_lock();
    match dev {
        Some(d) => confirm_addr_indev(d, &g, dst, local, scope),
        None => net
            .devices_rcu(&g)
            .find_map(|d| confirm_addr_indev(d, &g, dst, local, scope)),
    }
}

/// Linux confirm_addr_indev: an address that fits and one whose subnet
/// does are looked for in one walk
fn confirm_addr_indev(
    dev: &NetDevice,
    g: &crate::sync::rcu::RcuReadGuard,
    dst: Ipv4Addr,
    local: Ipv4Addr,
    scope: u8,
) -> Option<Ipv4Addr> {
    let localnet = dev.in_dev().cnf.get(ci::ROUTE_LOCALNET) != 0;
    let floor = if localnet {
        RT_SCOPE_LINK
    } else {
        RT_SCOPE_HOST
    };
    let (any_local, any_dst) = (local.is_unspecified(), dst.is_unspecified());
    let (mut addr, mut same) = (None, false);
    for ifa in dev.in_dev().addrs(g) {
        let fits = ifa.scope.min(floor) <= scope;
        if addr.is_none() && (any_local || local == ifa.local) && fits {
            addr = Some(ifa.local);
            if same {
                break;
            }
        }
        if same {
            continue;
        }
        same = (any_local || ifa.matches(local)) && (any_dst || ifa.matches(dst));
        let Some(a) = addr.filter(|_| same) else {
            continue;
        };
        // Is the address chosen in dst's subnet? If not, this one is
        if !any_local || any_dst || ifa.matches(a) {
            break;
        }
        if fits {
            addr = Some(ifa.local);
            break;
        }
        same = false;
    }
    addr.filter(|_| same)
}

/// Device owning local address `addr` (Linux __ip_dev_find, by the
/// address hash under RCU)
pub fn ip_dev_find(net: &NetNamespace, addr: Ipv4Addr) -> Option<Arc<NetDevice>> {
    let g = crate::sync::rcu::read_lock();
    INET_ADDR_LST[inet_addr_hash(net.id, addr)]
        .iter(&g)
        .find(|ifa| ifa.local == addr && ifa.net_id == net.id)
        .and_then(|ifa| ifa.dev.upgrade())
}

/// Insert `ifa` on `dev` (RTNL held; Linux __inet_insert_ifa): EEXIST for the
/// local address in the same subnet, EINVAL for a secondary of another
/// scope (each with Linux's message for `ext`); secondaries are
/// detected here. A
/// primary goes after the last primary of its scope or a wider one,
/// a secondary last. The RTM_NEWADDR notification precedes the FIB
/// update like Linux.
pub fn inet_insert_ifa(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    mut ifa: InIfaddr,
    nl: NlInfo,
    ext: Option<&ExtAck>,
) -> Result<(), KernelError> {
    if !dev.in_dev().is_on() {
        return Err(KernelError::NoBufferSpace);
    }
    ifa.set_flags(ifa.flags() & !(IFA_F_SECONDARY | IPV6ONLY_FLAGS));
    let mut last_primary: *const InIfaddr = core::ptr::null();
    {
        let g = crate::sync::rcu::read_lock();
        for ifa1 in dev.in_dev().addrs(&g) {
            if !ifa1.is_secondary() && ifa.scope <= ifa1.scope {
                last_primary = ifa1;
            }
            if ifa1.same_subnet(&ifa) {
                if ifa1.local == ifa.local {
                    ext.inspect(|e| e.msg("ipv4: Address already assigned"));
                    return Err(KernelError::AlreadyExists);
                }
                if ifa1.scope != ifa.scope {
                    ext.inspect(|e| e.msg("ipv4: Invalid scope value"));
                    return Err(KernelError::InvalidArgument);
                }
                ifa.set_flags(ifa.flags() | IFA_F_SECONDARY);
            }
        }
    }
    ifa.dev = Arc::downgrade(dev);
    ifa.net_id = net.id;
    let ifa = crate::util::kalloc::try_arc(ifa)?;
    let list = &dev.in_dev().ifa_list;
    if ifa.is_secondary() {
        list.push_back(Arc::clone(&ifa));
    } else {
        // RTNL keeps the list as walked: the position is still there
        list.insert_after(Arc::clone(&ifa), |x| core::ptr::eq(x, last_primary));
    }
    hash_chain(&ifa).push_back(Arc::clone(&ifa));
    inet_rtnl::notify_addr(net, dev, &ifa, rtnetlink::RTM_NEWADDR, nl);
    fib::fib_add_ifaddr(rtnl, net, dev, &ifa);
    // Linux fib_inetaddr_event NETDEV_UP: recover multipath hops marked dead
    // when the device lost its last address while staying UP.
    if dev.is_up() {
        fib::fib_sync_up(rtnl, net, dev);
    }
    addr_genid_bump(net);
    if let Some(delay) = ifa.next_event_ms(monotonic_ms()) {
        schedule_lifetime_check(delay);
    }
    Ok(())
}

/// Bump the namespace address generation (Linux fib_inetaddr_event; RTNL held).
fn addr_genid_bump(net: &NetNamespace) {
    let next = net.dev_addr_genid.load(Ordering::Relaxed).wrapping_add(1);
    net.dev_addr_genid.store(next, Ordering::Release);
}

/// The change count of `net`'s addresses and devices, never 0 (Linux
/// inet_base_seq)
pub fn inet_base_seq(net: &NetNamespace) -> u32 {
    let genid = net.dev_addr_genid.load(Ordering::Acquire);
    genid.wrapping_add(net.dev_base_seq()).max(1)
}

/// An address unlinked from its device's list and the hash (Linux
/// __inet_del_ifa's step 2)
struct Unlinked {
    list: RcuUnlinked<IfaList>,
    hash: Option<RcuUnlinked<IfaHash>>,
}

impl Unlinked {
    fn ifa(&self) -> &InIfaddr {
        self.list.item()
    }
}

impl Unlinked {
    /// Free it after a grace period, without waiting
    fn free(self) {
        match self.hash {
            Some(h) => self.list.defer_with(h),
            None => self.list.defer(),
        }
    }
}

/// Unlink the first address of `dev` that `pick` accepts (RTNL held)
fn ifa_unlink(dev: &NetDevice, pick: impl FnMut(&InIfaddr) -> bool) -> Option<Unlinked> {
    let list = dev.in_dev().ifa_list.remove_first(pick)?;
    let ifa = list.item();
    let hash = hash_chain(ifa).remove_first(|x| core::ptr::eq(x, ifa));
    Some(Unlinked { list, hash })
}

/// Unlink an address of `dev`, announce it and remove its routes, then
/// free it after a grace period (Linux __inet_del_ifa's steps 2 and 3,
/// then inet_free_ifa)
fn inet_unlink_ifa(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &NetDevice,
    pick: impl FnMut(&InIfaddr) -> bool,
    nl: NlInfo,
) -> bool {
    let Some(gone) = ifa_unlink(dev, pick) else {
        return false;
    };
    inet_rtnl::notify_addr(net, dev, gone.ifa(), rtnetlink::RTM_DELADDR, nl);
    fib::fib_inetaddr_down(rtnl, net, dev, gone.ifa());
    addr_genid_bump(net);
    gone.free();
    true
}

/// Delete `ifa` from `dev` (Linux `__inet_del_ifa`):
/// when `promote_secondaries` is disabled (or the device is being destroyed),
/// deleting a primary also deletes all secondaries of its subnet; when
/// `promote_secondaries` is enabled (on `dev` or `all`), the first secondary
/// of the subnet is promoted to primary, announced with `RTM_NEWADDR`, and
/// subnet routes are reinstalled with its address as preferred source.
pub fn inet_del_ifa(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    ifa: &InIfaddr,
    nl: NlInfo,
) {
    inet_del_ifa_inner(rtnl, net, dev, ifa, nl, false);
}

fn inet_del_ifa_inner(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    ifa: &InIfaddr,
    nl: NlInfo,
    destroying: bool,
) {
    let listed = {
        let g = crate::sync::rcu::read_lock();
        dev.in_dev().addrs(&g).any(|x| core::ptr::eq(x, ifa))
    };
    if !listed {
        return;
    }
    let do_promote = !destroying
        && (net.devconf_all.get(ci::PROMOTE_SECONDARIES) != 0
            || dev.in_dev().cnf.get(ci::PROMOTE_SECONDARIES) != 0);

    if !ifa.is_secondary() {
        if !do_promote {
            let sec = |x: &InIfaddr| x.is_secondary() && x.same_subnet(ifa);
            while inet_unlink_ifa(rtnl, net, dev, sec, nl) {}
            inet_unlink_ifa(rtnl, net, dev, |x| core::ptr::eq(x, ifa), nl);
            return;
        }
        // Snapshot subnet secondaries before unlinking the primary so we can
        // remove their routes cleanly, promote the first one, and reinstall
        // subnet routes with the new primary as prefsrc (Linux __inet_del_ifa).
        let secs: Vec<Arc<InIfaddr>> = dev
            .in_dev()
            .ifa_list
            .snapshot()
            .into_iter()
            .filter(|x| x.is_secondary() && x.same_subnet(ifa))
            .collect();
        for s in &secs {
            // Pass the outgoing primary (`iprim`) so del_ifaddr_scan ignores
            // addresses in its subnet and removes stale broadcast/local routes
            // referencing the old primary (Linux __inet_del_ifa).
            fib::fib_del_ifaddr(rtnl, net, dev, s, Some(ifa));
        }
        inet_unlink_ifa(rtnl, net, dev, |x| core::ptr::eq(x, ifa), nl);
        if let Some(prom) = secs.first() {
            prom.set_flags(prom.flags() & !IFA_F_SECONDARY);
            inet_rtnl::notify_addr(net, dev, prom, rtnetlink::RTM_NEWADDR, nl);
            for s in &secs {
                fib::fib_add_ifaddr(rtnl, net, dev, s);
            }
            if dev.is_up() {
                fib::fib_sync_up(rtnl, net, dev);
            }
            addr_genid_bump(net);
        }
        return;
    }
    inet_unlink_ifa(rtnl, net, dev, |x| core::ptr::eq(x, ifa), nl);
}

/// The address on `dev` with `local` in the subnet of `local/prefixlen`
/// at `address` (Linux find_matching_ifa)
pub fn find_matching_ifa(dev: &NetDevice, new: &InIfaddr) -> Option<Arc<InIfaddr>> {
    dev.in_dev()
        .ifa_list
        .find(|x| x.local == new.local && x.same_subnet(new))
}

/// Update an existing address in place (NLM_F_REPLACE; Linux
/// inet_rtm_newaddr on ifa_existing): metric, proto, non-structural
/// flags. It keeps its place on the list; re-announced with
/// RTM_NEWADDR.
pub fn inet_replace_ifa(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    new: &InIfaddr,
    nl: NlInfo,
) {
    let Some(x) = find_matching_ifa(dev, new) else {
        return;
    };
    let secondary = x.flags() & IFA_F_SECONDARY;
    x.set_flags((new.flags() & !(IFA_F_SECONDARY | IPV6ONLY_FLAGS)) | secondary);
    x.set_lifetime(new.prefered_lft(), new.valid_lft());
    // Its prefix route moves to the new metric (Linux
    // fib_modify_prefix_metric); nothing else is re-added
    if x.rt_priority() != new.rt_priority() {
        fib::fib_modify_prefix_metric(rtnl, net, dev, &x, new.rt_priority());
        x.set_rt_priority(new.rt_priority());
    }
    x.set_proto(new.proto());
    inet_rtnl::notify_addr(net, dev, &x, rtnetlink::RTM_NEWADDR, nl);
    if let Some(delay) = x.next_event_ms(monotonic_ms()) {
        schedule_lifetime_check(delay);
    }
}

/// Every devconf attribute and ARP parameter of `dev` marked as its
/// own, so "default" no longer reaches them: a device given an address
/// by the user or lo coming up (Linux ipv4_devconf_setall and
/// neigh_parms_data_state_setall in rtm_to_ifa, inet_set_ifa and
/// inetdev_event NETDEV_UP)
pub fn devconf_setall(dev: &NetDevice) {
    dev.in_dev().cnf.setall();
    dev.in_dev().arp_parms.setall();
}

/// Device came up (Linux inetdev_event/fib_netdev_event NETDEV_UP): `lo`
/// has its settings marked its own (`devconf_setall`) and gets
/// 127.0.0.1/8 if it has no address; the link is told of the addresses
/// with arp_notify; every address's routes are (re)installed
pub fn inetdev_up(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>) {
    if !dev.in_dev().is_on() {
        return;
    }
    if dev.is_loopback() {
        devconf_setall(dev);
    }
    if dev.is_loopback() && !dev.in_dev().has_addrs() {
        let mut ifa = InIfaddr::new(Ipv4Addr::new(127, 0, 0, 1), 8, &dev.name());
        ifa.scope = RT_SCOPE_HOST;
        let _ = inet_insert_ifa(rtnl, net, dev, ifa, NlInfo::default(), None);
    }
    ip_mc_up(rtnl, dev);
    arp_notify(rtnl, net, dev);
    // Each route insert takes RTNL-side locks: a reference per address
    for ifa in dev.in_dev().ifa_list.snapshot() {
        fib::fib_add_ifaddr(rtnl, net, dev, &ifa);
    }
    fib::fib_sync_up(rtnl, net, dev);
    addr_genid_bump(net);
}

/// `dev`'s MTU changed (Linux inetdev_event NETDEV_CHANGEMTU): below
/// IPV4_MIN_MTU IPv4 leaves it, with its addresses, routes and
/// settings; back above that it starts anew
pub fn inetdev_changemtu(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>) {
    let in_dev = dev.in_dev();
    match (dev.mtu() >= IPV4_MIN_MTU, in_dev.is_on()) {
        (true, false) => {
            in_dev.init(net, &dev.name());
            netconf::notify_new(net, dev);
            if dev.is_up() {
                ip_mc_up(rtnl, dev);
            }
        }
        (false, true) => inetdev_off(rtnl, net, dev, false),
        _ => {}
    }
}

/// The link-layer group of 224.0.0.1 (Linux ip_eth_mc_map)
const ALL_HOSTS_MAC: [u8; 6] = [0x01, 0x00, 0x5e, 0, 0, 1];

/// Take frames to the all-hosts group while `dev` is up (Linux ip_mc_up:
/// ip_mc_inc_group of IGMP_ALL_HOSTS), if it has an address for it
/// (arp_mc_map: lo does not)
fn ip_mc_up(rtnl: &RtnlGuard, dev: &NetDevice) {
    if dev.is_loopback() || *dev.in_dev().all_hosts.lock() {
        return;
    }
    let on = dev.mc_change(rtnl, ALL_HOSTS_MAC, true).is_ok();
    *dev.in_dev().all_hosts.lock() = on;
}

/// Leave it again (Linux ip_mc_down)
fn ip_mc_down(rtnl: &RtnlGuard, dev: &NetDevice) {
    let was_on = {
        let mut g = dev.in_dev().all_hosts.lock();
        core::mem::replace(&mut *g, false)
    };
    if was_on {
        let _ = dev.mc_change(rtnl, ALL_HOSTS_MAC, false);
    }
}

/// `dev` came up or has another MAC address: with arp_notify its link
/// hears of its addresses (Linux inetdev_event NETDEV_UP,
/// NETDEV_CHANGEADDR)
pub fn arp_notify(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>) {
    if devconf::maxconf(net, &dev.in_dev().cnf, ci::ARP_NOTIFY) != 0 {
        crate::net::inet::arp::send_gratuitous_arp(rtnl, dev);
    }
}

/// Device went down (Linux fib_netdev_event NETDEV_DOWN): routes through
/// it go, except host-scope (local) ones, and its ARP entries
pub fn inetdev_down(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>) {
    ip_mc_down(rtnl, dev);
    crate::net::inet::nexthop::nexthop_flush_dev(rtnl, net, dev, false);
    fib::fib_disable_ip(rtnl, net, dev, false, false);
}

/// Device unregistered (Linux inetdev_event NETDEV_UNREGISTER ->
/// inetdev_destroy, then fib_netdev_event -> fib_disable_ip(force)):
/// every address is deleted and announced, then every route through it
pub fn inetdev_destroy(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>) {
    inetdev_off(rtnl, net, dev, true);
    crate::net::inet::nexthop::nexthop_flush_dev(rtnl, net, dev, true);
}

/// Take IPv4 off `dev` (Linux inetdev_destroy; `unregister`: with the
/// routes of several hops, one through it)
fn inetdev_off(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>, unregister: bool) {
    dev.in_dev().off.store(true, Ordering::Release);
    dev.in_dev().sysctl_unregister();
    netconf::notify_del(net, dev);
    ip_mc_down(rtnl, dev);
    while let Some(ifa) = dev.in_dev().ifa_list.find(|_| true) {
        inet_del_ifa_inner(rtnl, net, dev, &ifa, NlInfo::default(), true);
    }
    fib::fib_disable_ip(rtnl, net, dev, true, unregister);
}

/// `dev` was renamed (Linux inetdev_event NETDEV_CHANGENAME, RTNL
/// held): rewrite address labels (preserving `:N` suffixes) and announce
/// `RTM_NEWADDR` for each (Linux `inetdev_changename`), then move its
/// sysctl directories to the new name (`devinet_sysctl_unregister` +
/// `devinet_sysctl_register`).
pub fn inetdev_changename(rtnl: &RtnlGuard, net: &NetNamespace, dev: &NetDevice) {
    if !dev.in_dev().is_on() {
        return;
    }
    let dev_name = dev.name();
    let addrs = dev.in_dev().ifa_list.snapshot();
    let mut named: usize = 0;
    for ifa in &addrs {
        let old = ifa.label();
        let old_s = old.as_str();
        let mut new_buf = [0u8; IFNAMSIZ];
        let dn = dev_name.as_bytes();
        let dn_len = dn.len().min(IFNAMSIZ - 1);
        new_buf[..dn_len].copy_from_slice(&dn[..dn_len]);
        let idx = named;
        named += 1;
        if idx > 0 {
            let dot_owned;
            let dot: &[u8] = if let Some(pos) = old_s.find(':') {
                &old_s.as_bytes()[pos..]
            } else {
                dot_owned = alloc::format!(":{}", named);
                dot_owned.as_bytes()
            };
            let dot_len = dot.len().min(IFNAMSIZ - 1);
            if dn_len + dot_len < IFNAMSIZ {
                new_buf[dn_len..dn_len + dot_len].copy_from_slice(&dot[..dot_len]);
            } else {
                let start = (IFNAMSIZ - 1).saturating_sub(dot_len);
                new_buf[start..start + dot_len].copy_from_slice(&dot[..dot_len]);
            }
        }
        ifa.set_label(rtnl, IfaLabel(new_buf));
        inet_rtnl::notify_addr(net, dev, ifa, rtnetlink::RTM_NEWADDR, NlInfo::default());
    }
    let i = dev.in_dev();
    i.sysctl_unregister();
    netconf::notify_del(net, dev);
    i.sysctl_register(&dev_name);
    netconf::notify_new(net, dev);
}

static ADDR_CHK_WORK: spin::Once<Arc<IrqSpinlock<DelayedWork>>> = spin::Once::new();
static NEXT_WAKE_MS: AtomicU64 = AtomicU64::new(u64::MAX);

fn lifetime_work() -> &'static Arc<IrqSpinlock<DelayedWork>> {
    ADDR_CHK_WORK.call_once(|| {
        crate::util::kalloc::arc_nofail(IrqSpinlock::new(DelayedWork::new(check_lifetimes)))
    })
}

/// Schedule `check_lifetimes` to run after at most `delay_ms` milliseconds.
fn schedule_lifetime_check(delay_ms: u64) {
    let now = monotonic_ms();
    let target = now.saturating_add(delay_ms);
    let mut cur = NEXT_WAKE_MS.load(Ordering::Acquire);
    while target < cur {
        match NEXT_WAKE_MS.compare_exchange_weak(cur, target, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                let ticks = crate::task::sched::ms_to_ticks(delay_ms.max(50)).max(1);
                SYSTEM_WQ.mod_delayed_work(lifetime_work(), ticks);
                return;
            }
            Err(v) => cur = v,
        }
    }
}

/// Periodic IPv4 address lifetime check (Linux `check_lifetime`, `SYSTEM_WQ`):
/// expires addresses past `valid_lft` (`RTM_DELADDR`), deprecates addresses
/// past `prefered_lft` (`IFA_F_DEPRECATED` + `RTM_NEWADDR`), and re-arms
/// itself for the next earliest temporary address deadline.
fn check_lifetimes() {
    let r = rtnl::lock();
    // Reset and re-arm under RTNL so concurrent inet_insert_ifa /
    // inet_replace_ifa calls cannot race NEXT_WAKE_MS against mod_delayed_work.
    NEXT_WAKE_MS.store(u64::MAX, Ordering::Release);
    let now = monotonic_ms();
    let mut next_delay: Option<u64> = None;

    for net in crate::net::core::netns::all_net_ns() {
        for dev in net.devices() {
            let addrs = dev.in_dev().ifa_list.snapshot();
            for ifa in addrs {
                // Skip if a prior primary expiration in this pass already
                // deleted this secondary address.
                let still_linked = {
                    let g = crate::sync::rcu::read_lock();
                    dev.in_dev()
                        .addrs(&g)
                        .any(|cur| core::ptr::eq(cur, Arc::as_ptr(&ifa)))
                };
                if !still_linked {
                    continue;
                }
                let flags = ifa.flags();
                if flags & IFA_F_PERMANENT != 0 {
                    continue;
                }
                let (age, valid, pref) = {
                    let m = *ifa.meta.read();
                    (now.saturating_sub(m.tstamp_ms), m.valid_lft, m.prefered_lft)
                };
                if valid != INFINITY_LIFE_TIME && age >= u64::from(valid).saturating_mul(1000) {
                    inet_del_ifa(&r, &net, &dev, &ifa, NlInfo::default());
                    continue;
                }
                if pref != INFINITY_LIFE_TIME
                    && age >= u64::from(pref).saturating_mul(1000)
                    && (flags & IFA_F_DEPRECATED) == 0
                {
                    ifa.set_flags(flags | IFA_F_DEPRECATED);
                    inet_rtnl::notify_addr(
                        &net,
                        &dev,
                        &ifa,
                        rtnetlink::RTM_NEWADDR,
                        NlInfo::default(),
                    );
                }
                if let Some(rem) = ifa.next_event_ms(now) {
                    next_delay = Some(next_delay.map_or(rem, |d| d.min(rem)));
                }
            }
        }
    }
    if let Some(delay) = next_delay {
        schedule_lifetime_check(delay);
    }
    drop(r);
}

/// Netdev lifecycle subscriber for IPv4 `InDevice` state (Linux
/// `inetdev_event`).
pub fn inetdev_event(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    event: crate::net::core::dev::NetdevEvent,
) {
    use crate::net::core::dev::NetdevEvent;
    match event {
        NetdevEvent::Register => {
            dev.in_dev().init(net, &dev.name());
            crate::net::inet::netconf::notify_new(net, dev);
        }
        NetdevEvent::Up => inetdev_up(rtnl, net, dev),
        NetdevEvent::Down => inetdev_down(rtnl, net, dev),
        NetdevEvent::Unregister => inetdev_destroy(rtnl, net, dev),
        NetdevEvent::ChangeMtu { old_mtu: _ } => inetdev_changemtu(rtnl, net, dev),
        NetdevEvent::ChangeAddr => {
            if dev.is_up() {
                arp_notify(rtnl, net, dev);
            }
        }
        NetdevEvent::ChangeName => inetdev_changename(rtnl, net, dev),
        NetdevEvent::ChangeFlags { .. }
        | NetdevEvent::ChangeCarrier
        | NetdevEvent::ChangeFeatures => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        assert_eq!(IfaLabel::new("eth0:1").as_str(), "eth0:1");
        assert_eq!(
            IfaLabel::new("a-very-long-label-name").as_str(),
            "a-very-long-lab"
        );
        // Cut on a character boundary
        assert_eq!(
            IfaLabel::new("abcdefghijklmn\u{e9}").as_str(),
            "abcdefghijklmn"
        );
    }

    #[test]
    fn hash_spreads_and_keys_namespace() {
        let a = Ipv4Addr::new(10, 0, 2, 15);
        assert!(inet_addr_hash(1, a) < IN4_ADDR_HSIZE);
        assert_ne!(inet_addr_hash(1, a), inet_addr_hash(2, a));
    }
}
