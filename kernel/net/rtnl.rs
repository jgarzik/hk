//! RTNL: the network configuration lock and link changes (Linux
//! rtnl_mutex, dev_change_flags, dev_set_mtu)
//!
//! Every configuration change (link up/down and MTU, interface addresses,
//! routes) runs under RTNL, from netlink requests, SIOCS* ioctls or
//! kernel-internal configuration. Functions that require it take an
//! `&RtnlGuard`, so the requirement is checked at compile time.
//!
//! ## Locking
//!
//! `RTNL`: a sleeping `sync::Mutex<()>` (Linux rtnl_mutex), thread
//! context only, never taken from the receive path (softnet) or IRQ
//! context, and never while any spinlock is held. It is the OUTERMOST
//! network lock: RTNL -> device address lists -> FIB tables -> ARP ->
//! netlink socket queues. Holders may sleep (e.g. driver open/stop waiting
//! for NAPI) but never take a socket lock (`sk_lock`) and never wait for
//! packets. Read-only users (dumps, route lookups, /proc) do not take it.
//!
//! Releasing RTNL runs the unregistration todo list (Linux rtnl_unlock
//! -> netdev_run_todo): the devices unregistered under that hold are
//! waited for, with RTNL dropped, until only their owner references
//! them (`netdev_run_todo`). `NET_TODO` is a leaf spin lock taken under
//! RTNL.

use alloc::sync::Arc;

use crate::sync::{Mutex, MutexGuard};

use crate::net::NetNamespace;
use crate::net::device::{NetDevice, TodoList, flags};
use crate::net::inet::ifaddr;
use crate::net::netlink::rtnetlink;
use crate::util::error::KernelError;
use crate::util::list::ArcList;

static RTNL: Mutex<()> = Mutex::new(());

/// Devices unregistered under the current RTNL hold, waited for when it
/// is released (Linux net_todo_list); added to and taken under RTNL
static NET_TODO: crate::sync::Spinlock<ArcList<TodoList>> =
    crate::sync::Spinlock::new(ArcList::new());

/// Proof that RTNL is held; dropping it releases RTNL and runs the
/// todo list (Linux rtnl_unlock)
pub struct RtnlGuard(Option<MutexGuard<'static, ()>>);

/// Take RTNL (Linux rtnl_lock)
pub fn lock() -> RtnlGuard {
    RtnlGuard(Some(RTNL.lock()))
}

/// Take RTNL, or give up for a signal (Linux rtnl_lock_interruptible)
pub fn lock_interruptible() -> Result<RtnlGuard, KernelError> {
    Ok(RtnlGuard(Some(RTNL.lock_interruptible()?)))
}

impl RtnlGuard {
    /// Release RTNL without running the todo list (Linux __rtnl_unlock)
    fn unlock(mut self) {
        self.0 = None;
    }
}

impl Drop for RtnlGuard {
    /// Linux rtnl_unlock -> netdev_run_todo: the list is taken under
    /// RTNL, then RTNL is released and its devices are waited for
    fn drop(&mut self) {
        let Some(g) = self.0.take() else { return };
        let todo = core::mem::take(&mut *NET_TODO.lock());
        drop(g);
        if !todo.is_empty() {
            netdev_run_todo(todo);
        }
    }
}

/// Change a device's flags (Linux netif_change_flags) and announce it:
/// first RTM_NEWLINK, then what follows from the change
pub fn dev_change_flags(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    new: u32,
) -> Result<(), KernelError> {
    let (old, old_g) = (dev.admin_flags(), dev.gflags());
    change_flags(rtnl, dev, new)?;
    let changes = (old ^ dev.admin_flags()) | (old_g ^ dev.gflags());
    if changes != 0 {
        rtnetlink::notify_link(net, dev, changes);
    }
    flags_changed(rtnl, net, dev, old);
    Ok(())
}

/// Store the flags userspace may change, open or close the device for
/// IFF_UP, count the administrator's IFF_PROMISC and IFF_ALLMULTI (Linux
/// __dev_change_flags); everything else is ignored. Nothing is announced.
pub(crate) fn change_flags(rtnl: &RtnlGuard, dev: &NetDevice, new: u32) -> Result<(), KernelError> {
    dev.set_flags(new);
    let r = match (dev.is_up(), new & flags::IFF_UP != 0) {
        (false, true) => dev.open(),
        (true, false) => {
            dev.close();
            Ok(())
        }
        _ => Ok(()),
    };
    dev.set_gflags(rtnl, new);
    r
}

/// Network device lifecycle and state-change events dispatched under RTNL
/// (Linux `enum netdev_cmd`: `NETDEV_*`).
///
/// Every subscriber in [`SUBSCRIBERS`] matches this enum exhaustively (no `_`
/// wildcard arm), so adding a new event forces an explicit decision at every
/// subsystem (IPv4, IPv6, ARP, ND, FIB, nexthop, AF_PACKET, FIB rules,
/// rtnetlink).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetdevEvent {
    /// Device registered in `net` (initial registration or target namespace of
    /// a namespace move; Linux `NETDEV_REGISTER`).
    Register,
    /// Device brought administratively up (`IFF_UP` 0 -> 1; Linux `NETDEV_UP`).
    Up,
    /// Device brought administratively down (`IFF_UP` 1 -> 0, `dev_close`, or
    /// failed `dev_restart`; Linux `NETDEV_DOWN`).
    Down,
    /// Device unregistered from `net` (`unregister_netdevice`, todo-wait
    /// rebroadcast, or old namespace of a namespace move; repeatable;
    /// Linux `NETDEV_UNREGISTER`).
    Unregister,
    /// Device MTU changed from `old_mtu` to `dev.mtu()` (Linux `NETDEV_CHANGEMTU`).
    ChangeMtu { old_mtu: u32 },
    /// Device hardware address changed (Linux `NETDEV_CHANGEADDR`).
    ChangeAddr,
    /// Device renamed; `dev.name()` already holds the new name (Linux `NETDEV_CHANGENAME`).
    ChangeName,
    /// Administrative flags changed while the device is up (Linux `NETDEV_CHANGE`
    /// from `__dev_notify_flags`, e.g. `IFF_NOARP` toggle).
    ChangeFlags { old_flags: u32, new_flags: u32 },
    /// Carrier / operational state changed on an up device (Linux `NETDEV_CHANGE`
    /// from `netif_state_change` / `link_watch`).
    ChangeCarrier,
    /// Active offload features changed (Linux `NETDEV_FEAT_CHANGE`).
    ChangeFeatures,
}

/// One statically registered netdev lifecycle subscriber.
struct NetdevSubscriber {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "inspected by unit tests and diagnostics")
    )]
    name: &'static str,
    notify: fn(&RtnlGuard, &NetNamespace, &Arc<NetDevice>, NetdevEvent),
}

/// Single static ordered subscriber list (Linux `netdev_chain`, without heap
/// allocation or dynamic registration).
///
/// Order matters:
/// 1. `inet_dev` / `inet6_dev` initialize or tear down per-device address,
///    devconf, netconf, and core route/neighbour state first.
/// 2. `arp` / `ndisc` handle address, `IFF_NOARP`, and carrier transitions
///    symmetrically across IPv4 and IPv6 neighbour tables.
/// 3. `fib4` / `nexthop` synchronize path MTUs and flush carrier-down nexthops.
/// 4. `packet` updates AF_PACKET hooks and bindings.
/// 5. `fib_rules` attaches/detaches IPv4 + IPv6 policy routing rules by ifname.
/// 6. `rtnetlink` announces link updates after internal state has settled.
static SUBSCRIBERS: &[NetdevSubscriber] = &[
    NetdevSubscriber {
        name: "inet_dev",
        notify: inet_dev_event,
    },
    NetdevSubscriber {
        name: "inet6_dev",
        notify: inet6_dev_event,
    },
    NetdevSubscriber {
        name: "arp",
        notify: arp_event,
    },
    NetdevSubscriber {
        name: "ndisc",
        notify: ndisc_event,
    },
    NetdevSubscriber {
        name: "fib4",
        notify: fib4_event,
    },
    NetdevSubscriber {
        name: "nexthop",
        notify: nexthop_event,
    },
    NetdevSubscriber {
        name: "packet",
        notify: packet_event,
    },
    NetdevSubscriber {
        name: "fib_rules",
        notify: fib_rules_event,
    },
    NetdevSubscriber {
        name: "rtnetlink",
        notify: rtnetlink_event,
    },
];

/// Dispatch `event` for `dev` in `net` to every subscriber in [`SUBSCRIBERS`]
/// in deterministic order (Linux `call_netdevice_notifiers`, RTNL held).
pub fn call_netdevice_notifiers(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    event: NetdevEvent,
) {
    for sub in SUBSCRIBERS {
        (sub.notify)(rtnl, net, dev, event);
    }
}

/// Dispatch [`NetdevEvent::Register`] for a device in a brand-new, not-yet-published
/// [`NetNamespace`] (`NetNamespace::attach`). No other task can observe `net`
/// yet, so taking `RTNL` is unnecessary (and would deadlock if `INIT_NET_NS`
/// initializes lazily while `RTNL` is already held).
pub(crate) fn notify_register_unpublished(net: &NetNamespace, dev: &Arc<NetDevice>) {
    let exclusive = RtnlGuard(None);
    call_netdevice_notifiers(&exclusive, net, dev, NetdevEvent::Register);
}

fn inet_dev_event(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>, event: NetdevEvent) {
    match event {
        NetdevEvent::Register => {
            dev.in_dev().init(net, &dev.name());
            crate::net::inet::netconf::notify_new(net, dev);
        }
        NetdevEvent::Up => ifaddr::inetdev_up(rtnl, net, dev),
        NetdevEvent::Down => ifaddr::inetdev_down(rtnl, net, dev),
        NetdevEvent::Unregister => ifaddr::inetdev_destroy(rtnl, net, dev),
        NetdevEvent::ChangeMtu { old_mtu: _ } => ifaddr::inetdev_changemtu(rtnl, net, dev),
        NetdevEvent::ChangeAddr => {
            if dev.is_up() {
                ifaddr::arp_notify(rtnl, net, dev);
            }
        }
        NetdevEvent::ChangeName => ifaddr::inetdev_changename(rtnl, net, dev),
        NetdevEvent::ChangeFlags { .. }
        | NetdevEvent::ChangeCarrier
        | NetdevEvent::ChangeFeatures => {}
    }
}

fn inet6_dev_event(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>, event: NetdevEvent) {
    match event {
        NetdevEvent::Register => {
            dev.in6_dev().init(net, dev.mtu(), &dev.name());
            crate::net::inet6::rtnetlink::notify_netconf6_new(net, dev);
        }
        NetdevEvent::Up => crate::net::inet6::ifaddr::inet6dev_up(rtnl, net, dev),
        NetdevEvent::Down => crate::net::inet6::ifaddr::inet6dev_down(rtnl, net, dev),
        NetdevEvent::Unregister => crate::net::inet6::ifaddr::inet6dev_destroy(rtnl, net, dev),
        NetdevEvent::ChangeMtu { old_mtu: _ } => {
            crate::net::inet6::ifaddr::inet6dev_changemtu(rtnl, net, dev);
        }
        NetdevEvent::ChangeName => {
            crate::net::inet6::ifaddr::inet6dev_changename(rtnl, net, dev);
        }
        NetdevEvent::ChangeAddr
        | NetdevEvent::ChangeFlags { .. }
        | NetdevEvent::ChangeCarrier
        | NetdevEvent::ChangeFeatures => {}
    }
}

fn arp_event(_rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>, event: NetdevEvent) {
    match event {
        NetdevEvent::ChangeAddr => {
            if let Some(tbl) = crate::net::inet::arp::arp_tbl_get() {
                tbl.changeaddr(dev);
            }
        }
        NetdevEvent::ChangeFlags {
            old_flags,
            new_flags,
        } => {
            if dev.is_up()
                && (old_flags ^ new_flags) & flags::IFF_NOARP != 0
                && let Some(tbl) = crate::net::inet::arp::arp_tbl_get()
            {
                tbl.changeaddr(dev);
            }
        }
        NetdevEvent::ChangeCarrier => {
            if !dev.carrier_ok()
                && crate::net::inet::devconf::andconf(
                    net,
                    &dev.in_dev().cnf,
                    crate::net::inet::devconf::ci::ARP_EVICT_NOCARRIER,
                )
                && let Some(tbl) = crate::net::inet::arp::arp_tbl_get()
            {
                tbl.carrier_down(dev);
            }
        }
        // Down and Unregister flush ARP entries inside `fib::fib_disable_ip`
        // (invoked by `inet_dev_event`).
        NetdevEvent::Register
        | NetdevEvent::Up
        | NetdevEvent::Down
        | NetdevEvent::Unregister
        | NetdevEvent::ChangeMtu { .. }
        | NetdevEvent::ChangeName
        | NetdevEvent::ChangeFeatures => {}
    }
}

fn ndisc_event(_rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>, event: NetdevEvent) {
    match event {
        NetdevEvent::ChangeAddr => {
            if let Some(tbl6) = crate::net::inet6::ndisc::nd_tbl_get() {
                tbl6.changeaddr(dev);
            }
        }
        NetdevEvent::ChangeFlags {
            old_flags,
            new_flags,
        } => {
            if dev.is_up()
                && (old_flags ^ new_flags) & flags::IFF_NOARP != 0
                && let Some(tbl6) = crate::net::inet6::ndisc::nd_tbl_get()
            {
                tbl6.changeaddr(dev);
            }
        }
        NetdevEvent::ChangeCarrier => {
            if !dev.carrier_ok()
                && net
                    .devconf6_all
                    .get(crate::net::inet6::devconf::ci::NDISC_EVICT_NOCARRIER)
                    != 0
                && dev
                    .in6_dev()
                    .cnf
                    .get(crate::net::inet6::devconf::ci::NDISC_EVICT_NOCARRIER)
                    != 0
                && let Some(tbl6) = crate::net::inet6::ndisc::nd_tbl_get()
            {
                tbl6.carrier_down(dev);
            }
        }
        // Down and Unregister flush ND entries inside `inet6dev_down` /
        // `inet6dev_destroy` (invoked by `inet6_dev_event` and `disable_ipv6`).
        NetdevEvent::Register
        | NetdevEvent::Up
        | NetdevEvent::Down
        | NetdevEvent::Unregister
        | NetdevEvent::ChangeMtu { .. }
        | NetdevEvent::ChangeName
        | NetdevEvent::ChangeFeatures => {}
    }
}

fn fib4_event(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>, event: NetdevEvent) {
    match event {
        NetdevEvent::ChangeMtu { old_mtu } => {
            crate::net::inet::fib::fib_sync_mtu(rtnl, net, dev, old_mtu);
        }
        // Up/Down/Unregister IPv4 route updates run in `inet_dev_event`
        // together with address installation and `fib_disable_ip`.
        NetdevEvent::Register
        | NetdevEvent::Up
        | NetdevEvent::Down
        | NetdevEvent::Unregister
        | NetdevEvent::ChangeAddr
        | NetdevEvent::ChangeName
        | NetdevEvent::ChangeFlags { .. }
        | NetdevEvent::ChangeCarrier
        | NetdevEvent::ChangeFeatures => {}
    }
}

fn nexthop_event(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>, event: NetdevEvent) {
    match event {
        NetdevEvent::ChangeMtu { old_mtu } => {
            crate::net::inet::nexthop::nexthop_sync_mtu(rtnl, net, dev, old_mtu);
        }
        NetdevEvent::ChangeCarrier => {
            if dev.get_flags() & (flags::IFF_RUNNING | flags::IFF_LOWER_UP) == 0 {
                crate::net::inet::nexthop::nexthop_flush_dev(rtnl, net, dev, false);
            }
        }
        // Down and Unregister flush nexthops in `inet_dev_event` together with
        // IPv4 route teardown.
        NetdevEvent::Register
        | NetdevEvent::Up
        | NetdevEvent::Down
        | NetdevEvent::Unregister
        | NetdevEvent::ChangeAddr
        | NetdevEvent::ChangeName
        | NetdevEvent::ChangeFlags { .. }
        | NetdevEvent::ChangeFeatures => {}
    }
}

fn packet_event(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>, event: NetdevEvent) {
    match event {
        NetdevEvent::Up => crate::net::packet::netdev_up(net, dev),
        NetdevEvent::Down => crate::net::packet::netdev_down(net, dev),
        NetdevEvent::Unregister => crate::net::packet::netdev_unregister(rtnl, net, dev),
        NetdevEvent::Register
        | NetdevEvent::ChangeMtu { .. }
        | NetdevEvent::ChangeAddr
        | NetdevEvent::ChangeName
        | NetdevEvent::ChangeFlags { .. }
        | NetdevEvent::ChangeCarrier
        | NetdevEvent::ChangeFeatures => {}
    }
}

fn fib_rules_event(
    _rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    event: NetdevEvent,
) {
    match event {
        NetdevEvent::Register => crate::net::core::fib_rules::attach_dev(net, dev),
        NetdevEvent::Unregister => crate::net::core::fib_rules::detach_dev(net, dev),
        NetdevEvent::ChangeName => {
            crate::net::core::fib_rules::detach_dev(net, dev);
            crate::net::core::fib_rules::attach_dev(net, dev);
        }
        NetdevEvent::Up
        | NetdevEvent::Down
        | NetdevEvent::ChangeMtu { .. }
        | NetdevEvent::ChangeAddr
        | NetdevEvent::ChangeFlags { .. }
        | NetdevEvent::ChangeCarrier
        | NetdevEvent::ChangeFeatures => {}
    }
}

fn rtnetlink_event(
    _rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    event: NetdevEvent,
) {
    match event {
        NetdevEvent::ChangeMtu { .. }
        | NetdevEvent::ChangeAddr
        | NetdevEvent::ChangeName
        | NetdevEvent::ChangeCarrier
        | NetdevEvent::ChangeFeatures => {
            rtnetlink::notify_link(net, dev, 0);
        }
        // Register/Up/Down/Unregister/ChangeFlags emit their link messages at
        // the call sites with the exact `ifi_change` mask or `NlInfo` (and
        // todo-wait `Unregister` rebroadcasts must not re-emit `RTM_DELLINK`).
        NetdevEvent::Register
        | NetdevEvent::Up
        | NetdevEvent::Down
        | NetdevEvent::Unregister
        | NetdevEvent::ChangeFlags { .. } => {}
    }
}

/// The effects of a change from flags `old`, after its RTM_NEWLINK (Linux
/// __dev_notify_flags: NETDEV_UP, NETDEV_DOWN or NETDEV_CHANGE)
pub(crate) fn flags_changed(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>, old: u32) {
    let new = dev.admin_flags();
    let changes = old ^ new;
    if changes & flags::IFF_UP != 0 {
        if dev.is_up() {
            call_netdevice_notifiers(rtnl, net, dev, NetdevEvent::Up);
        } else {
            call_netdevice_notifiers(rtnl, net, dev, NetdevEvent::Down);
        }
    }
    if changes != 0 && dev.is_up() {
        call_netdevice_notifiers(
            rtnl,
            net,
            dev,
            NetdevEvent::ChangeFlags {
                old_flags: old,
                new_flags: new,
            },
        );
    }
}

/// Add or remove a promiscuity user and announce it (Linux
/// netif_set_promiscuity)
pub fn dev_set_promiscuity(rtnl: &RtnlGuard, dev: &NetDevice, inc: i32) {
    dev.set_promiscuity(rtnl, inc);
    if let Some(net) = dev.net() {
        rtnetlink::notify_link(&net, dev, flags::IFF_PROMISC);
    }
}

/// Close an open device and announce it (Linux dev_close)
pub fn dev_close(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>) {
    if dev.is_up() {
        dev.close();
        rtnetlink::notify_link(net, dev, flags::IFF_UP | flags::IFF_RUNNING);
        call_netdevice_notifiers(rtnl, net, dev, NetdevEvent::Down);
    }
}

/// Stop and open the driver of a device that is up, to get rid of what
/// its rings hold (Linux e1000_reset_task). One that does not open again
/// is down, and announced so.
pub(crate) fn dev_restart(rtnl: &RtnlGuard, dev: &Arc<NetDevice>) {
    if !dev.is_up() || dev.is_gone() {
        return;
    }
    let Err(e) = dev.restart() else {
        return;
    };
    crate::printkln!("net: {} does not restart ({:?})", dev.name(), e);
    if let Some(net) = dev.net() {
        rtnetlink::notify_link(&net, dev, flags::IFF_UP | flags::IFF_RUNNING);
        call_netdevice_notifiers(rtnl, &net, dev, NetdevEvent::Down);
    }
}

/// Unregister `dev` (Linux unregister_netdevice_many_notify for one
/// device, RTNL held): it closes; leaves the namespace's list (its
/// ifindex is never reused); the driver is detached once no transmit
/// runs in it (Linux synchronize_net), so no driver callback runs
/// again; then NETDEV_UNREGISTER; RTM_DELLINK; its sysfs device goes
/// ("remove" uevent). It is queued on the todo list (Linux
/// net_set_todo): releasing RTNL waits until only its owner (the
/// driver, or the namespace for its loopback) references it.
pub fn unregister_netdevice(rtnl: &RtnlGuard, dev: &Arc<NetDevice>) {
    let Some(net) = dev.net() else { return };
    if dev.is_gone() {
        return;
    }
    let peer = dev.detach_peer();
    dev_close(rtnl, &net, dev);
    net.unlist_device(rtnl, dev);
    dev.detach_ops(rtnl);
    call_netdevice_notifiers(rtnl, &net, dev, NetdevEvent::Unregister);
    rtnetlink::notify_dellink(&net, dev);
    crate::net::sysfs::netdev_unregister_kobject(dev);
    NET_TODO.lock().push_back(Arc::clone(dev));
    if let Some(p) = peer {
        let _ = p.detach_peer();
        unregister_netdevice(rtnl, &p);
    }
}

/// References an unregistered device keeps once every holder let it
/// go: its owner's (Linux alloc_netdev's, the 1 netdev_refcnt_read
/// waits for: the driver binding, or a namespace's loopback slot) and
/// the todo list's
const OWNER_REFS: usize = 2;
/// First and longest sleep between checks (Linux WAIT_REFS_MIN_MSECS,
/// WAIT_REFS_MAX_MSECS)
const WAIT_REFS_MIN_MS: u64 = 1;
const WAIT_REFS_MAX_MS: u64 = 250;
/// NETDEV_UNREGISTER is sent again this often (Linux 1 * HZ)
const REBROADCAST_MS: u64 = 1000;
/// A device still referenced is reported this often, in seconds
/// (Linux netdev_unregister_timeout_secs: 10 at boot, 1..3600 through
/// net.core.netdev_unregister_timeout_secs, read racily)
pub static UNREGISTER_TIMEOUT_SECS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(10);

/// Linux netdev_run_todo, with RTNL released: once the RCU callbacks
/// queued meanwhile ran (routes and neighbours freed), each device is
/// waited for until only its owner holds it; the todo list's reference
/// then goes
fn netdev_run_todo(mut list: ArcList<TodoList>) {
    crate::sync::rcu::rcu_barrier();
    // A carrier change still queued holds a reference
    for_each_todo(&mut list, |dev| {
        crate::net::core::link_watch::clean_dev(dev);
    });
    while !list.is_empty() {
        drop(netdev_wait_allrefs_any(&mut list));
    }
}

/// The first device on `list` whose holders let it go, taken off it
/// (Linux netdev_wait_allrefs_any): checked after an RCU barrier and a
/// sleep of 1 ms doubling to 250; every second NETDEV_UNREGISTER is sent
/// again under RTNL, and every 10 s each device still held is reported
fn netdev_wait_allrefs_any(list: &mut ArcList<TodoList>) -> Arc<NetDevice> {
    if let Some(dev) = take_free(list) {
        return dev;
    }
    let mut rebroadcast = now_ms();
    let mut warning = rebroadcast;
    let mut wait = 0;
    loop {
        if now_ms().saturating_sub(rebroadcast) > REBROADCAST_MS {
            rebroadcast_unregister(list);
            rebroadcast = now_ms();
        }
        crate::sync::rcu::rcu_barrier();
        if wait == 0 {
            wait = WAIT_REFS_MIN_MS;
        } else {
            crate::task::sched::sleep_current_ms(wait);
            wait = (wait << 1).min(WAIT_REFS_MAX_MS);
        }
        if let Some(dev) = take_free(list) {
            return dev;
        }
        let timeout =
            u64::from(UNREGISTER_TIMEOUT_SECS.load(core::sync::atomic::Ordering::Relaxed)) * 1000;
        if now_ms().saturating_sub(warning) > timeout {
            for_each_todo(list, |dev| {
                crate::printkln!(
                    "unregister_netdevice: waiting for {} to become free. Usage count = {}",
                    dev.name(),
                    Arc::strong_count(dev) - 1
                );
            });
            warning = now_ms();
        }
    }
}

/// NETDEV_UNREGISTER again for every device on `list`, under RTNL
/// released without running the todo list, then an RCU barrier (Linux
/// netdev_wait_allrefs_any's rebroadcast)
fn rebroadcast_unregister(list: &mut ArcList<TodoList>) {
    let r = lock();
    for_each_todo(list, |dev| {
        if let Some(net) = dev.net() {
            call_netdevice_notifiers(&r, &net, dev, NetdevEvent::Unregister);
        }
    });
    r.unlock();
    crate::sync::rcu::rcu_barrier();
}

/// Take the first device on `list` that only its owner and the list
/// still reference
fn take_free(list: &mut ArcList<TodoList>) -> Option<Arc<NetDevice>> {
    for _ in 0..list.len() {
        let dev = list.pop_front()?;
        if Arc::strong_count(&dev) <= OWNER_REFS {
            return Some(dev);
        }
        list.push_back(dev);
    }
    None
}

/// Run `f` on each device on `list`, keeping their order
fn for_each_todo(list: &mut ArcList<TodoList>, mut f: impl FnMut(&Arc<NetDevice>)) {
    for _ in 0..list.len() {
        let Some(dev) = list.pop_front() else { return };
        f(&dev);
        list.push_back(dev);
    }
}

use crate::net::now_ms;

/// Unregister the devices of a namespace whose last active reference
/// went (Linux cleanup_net -> default_device_exit_batch, loopback last;
/// from the netns workqueue): each through `unregister_netdevice`, as
/// the namespace is still allocated (its teardown holds it). No socket
/// of the namespace is left to hear the announcements. The references
/// taken here go before RTNL is released, whose todo wait leaves the
/// loopback its namespace's.
pub fn netns_exit(net: &Arc<crate::net::NetNamespace>) {
    let mut devs = net.devices();
    // Registration order puts lo first; move it last without a 4 KiB stable
    // sort.
    if let Some(pos) = devs.iter().position(|d| d.is_loopback()) {
        let lo = devs.remove(pos);
        devs.push(lo);
    }
    let init_net = &crate::net::INIT_NET_NS;
    let r = lock();
    for dev in devs {
        // Linux default_device_exit_batch: non-virtual, non-loopback devices
        // (e.g. hardware NICs moved into this netns) return to init_net rather
        // than being permanently unregistered.
        if dev.link_kind().is_none()
            && !dev.is_loopback()
            && net.id != init_net.id
            && dev_change_net_namespace(&r, &dev, init_net.passive(), Some("dev%d")).is_ok()
        {
            continue;
        }
        unregister_netdevice(&r, &dev);
    }
    // Device-less proxy entries go with their namespace (Linux keeps
    // them until the table is cleared: a leak)
    if let Some(tbl) = crate::net::inet::arp::arp_tbl_get() {
        tbl.phash.net_exit(net.id);
    }
    if let Some(tbl6) = crate::net::inet6::ndisc::nd_tbl_get() {
        tbl6.phash.net_exit(net.id);
    }
    drop(r);
}

/// Change a device's MTU (Linux dev_set_mtu): EINVAL if negative or
/// outside the device's range. The MTU is an int as in Linux
/// (dev_validate_mtu): both ioctl's ifr_mtu and IFLA_MTU's u32 arrive
/// here as one, so a value above INT_MAX is negative.
pub fn dev_set_mtu(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    mtu: i32,
) -> Result<(), KernelError> {
    let mtu = u32::try_from(mtu).map_err(|_| KernelError::InvalidArgument)?;
    let (min, max) = dev.mtu_range();
    if mtu < min || (max != 0 && mtu > max) {
        return Err(KernelError::InvalidArgument);
    }
    if mtu != dev.mtu() {
        let old_mtu = dev.mtu();
        dev.store_mtu(mtu);
        call_netdevice_notifiers(rtnl, net, dev, NetdevEvent::ChangeMtu { old_mtu });
    }
    Ok(())
}

/// Change a device's hardware address (Linux netif_set_mac_address, RTNL
/// held): its neighbours are asked again (NETDEV_CHANGEADDR), and it is
/// announced
pub fn dev_set_mac_address(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    mac: &[u8; 6],
) -> Result<(), KernelError> {
    match dev.try_mac(mac) {
        // The one it has is as good as any
        Err(e) if e == KernelError::OperationNotSupported || dev.mac() != *mac => return Err(e),
        _ => {}
    }
    dev.store_mac(mac, crate::net::device::addr_assign::SET);
    call_netdevice_notifiers(rtnl, net, dev, NetdevEvent::ChangeAddr);
    Ok(())
}

/// Rename a network interface (Linux `netif_change_name` / `dev_change_name`,
/// RTNL held): validates the name (expanding `%d` templates), enforces
/// uniqueness (`EEXIST`), renames its sysfs directory/symlink (emitting a
/// `"move"` uevent with `DEVPATH_OLD`), updates IPv4 sysctl directories and
/// FIB rules, and announces `RTM_NEWLINK`. As in Linux 6.8+, renaming is
/// permitted while the interface is up (`IFF_UP`).
pub fn dev_change_name(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    new_name: &str,
) -> Result<(), KernelError> {
    use crate::net::vdev::dev_valid_name;

    if dev.is_gone() {
        return Err(KernelError::NoDevice);
    }
    let resolved = if new_name.contains("%d") {
        let allocated = net.dev_alloc_name(new_name);
        if !dev_valid_name(&allocated) {
            return Err(KernelError::InvalidArgument);
        }
        allocated
    } else {
        if !dev_valid_name(new_name) {
            return Err(KernelError::InvalidArgument);
        }
        alloc::string::String::from(new_name)
    };
    if dev.name_eq(&resolved) {
        return Ok(());
    }
    if net.get_device(&resolved).is_some() {
        return Err(KernelError::AlreadyExists);
    }

    let old_name = dev.name();
    // Update stored name before sysfs rename so the "move" uevent carries
    // INTERFACE=<new_name> (Linux netdev_uevent).
    dev.set_name(rtnl, &resolved);
    if let Err(e) = crate::net::sysfs::netdev_rename_kobject(dev, &resolved, net.id) {
        dev.set_name(rtnl, &old_name);
        return Err(e);
    }
    call_netdevice_notifiers(rtnl, net, dev, NetdevEvent::ChangeName);
    Ok(())
}

/// Move a network interface to another network namespace (Linux
/// `__dev_change_net_namespace`, RTNL held): refuses netns-immutable devices
/// (`lo` -> `EINVAL`), resolves name conflicts via `pat` (or `EEXIST`), closes
/// and flushes old-netns addresses/routes/ARP/packet-sockets, moves the device
/// and sysfs entries (emitting `RTM_DELLINK` and `"remove"` uevent in the old
/// netns, `"add"` uevent and `RTM_NEWLINK` in the target netns).
pub fn dev_change_net_namespace(
    rtnl: &RtnlGuard,
    dev: &Arc<NetDevice>,
    target: &Arc<NetNamespace>,
    pat: Option<&str>,
) -> Result<(), KernelError> {
    use crate::net::vdev::dev_valid_name;

    if dev.is_loopback() {
        return Err(KernelError::InvalidArgument);
    }
    if dev.is_gone() {
        return Err(KernelError::NoDevice);
    }
    let Some(old_net) = dev.net() else {
        return Err(KernelError::NoDevice);
    };
    if core::ptr::eq(old_net.as_ref(), target.as_ref()) {
        return Ok(());
    }

    let old_name = dev.name();
    let new_name = if target.get_device(&old_name).is_none() {
        alloc::string::String::from(&*old_name)
    } else if let Some(p) = pat.filter(|s| !s.is_empty()) {
        let resolved = if p.contains("%d") {
            target.dev_alloc_name(p)
        } else {
            alloc::string::String::from(p)
        };
        if !dev_valid_name(&resolved) {
            return Err(KernelError::InvalidArgument);
        }
        if target.get_device(&resolved).is_some() {
            return Err(KernelError::AlreadyExists);
        }
        resolved
    } else {
        return Err(KernelError::AlreadyExists);
    };

    let new_ifindex = target.alloc_ifindex_prefer(rtnl, dev.ifindex());

    // Close device and flush all old-namespace state.
    dev_close(rtnl, &old_net, dev);
    old_net.unlist_device(rtnl, dev);
    call_netdevice_notifiers(rtnl, &old_net, dev, NetdevEvent::Unregister);
    rtnetlink::notify_dellink(&old_net, dev);

    // Emit "remove" uevent while old name, ifindex, and namespace tag are
    // intact (Linux __dev_change_net_namespace -> kobject_uevent(KOBJ_REMOVE)).
    crate::net::sysfs::netdev_uevent_remove(dev);

    // Move identity to target namespace and re-register protocol & sysfs state.
    dev.set_name(rtnl, &new_name);
    dev.set_net(target, new_ifindex);
    call_netdevice_notifiers(rtnl, target, dev, NetdevEvent::Register);
    target.list_device(rtnl, Arc::clone(dev));
    // Retag sysfs entries and emit "add" uevent in the target namespace.
    let _ = crate::net::sysfs::netdev_rename_kobject(dev, &new_name, target.id);
    rtnetlink::notify_link(target, dev, !0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::device::{LinkInfo, NetDeviceOps};
    use crate::net::skb::SkBuff;
    use crate::util::kalloc::arc_nofail;
    use alloc::boxed::Box;
    use alloc::string::String;
    use core::sync::atomic::Ordering::Relaxed;

    struct NoOps;

    impl NetDeviceOps for NoOps {
        fn xmit(&self, _skb: Box<SkBuff>) -> Result<(), KernelError> {
            Ok(())
        }

        fn mac_address(&self) -> [u8; 6] {
            [0; 6]
        }
    }

    fn dev(name: &str) -> Arc<NetDevice> {
        arc_nofail(NetDevice::new(
            String::from(name),
            [0; 6],
            LinkInfo::ETHER,
            arc_nofail(NoOps),
        ))
    }

    /// A device is taken off the todo list only once no holder but its
    /// owner is left (Linux netdev_refcnt_read(dev) == 1); the others
    /// stay, in order
    #[test]
    fn take_free_waits_for_holders() {
        let (a, b) = (dev("a"), dev("b"));
        let mut list = ArcList::<TodoList>::new();
        list.push_back(Arc::clone(&a));
        list.push_back(Arc::clone(&b));
        let (ha, hb) = (Arc::clone(&a), Arc::clone(&b));
        assert!(take_free(&mut list).is_none());
        assert_eq!(list.len(), 2);
        drop(hb);
        let got = take_free(&mut list).unwrap();
        assert!(Arc::ptr_eq(&got, &b));
        assert_eq!(list.len(), 1);
        assert!(take_free(&mut list).is_none());
        drop(ha);
        let got = take_free(&mut list).unwrap();
        assert!(Arc::ptr_eq(&got, &a));
        assert!(list.is_empty());
    }

    /// A device whose owner already let it go is free too
    #[test]
    fn take_free_without_owner() {
        let mut list = ArcList::<TodoList>::new();
        list.push_back(dev("c"));
        assert!(take_free(&mut list).is_some());
    }

    /// Opens as often as it is told, and counts
    #[derive(Default)]
    struct RestartOps {
        opens_left: core::sync::atomic::AtomicU32,
        stops: core::sync::atomic::AtomicU32,
        modes: core::sync::atomic::AtomicU32,
    }

    impl NetDeviceOps for RestartOps {
        fn xmit(&self, _skb: Box<SkBuff>) -> Result<(), KernelError> {
            Ok(())
        }

        fn mac_address(&self) -> [u8; 6] {
            [0; 6]
        }

        fn open(&self, dev: &NetDevice) -> Result<(), KernelError> {
            assert!(dev.netif_running());
            self.opens_left
                .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
                .map(drop)
                .map_err(|_| KernelError::Io)
        }

        fn stop(&self, dev: &NetDevice) -> Result<(), KernelError> {
            assert!(!dev.netif_running());
            self.stops.fetch_add(1, Relaxed);
            Ok(())
        }

        fn set_rx_mode(&self, _mode: &crate::net::core::dev_addr::RxMode<'_>) {
            self.modes.fetch_add(1, Relaxed);
        }
    }

    /// A restart stops and opens the driver and gives it its filter
    /// again, the device staying up; one that fails to open is down, and
    /// one that is down is left alone
    #[test]
    fn restart() {
        let ops = arc_nofail(RestartOps::default());
        let told = || (ops.stops.load(Relaxed), ops.modes.load(Relaxed));
        let d = arc_nofail(NetDevice::new(
            String::from("r"),
            [0; 6],
            LinkInfo::ETHER,
            Arc::clone(&ops) as Arc<dyn NetDeviceOps>,
        ));
        let r = lock();
        dev_restart(&r, &d);
        assert_eq!(told(), (0, 0));
        ops.opens_left.store(2, Relaxed);
        d.open().unwrap();
        dev_restart(&r, &d);
        assert_eq!(told(), (1, 2));
        assert!(d.is_up() && d.netif_running());
        dev_restart(&r, &d);
        assert_eq!(told(), (2, 2));
        assert!(!d.is_up() && !d.netif_running() && !d.tx_active());
        dev_restart(&r, &d);
        assert_eq!(told(), (2, 2));
    }

    /// Counts what the driver is told
    #[derive(Default)]
    struct PromiscOps(core::sync::atomic::AtomicU32);

    impl NetDeviceOps for PromiscOps {
        fn xmit(
            &self,
            _skb: alloc::boxed::Box<crate::net::skb::SkBuff>,
        ) -> Result<(), KernelError> {
            Ok(())
        }

        fn mac_address(&self) -> [u8; 6] {
            [0; 6]
        }

        fn set_rx_mode(&self, mode: &crate::net::core::dev_addr::RxMode<'_>) {
            let add = if mode.promisc { 1 } else { 0x100 };
            self.0.fetch_add(add, core::sync::atomic::Ordering::Relaxed);
        }
    }

    /// The driver hears of the administrator's IFF_PROMISC as of a packet
    /// socket's, once for the first user and once for the last
    #[test]
    fn promisc_flag_reaches_the_driver() {
        let ops = arc_nofail(PromiscOps::default());
        let told = || ops.0.load(core::sync::atomic::Ordering::Relaxed);
        let d = arc_nofail(NetDevice::new(
            String::from("p"),
            [0; 6],
            LinkInfo::ETHER,
            Arc::clone(&ops) as Arc<dyn NetDeviceOps>,
        ));
        let r = lock();
        d.open().unwrap();
        assert_eq!(told(), 0x100);
        ops.0.store(0, core::sync::atomic::Ordering::Relaxed);
        change_flags(&r, &d, flags::IFF_UP | flags::IFF_PROMISC).unwrap();
        assert_eq!((told(), d.promiscuity()), (1, 1));
        d.set_promiscuity(&r, 1);
        change_flags(&r, &d, flags::IFF_UP).unwrap();
        assert_eq!((told(), d.promiscuity()), (1, 1));
        assert_eq!(d.get_flags() & flags::IFF_PROMISC, 0);
        d.set_promiscuity(&r, -1);
        assert_eq!((told(), d.promiscuity()), (0x101, 0));
        // A device that cannot filter by address goes promiscuous
        d.uc_change(&r, [2, 0, 0, 0, 0, 9], true).unwrap();
        assert_eq!((told() & 0xff, d.promiscuity()), (2, 1));
        d.uc_change(&r, [2, 0, 0, 0, 0, 9], false).unwrap();
        assert_eq!(d.promiscuity(), 0);
        assert_eq!(d.admin_flags() & flags::IFF_PROMISC, 0);
    }

    fn ether_dev(name: &str, mac: [u8; 6]) -> Arc<NetDevice> {
        arc_nofail(NetDevice::new(
            String::from(name),
            mac,
            LinkInfo::ETHER,
            arc_nofail(NoOps),
        ))
    }

    /// Toggling `IFF_NOARP` on an up device must flush BOTH the IPv4 ARP table
    /// and the IPv6 Neighbour Discovery table (audit #8 / net #7).
    #[test]
    fn noarp_toggle_flushes_both_arp_and_nd() {
        use crate::net::core::neigh::{key4, key6, nud, upd};
        use crate::net::inet::arp::arp_init_for_test;
        use crate::net::inet::ipv4::Ipv4Addr;
        use crate::net::inet6::devconf::ci as ci6;
        use crate::net::inet6::ipv6::Ipv6Addr;
        use crate::net::inet6::ndisc::ndisc_init_for_test;

        crate::time::timer::init_cpu(0);
        crate::net::netns::net_ns_init();
        let arp = arp_init_for_test();
        let nd = ndisc_init_for_test();
        let net = NetNamespace::create(&crate::ns::INIT_USER_NS).unwrap();
        let d = ether_dev("noarp0", [0x02, 0x00, 0x00, 0x00, 0x01, 0x01]);

        let r = lock();
        net.passive().register_device(&r, Arc::clone(&d));
        // Skip async DAD work in host unit tests.
        d.in6_dev().cnf.set(ci6::DAD_TRANSMITS, 0);
        dev_change_flags(&r, &net, &d, flags::IFF_UP).unwrap();
        assert!(d.is_up());

        let k4 = key4(Ipv4Addr::new(192, 0, 2, 10));
        let k6 = key6(Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 10]));
        let peer_mac = [0x02, 0x00, 0x00, 0x00, 0x02, 0x02];

        let n4 = arp.create(&d, &k4, false).unwrap();
        arp.update(&n4, Some(peer_mac), nud::REACHABLE, upd::OVERRIDE, 0);
        let n6 = nd.create(&d, &k6, false).unwrap();
        nd.update(&n6, Some(peer_mac), nud::REACHABLE, upd::OVERRIDE, 0);
        assert!(arp.lookup(&d, &k4).is_some());
        assert!(nd.lookup(&d, &k6).is_some());

        // Enabling IFF_NOARP must flush both ARP and ND entries.
        dev_change_flags(&r, &net, &d, flags::IFF_UP | flags::IFF_NOARP).unwrap();
        assert!(arp.lookup(&d, &k4).is_none());
        assert!(nd.lookup(&d, &k6).is_none());

        // Re-populate and disable IFF_NOARP: must flush both tables again.
        let n4 = arp.create(&d, &k4, false).unwrap();
        arp.update(&n4, Some(peer_mac), nud::NOARP, upd::OVERRIDE, 0);
        let n6 = nd.create(&d, &k6, false).unwrap();
        nd.update(&n6, Some(peer_mac), nud::NOARP, upd::OVERRIDE, 0);
        assert!(arp.lookup(&d, &k4).is_some());
        assert!(nd.lookup(&d, &k6).is_some());

        dev_change_flags(&r, &net, &d, flags::IFF_UP).unwrap();
        assert!(arp.lookup(&d, &k4).is_none());
        assert!(nd.lookup(&d, &k6).is_none());

        dev_close(&r, &net, &d);
        net.unlist_device(&r, &d);
        call_netdevice_notifiers(&r, &net, &d, NetdevEvent::Unregister);
    }

    /// Parse `(nlmsg_type, family)` from each raw netlink notification payload.
    fn netconf_events(msgs: &[alloc::vec::Vec<u8>]) -> alloc::vec::Vec<(u16, u8)> {
        msgs.iter()
            .filter_map(|m| {
                let h = crate::net::netlink::attr::Hdr::parse(m)?;
                let family = *m.get(crate::net::netlink::attr::NLMSG_HDRLEN)?;
                Some((h.ty, family))
            })
            .collect()
    }

    /// Moving a device between network namespaces must emit BOTH IPv4 and IPv6
    /// netconf notifications (`RTM_DELNETCONF` in old_net, `RTM_NEWNETCONF` in
    /// target; audit #8 / net #7).
    #[test]
    fn netns_move_emits_ipv4_and_ipv6_netconf() {
        use crate::net::inet::netconf::{RTM_DELNETCONF, RTM_NEWNETCONF, RTNLGRP_IPV4_NETCONF};
        use crate::net::inet6::rtnetlink::RTNLGRP_IPV6_NETCONF;
        use crate::net::netlink::{NETLINK_ROUTE, NlSock};
        use crate::net::uapi::{AF_INET, AF_INET6};

        crate::net::netns::net_ns_init();
        let old_net = NetNamespace::create(&crate::ns::INIT_USER_NS).unwrap();
        let target = NetNamespace::create(&crate::ns::INIT_USER_NS).unwrap();
        let grp_mask = (1u64 << (RTNLGRP_IPV4_NETCONF - 1)) | (1u64 << (RTNLGRP_IPV6_NETCONF - 1));
        let sk_old = NlSock::test_subscribe(old_net.clone(), NETLINK_ROUTE, grp_mask);
        let sk_tgt = NlSock::test_subscribe(target.clone(), NETLINK_ROUTE, grp_mask);

        let d = ether_dev("mv0", [0x02, 0x00, 0x00, 0x00, 0x03, 0x03]);
        let r = lock();
        old_net.passive().register_device(&r, Arc::clone(&d));
        let reg_evs = netconf_events(&sk_old.test_drain());
        assert!(reg_evs.contains(&(RTM_NEWNETCONF, AF_INET)));
        assert!(reg_evs.contains(&(RTM_NEWNETCONF, AF_INET6)));
        assert!(sk_tgt.test_drain().is_empty());

        dev_change_net_namespace(&r, &d, target.passive(), None).unwrap();

        let old_evs = netconf_events(&sk_old.test_drain());
        assert!(old_evs.contains(&(RTM_DELNETCONF, AF_INET)));
        assert!(old_evs.contains(&(RTM_DELNETCONF, AF_INET6)));

        let tgt_evs = netconf_events(&sk_tgt.test_drain());
        assert!(tgt_evs.contains(&(RTM_NEWNETCONF, AF_INET)));
        assert!(tgt_evs.contains(&(RTM_NEWNETCONF, AF_INET6)));

        // Clean up test sockets and device.
        target.unlist_device(&r, &d);
        call_netdevice_notifiers(&r, &target, &d, NetdevEvent::Unregister);
        sk_old.test_close();
        sk_tgt.test_close();
    }

    /// Every `NetdevEvent` variant dispatches cleanly in the static subscriber
    /// order without panicking.
    #[test]
    fn all_netdev_events_dispatch_in_order() {
        use crate::net::core::neigh::{key4, key6, nud, upd};
        use crate::net::inet::arp::arp_init_for_test;
        use crate::net::inet::ipv4::Ipv4Addr;
        use crate::net::inet6::devconf::ci as ci6;
        use crate::net::inet6::ifaddr::if_flags;
        use crate::net::inet6::ipv6::{IPV6_MIN_MTU, Ipv6Addr};
        use crate::net::inet6::ndisc::ndisc_init_for_test;

        let names: alloc::vec::Vec<&str> = SUBSCRIBERS.iter().map(|s| s.name).collect();
        assert_eq!(
            names,
            [
                "inet_dev",
                "inet6_dev",
                "arp",
                "ndisc",
                "fib4",
                "nexthop",
                "packet",
                "fib_rules",
                "rtnetlink",
            ]
        );

        crate::time::timer::init_cpu(0);
        crate::net::netns::net_ns_init();
        let arp = arp_init_for_test();
        let nd = ndisc_init_for_test();
        let net = NetNamespace::create(&crate::ns::INIT_USER_NS).unwrap();
        let d = ether_dev("ev0", [0x02, 0x00, 0x00, 0x00, 0x04, 0x04]);

        let r = lock();
        d.set_net(net.passive(), 7);
        d.set_registered(&d);

        // 1. Register
        call_netdevice_notifiers(&r, &net, &d, NetdevEvent::Register);
        assert!(d.in_dev().is_on());
        d.in6_dev().cnf.set(ci6::DAD_TRANSMITS, 0);

        // 2. Up
        d.open().unwrap();
        call_netdevice_notifiers(&r, &net, &d, NetdevEvent::Up);
        assert_ne!(d.in6_dev().if_flags() & if_flags::READY, 0);

        // 3. ChangeMtu below IPV6_MIN_MTU, then back above it
        let orig_mtu = d.mtu();
        d.store_mtu(IPV6_MIN_MTU - 1);
        call_netdevice_notifiers(&r, &net, &d, NetdevEvent::ChangeMtu { old_mtu: orig_mtu });
        assert_eq!(d.in6_dev().if_flags() & if_flags::READY, 0);

        d.store_mtu(1500);
        call_netdevice_notifiers(
            &r,
            &net,
            &d,
            NetdevEvent::ChangeMtu {
                old_mtu: IPV6_MIN_MTU - 1,
            },
        );
        assert_eq!(d.in6_dev().cnf.get(ci6::MTU6), 1500);
        assert_ne!(d.in6_dev().if_flags() & if_flags::READY, 0);

        // 4. ChangeAddr flushes both ARP & ND
        let k4 = key4(Ipv4Addr::new(192, 0, 2, 20));
        let k6 = key6(Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 20]));
        let n4 = arp.create(&d, &k4, false).unwrap();
        arp.update(&n4, Some([2; 6]), nud::REACHABLE, upd::OVERRIDE, 0);
        let n6 = nd.create(&d, &k6, false).unwrap();
        nd.update(&n6, Some([2; 6]), nud::REACHABLE, upd::OVERRIDE, 0);
        call_netdevice_notifiers(&r, &net, &d, NetdevEvent::ChangeAddr);
        assert!(arp.lookup(&d, &k4).is_none());
        assert!(nd.lookup(&d, &k6).is_none());

        // 5. ChangeName
        d.set_name(&r, "ev1");
        call_netdevice_notifiers(&r, &net, &d, NetdevEvent::ChangeName);
        assert!(d.name_eq("ev1"));

        // 6. ChangeFlags (non-NOARP change leaves entries intact)
        let n4 = arp.create(&d, &k4, false).unwrap();
        arp.update(&n4, Some([3; 6]), nud::REACHABLE, upd::OVERRIDE, 0);
        let n6 = nd.create(&d, &k6, false).unwrap();
        nd.update(&n6, Some([3; 6]), nud::REACHABLE, upd::OVERRIDE, 0);
        call_netdevice_notifiers(
            &r,
            &net,
            &d,
            NetdevEvent::ChangeFlags {
                old_flags: flags::IFF_UP,
                new_flags: flags::IFF_UP | flags::IFF_MULTICAST,
            },
        );
        assert!(arp.lookup(&d, &k4).is_some());
        assert!(nd.lookup(&d, &k6).is_some());

        // 7. ChangeCarrier (carrier ok -> entries kept)
        call_netdevice_notifiers(&r, &net, &d, NetdevEvent::ChangeCarrier);
        assert!(arp.lookup(&d, &k4).is_some());
        assert!(nd.lookup(&d, &k6).is_some());

        // 8. ChangeFeatures
        call_netdevice_notifiers(&r, &net, &d, NetdevEvent::ChangeFeatures);

        // 9. Down flushes both ARP & ND
        d.close();
        call_netdevice_notifiers(&r, &net, &d, NetdevEvent::Down);
        assert!(arp.lookup(&d, &k4).is_none());
        assert!(nd.lookup(&d, &k6).is_none());

        // 10. Unregister turns IPv4 off and tears down IPv6
        call_netdevice_notifiers(&r, &net, &d, NetdevEvent::Unregister);
        assert!(!d.in_dev().is_on());
    }
}
