//! Network namespaces (Linux struct net, net/core/net_namespace.c)
//!
//! A `NetNamespace` holds what Linux keeps per net: its devices (a
//! loopback always, ifindex 1), the IPv4 and IPv6 routing tables, rules,
//! nexthops and reassembly state, the TCP, ping, AF_UNIX, AF_PACKET and
//! netlink socket tables, its sysctls, device configuration and MIB
//! counters. The neighbour tables (`ARP_TBL`, `ND_TBL`) and the UDP and
//! raw socket tables are global, as Linux's, their entries told apart
//! by namespace.
//!
//! A new namespace starts with only its loopback device; other devices
//! are in the init namespace until moved.

use crate::util::kalloc::{arc_nofail, try_arc};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};

use crate::ns::{INIT_USER_NS, Namespace, NsActive, NsCommon, NsRef, UserNamespace, inum, tree};
use crate::sync::IrqSpinlock;
use crate::sync::SpinRwLock;
use crate::task::workqueue::{Work, Workqueue};
use spin::LazyLock;

use crate::net::device::{DevList, LinkInfo, NetDevice, NetDeviceOps};
use crate::net::inet::fib::Fib;
use crate::net::inet::port::PortRange;
use crate::net::netlink::NlNet;
use crate::util::error::KernelError;
use crate::util::rculist::RcuList;
use crate::util::refcount;

/// A network namespace (Linux struct net)
///
/// Its device list and loopback are reached through the methods below,
/// which return owned values or `Arc` handles and never let a guard
/// escape. Lock order: a socket lock may be held while calling them;
/// none of their locks is held while taking a socket lock.
pub struct NetNamespace {
    /// Unique id, its `ns.ns_id` (Linux net_cookie): the sysfs
    /// namespace tag of its devices
    pub id: u64,

    /// Random value mixed into the hashes of tables every namespace
    /// shares (Linux net->hash_mix, net_hash_mix): another namespace
    /// cannot tell which slot one of this namespace's keys takes
    pub hash_mix: u32,

    /// Its inode number and nsfs dentry (Linux ns)
    pub ns: NsCommon,

    /// The user namespace that owns it (Linux net->user_ns)
    pub user_ns: Arc<UserNamespace>,

    /// Network devices in this namespace, by ascending ifindex (Linux
    /// dev_base_head and dev_by_index, whose order dumps use): read under
    /// RCU, changed under RTNL
    devices: RcuList<DevList>,

    /// Counts the changes of `devices`, never 0 (Linux
    /// net->dev_base_seq): written under RTNL, read by dumps
    dev_base_seq: AtomicU32,

    /// Counts the changes of the devices' IPv4 addresses (Linux
    /// net->ipv4.dev_addr_genid): a lock-free counter
    pub dev_addr_genid: AtomicU32,

    /// Counts the changes of the devices' IPv6 addresses (Linux
    /// net->ipv6.dev_addr_genid): a lock-free counter
    pub dev6_addr_genid: AtomicU32,

    /// Next interface index (Linux dev_new_index; lo gets 1)
    next_ifindex: AtomicU32,

    /// IPv4 routing tables
    pub fib: Fib,

    /// IPv6 routing tables and policy routing rules
    pub fib6: crate::net::inet6::fib::Fib6,

    /// IPv6 PMTU exception table
    pub pmtu6: crate::net::inet6::route::Pmtu6Table,

    /// Nexthop objects (`RTM_*NEXTHOP`, `RTA_NH_ID`)
    pub nexthops: crate::net::inet::nexthop::NhTable,

    /// Generation of path MTU exceptions (Linux net->fnhe_genid): one
    /// learned under an older generation counts as reset. Bumped by a
    /// write to net.ipv4.route.flush (`route::fnhe_genid_bump`), read by
    /// route lookups; a lock-free counter, like Linux's atomic_t
    pub fnhe_genid: AtomicU32,

    /// netlink sockets bound in this namespace
    pub nl: NlNet,

    /// TCP connection, listener and port tables
    pub tcp: crate::net::tcp::table::TcpTables,

    /// net.ipv4.ip_local_port_range
    pub port_range: PortRange,

    /// /proc/sys/net values (`net::sysctl`)
    pub sysctl: crate::net::sysctl::NetSysctl,

    /// IPv4 device configuration: "all" and the defaults new devices
    /// copy (Linux net->ipv4.devconf_all / devconf_dflt)
    pub devconf_all: crate::net::inet::devconf::DevConf,
    pub devconf_dflt: crate::net::inet::devconf::DevConf,

    /// IPv6 device configuration: "all" and "default" (Linux
    /// net->ipv6.devconf_all / devconf_dflt)
    pub devconf6_all: crate::net::inet6::devconf::DevConf6,
    pub devconf6_dflt: crate::net::inet6::devconf::DevConf6,

    /// Its sysctl registration, held by its /proc/sys/net inodes
    /// (Linux net->sysctls' headers)
    pub sysctls: Arc<crate::net::sysctl::SysctlSet>,

    /// IPv4 reassembly queues
    pub frags: crate::net::inet::frag::FragTable,

    /// IPv6 reassembly queues
    pub frags6: crate::net::inet6::frag::Frag6Table,

    /// Remote addresses' long-lived state (Linux net->ipv4.peers)
    pub peers: crate::net::inet::peer::InetPeerBase,

    /// ICMP / ICMPv6 global rate-limit state
    pub icmp: crate::net::inet::icmp::IcmpRate,

    /// Ping sockets by echo identifier
    pub ping: crate::net::inet::ping::PingNet,

    /// AF_UNIX sockets and abstract names
    pub unix: crate::net::unix::UnixTable,

    /// AF_PACKET sockets
    pub packet: crate::net::packet::PacketTable,

    /// Key of the IP identification hash (Linux ip_id_key)
    pub ip_id_key: [u64; 2],

    /// SNMP / Linux MIB counters (Linux net->mib); shared with the TCP
    /// control blocks, which count without the namespace at hand
    pub mib: Arc<crate::net::mib::NetMib>,

    /// TCP state its control blocks share (`tcp::netns`)
    pub tcp_net: Arc<crate::net::tcp::netns::TcpNet>,

    /// Loopback device for this namespace
    loopback: SpinRwLock<Option<Arc<NetDevice>>>,

    /// Counted references (Linux `net->ns.count`: [`NetRef`]s, held by
    /// sockets, nsproxies, nsfs inodes, procfs, routes); the `Arc` count is
    /// the passive one (Linux `net->passive`: memory only), and
    /// `ns.active` (`__ns_ref_active`) is held only by `NsProxy` and nsfs
    /// inodes via [`ActiveNetRef`].
    count: AtomicUsize,

    /// Next on `CLEANUP_LIST` once unreferenced (Linux net->cleanup_list)
    cleanup_next: AtomicPtr<NetNamespace>,
}

/// A counted reference to a network namespace (Linux `get_net`/`put_net`,
/// `net->ns.count`): while one exists the namespace stays alive, listed in
/// `NET_NAMESPACE_LIST`, and keeps its devices. Held by sockets, routes,
/// procfs entries, and (paired with [`NsActive<NetNamespace>`] in
/// [`ActiveNetRef`]) by `NsProxy` and `nsfs` inodes. Unlike [`ActiveNetRef`],
/// holding a `NetRef` alone does NOT count as active for `listns(2)`
/// (`__ns_ref_active`) and does NOT keep the owning `UserNamespace` active.
///
/// It derefs to the namespace; [`passive`](Self::passive) borrows the `Arc`
/// under it (Linux `net->passive`: memory only), cloned only by holders that
/// must not keep the namespace alive (TIME_WAIT entries, devices' back
/// pointers). Dropping the last `NetRef` queues the namespace's teardown
/// (Linux `__put_net` -> `cleanup_net`) and allocates nothing: any context.
pub struct NetRef(Option<Arc<NetNamespace>>);

impl NetRef {
    /// The first counted reference of a new namespace
    fn first(ns: Arc<NetNamespace>) -> Self {
        ns.count.store(1, Ordering::Release);
        Self(Some(ns))
    }

    /// The passive reference under it (Linux `net->passive`)
    pub fn passive(&self) -> &Arc<NetNamespace> {
        self.0.as_ref().expect("NetRef: taken")
    }
}

impl core::ops::Deref for NetRef {
    type Target = NetNamespace;
    fn deref(&self) -> &NetNamespace {
        self.passive()
    }
}

impl Clone for NetRef {
    /// Linux `get_net`: the holder keeps one already
    fn clone(&self) -> Self {
        refcount::inc(&self.count);
        Self(Some(Arc::clone(self.passive())))
    }
}

impl Drop for NetRef {
    /// Linux `put_net`: the last one queues teardown
    fn drop(&mut self) {
        let Some(a) = self.0.take() else { return };
        if refcount::dec_and_test(&a.count) {
            put_net_last(a);
        }
    }
}

/// An active reference to a network namespace, held ONLY by `NsProxy` and
/// `nsfs` inodes (never by sockets or procfs): pairs an
/// [`NsActive<NetNamespace>`] (`__ns_ref_active`, controlling `listns(2)`
/// visibility and owning `UserNamespace` activation) with a [`NetRef`]
/// (`net->ns.count`, keeping the namespace alive).
///
/// Field declaration order is load-bearing: `_active` drops BEFORE `net` so
/// that `__ns_ref_active` drops to 0 before `put_net_last` can queue
/// `cleanup_net` (matching Linux's `put_nsproxy` / `nsfs_evict`).
#[derive(Clone)]
pub struct ActiveNetRef {
    _active: NsActive<NetNamespace>,
    net: NetRef,
}

impl ActiveNetRef {
    /// Activate `net` into an active namespace reference (takes
    /// `__ns_ref_active` and owns the counted [`NetRef`]).
    pub fn new(net: NetRef) -> Self {
        let active = NsActive::new_initial(Arc::clone(net.passive()));
        Self {
            _active: active,
            net,
        }
    }

    /// Clone a counted [`NetRef`] (`net->ns.count`) without taking an active
    /// reference.
    pub fn to_net_ref(&self) -> NetRef {
        self.net.clone()
    }

    /// Borrow the underlying passive `Arc<NetNamespace>` (`net->passive`).
    pub fn passive(&self) -> &Arc<NetNamespace> {
        self.net.passive()
    }
}

impl core::ops::Deref for ActiveNetRef {
    type Target = NetNamespace;
    fn deref(&self) -> &NetNamespace {
        &self.net
    }
}

impl Namespace for NetNamespace {
    fn ns_common(&self) -> &NsCommon {
        &self.ns
    }

    fn ns_owner(&self) -> Option<&UserNamespace> {
        Some(&self.user_ns)
    }
}

impl NetNamespace {
    /// Create a new network namespace owned by `user_ns` with loopback
    /// device, or ENOMEM (Linux copy_net_ns -> setup_net)
    pub fn create(user_ns: &Arc<UserNamespace>) -> Result<NetRef, KernelError> {
        // The device first: nothing to undo but itself
        let lo = NetDevice::try_new_arc(
            alloc::string::String::from("lo"),
            [0; 6],
            LinkInfo::LOOPBACK,
            try_arc(LoopbackOps)?,
        )?;
        let nodes = tree::Nodes::new()?;
        let common = NsCommon::new(inum::Inum::alloc()?);
        let ns = Self::fresh_arc(common, user_ns.clone())?;
        // Linux devinet_init_net (devconf_inherit_init_net 0): init_net's
        // "all" and "default"
        ns.devconf_all
            .copy_from(&crate::net::INIT_NET_NS.devconf_all);
        ns.devconf_dflt
            .copy_from(&crate::net::INIT_NET_NS.devconf_dflt);
        ns.devconf6_all
            .copy_from(&crate::net::INIT_NET_NS.devconf6_all);
        ns.devconf6_dflt
            .copy_from(&crate::net::INIT_NET_NS.devconf6_dflt);
        // Linux tcp_sk_init: init_net's default congestion control and
        // tcp_rmem / tcp_wmem
        ns.sysctl.inherit(&crate::net::INIT_NET_NS.sysctl);
        Ok(Self::attach(ns, lo, nodes))
    }

    /// The initial namespace (boot: failure cannot be reported)
    fn new_init() -> NetRef {
        let ns = Self::fresh_arc(
            NsCommon::init(inum::Inum::fixed(inum::NET_INIT)),
            INIT_USER_NS.clone(),
        )
        .expect("init_net: no memory at boot");
        let lo = NetDevice::new_arc_nofail(
            alloc::string::String::from("lo"),
            [0; 6],
            LinkInfo::LOOPBACK,
            arc_nofail(LoopbackOps),
        );
        Self::attach(ns, lo, tree::Nodes::nofail())
    }

    /// Allocate and initialize a namespace directly inside an `Arc` via
    /// `try_arc_with` so the ~1.5 KiB `NetNamespace` never sits on the stack.
    #[inline(never)]
    fn fresh_arc(ns: NsCommon, user_ns: Arc<UserNamespace>) -> Result<Arc<Self>, KernelError> {
        let fib = Fib::new()?;
        let fib6 = crate::net::inet6::fib::Fib6::new()?;
        let sysctls = try_arc(Default::default())?;
        let mib = crate::net::mib::NetMib::new()?;
        let tcp_net = try_arc(Default::default())?;
        let hash_mix = crate::random::get_random_u32();
        let ip_id_key = [
            (u64::from(crate::random::get_random_u32()) << 32)
                | u64::from(crate::random::get_random_u32()),
            (u64::from(crate::random::get_random_u32()) << 32)
                | u64::from(crate::random::get_random_u32()),
        ];
        crate::util::kalloc::try_arc_with(|| Self {
            // Linux net->net_cookie: the namespace's id
            id: ns.ns_id,
            // Linux preinit_net
            hash_mix,
            ns,
            user_ns,
            devices: RcuList::new(),
            dev_base_seq: AtomicU32::new(1),
            dev_addr_genid: AtomicU32::new(0),
            dev6_addr_genid: AtomicU32::new(0),
            next_ifindex: AtomicU32::new(1),
            fib,
            fib6,
            pmtu6: Default::default(),
            nexthops: crate::net::inet::nexthop::NhTable::new(),
            fnhe_genid: AtomicU32::new(0),
            nl: Default::default(),
            tcp: Default::default(),
            port_range: PortRange::default(),
            sysctl: Default::default(),
            devconf_all: crate::net::inet::devconf::DevConf::all(),
            devconf_dflt: crate::net::inet::devconf::DevConf::dflt(),
            devconf6_all: crate::net::inet6::devconf::DevConf6::all(),
            devconf6_dflt: crate::net::inet6::devconf::DevConf6::dflt(),
            sysctls,
            frags: Default::default(),
            frags6: Default::default(),
            peers: Default::default(),
            icmp: Default::default(),
            ping: Default::default(),
            unix: Default::default(),
            packet: Default::default(),
            ip_id_key,
            mib,
            tcp_net,
            loopback: SpinRwLock::new(None),
            count: AtomicUsize::new(0),
            cleanup_next: AtomicPtr::new(null_mut()),
        })
    }

    /// List `ns`, in the namespace tree with `nodes`, and give it its
    /// loopback device `lo`. Register `lo` and publish `ns.loopback` BEFORE
    /// inserting `ns` into `NET_NAMESPACE_LIST` / `NS_TREE` so concurrent
    /// walkers never observe a namespace without its loopback device.
    fn attach(ns: Arc<Self>, lo: Arc<NetDevice>, nodes: tree::Nodes) -> NetRef {
        // Loopback device: ifindex 1, down and without addresses until
        // brought up (then 127.0.0.1/8, like Linux); namespace not yet visible.
        let _ = ns.register_device_inner(None, Arc::clone(&lo), 0);
        *ns.loopback.write() = Some(lo);

        let ns = NetRef::first(ns);
        // Linux setup_net: ns_tree_add_raw and list_add_tail_rcu under
        // net_rwsem (write); `cleanup_net` unlists it
        let mut l = NET_NAMESPACE_LIST.write();
        tree::add(&NsRef::Net(ns.clone()), nodes);
        l.push(Arc::downgrade(ns.passive()));
        drop(l);

        ns
    }

    /// Clone this namespace (creates new empty namespace with loopback)
    ///
    /// Network namespaces don't copy state - new namespace starts fresh
    /// with only loopback device (unlike mount namespace which clones tree).
    pub fn clone_ns(&self, user_ns: &Arc<UserNamespace>) -> Result<NetRef, KernelError> {
        Self::create(user_ns)
    }

    /// A counted reference if the namespace still has one (Linux
    /// `maybe_get_net`: `refcount_inc_not_zero` on `net->ns.count`), for a
    /// walker that reached it through a passive one
    pub fn maybe_get(self: &Arc<Self>) -> Option<NetRef> {
        refcount::inc_not_zero(&self.count).then(|| NetRef(Some(Arc::clone(self))))
    }

    // Device management

    /// Get a network device by name in this namespace
    pub fn get_device(&self, name: &str) -> Option<Arc<NetDevice>> {
        self.devices.find(|d| d.name_eq(name))
    }

    /// Device with interface index `ifindex`
    pub fn dev_get_by_index(&self, ifindex: u32) -> Option<Arc<NetDevice>> {
        if ifindex == 0 {
            return None;
        }
        self.devices.find(|d| d.ifindex() == ifindex)
    }

    /// Validate and resolve a network device name or `"prefix%dsuffix"`
    /// template against this namespace's devices (Linux `dev_get_valid_name` /
    /// `dev_prep_valid_name` + `__dev_alloc_name`).
    ///
    /// Returns `EINVAL` if `name` is invalid, contains `%` other than a single
    /// `%d`, or expands to a name of length `>= IFNAMSIZ`; returns `EEXIST` if
    /// a literal name is already in use in this namespace.
    pub fn dev_get_valid_name(&self, name: &str) -> Result<alloc::string::String, KernelError> {
        use crate::net::vdev::dev_valid_name;

        if !dev_valid_name(name) {
            return Err(KernelError::InvalidArgument);
        }
        if name.contains('%') {
            let Some((pre, post)) = name.split_once("%d") else {
                return Err(KernelError::InvalidArgument);
            };
            if pre.contains('%') || post.contains('%') {
                return Err(KernelError::InvalidArgument);
            }
            let devs = self.devices();
            for i in 0u32.. {
                let candidate = alloc::format!("{pre}{i}{post}");
                if !dev_valid_name(&candidate) {
                    return Err(KernelError::InvalidArgument);
                }
                if devs.iter().all(|d| !d.name_eq(&candidate)) {
                    return Ok(candidate);
                }
            }
            return Err(KernelError::SystemFileLimit);
        }
        if self.get_device(name).is_some() {
            return Err(KernelError::AlreadyExists);
        }
        Ok(alloc::string::String::from(name))
    }

    /// This namespace's devices by ascending ifindex, while `g` is
    /// held (Linux for_each_netdev_rcu)
    pub fn devices_rcu<'a>(
        &'a self,
        g: &'a crate::sync::rcu::RcuReadGuard,
    ) -> impl Iterator<Item = &'a NetDevice> + 'a {
        self.devices.iter(g)
    }

    /// References to this namespace's devices (by ascending ifindex), for
    /// work done per device outside RCU
    pub fn devices(&self) -> Vec<Arc<NetDevice>> {
        self.devices.snapshot()
    }

    /// The namespace's loopback device
    pub fn loopback(&self) -> Option<Arc<NetDevice>> {
        self.loopback.read().clone()
    }

    /// Allocate the next unused ifindex in `1..=i32::MAX` (Linux
    /// `dev_new_index`); under RTNL, or before the namespace is published.
    fn alloc_next_ifindex(&self) -> u32 {
        loop {
            let raw = self.next_ifindex.load(Ordering::Relaxed);
            self.next_ifindex
                .store(raw.wrapping_add(1), Ordering::Relaxed);
            let idx = raw & (i32::MAX as u32);
            if idx > 0 && self.dev_get_by_index(idx).is_none() {
                return idx;
            }
        }
    }

    /// Register `dev` in this namespace (Linux register_netdevice): give
    /// it `want_idx` or the next free ifindex, tell the subscribers, then
    /// list it. `rtnl` is None only for a namespace not yet published.
    fn register_device_inner(
        self: &Arc<Self>,
        rtnl: Option<&crate::net::rtnl::RtnlGuard>,
        dev: Arc<NetDevice>,
        want_idx: u32,
    ) -> Result<(), KernelError> {
        let idx = if want_idx != 0 {
            if want_idx > i32::MAX as u32 {
                return Err(KernelError::InvalidArgument);
            }
            if self.dev_get_by_index(want_idx).is_some() {
                return Err(KernelError::Busy);
            }
            want_idx
        } else {
            self.alloc_next_ifindex()
        };
        dev.set_net(self, idx);
        dev.set_registered(&dev);
        // Dispatch NETDEV_REGISTER to the subscribers, in their order
        // (in_dev/in6_dev init, IPv4+IPv6 netconf, FIB rules attach) before
        // publishing `dev` to RCU walkers via `list_device_inner`.
        match rtnl {
            Some(r) => crate::net::rtnl::call_netdevice_notifiers(
                r,
                self,
                &dev,
                crate::net::rtnl::NetdevEvent::Register,
            ),
            None => crate::net::rtnl::notify_register_unpublished(self, &dev),
        }
        self.list_device_inner(dev.clone());
        // Linux linkwatch_init_dev: reconcile pre-registration carrier state
        dev.linkwatch_init();
        // Sleeping sysfs work
        crate::net::sysfs::netdev_register_kobject(&dev);
        Ok(())
    }

    /// Register a network device in this namespace under RTNL, honoring an
    /// optional requested `want_idx` (`0` = allocate next unused in
    /// `1..=i32::MAX`; non-zero returns `-EINVAL` if `> i32::MAX` or `-EBUSY`
    /// if already in use, matching Linux `register_netdevice`).
    pub fn register_device_at(
        self: &Arc<Self>,
        rtnl: &crate::net::rtnl::RtnlGuard,
        dev: Arc<NetDevice>,
        want_idx: u32,
    ) -> Result<(), KernelError> {
        self.register_device_inner(Some(rtnl), dev, want_idx)
    }

    pub fn register_device(
        self: &Arc<Self>,
        rtnl: &crate::net::rtnl::RtnlGuard,
        dev: Arc<NetDevice>,
    ) {
        let _ = self.register_device_at(rtnl, dev, 0);
    }

    /// Reserve `prefer` ifindex in this namespace if free, otherwise allocate
    /// the next unused ifindex in `1..=i32::MAX` (Linux `dev_index_reserve`).
    pub fn alloc_ifindex_prefer(&self, _rtnl: &crate::net::rtnl::RtnlGuard, prefer: u32) -> u32 {
        if prefer > 0 && prefer <= i32::MAX as u32 && self.dev_get_by_index(prefer).is_none() {
            return prefer;
        }
        self.alloc_next_ifindex()
    }

    fn list_device_inner(&self, dev: Arc<NetDevice>) {
        let idx = dev.ifindex();
        self.devices.insert_before(dev, |d| d.ifindex() > idx);
        self.dev_base_seq_inc();
    }

    /// Link a device, its ifindex set, into this namespace's device list
    /// (Linux list_netdevice; RTNL held)
    pub fn list_device(&self, _rtnl: &crate::net::rtnl::RtnlGuard, dev: Arc<NetDevice>) {
        self.list_device_inner(dev);
    }

    /// Linux dev_base_seq_inc: 0 would mean "not counted"
    fn dev_base_seq_inc(&self) {
        let v = self.dev_base_seq.load(Ordering::Relaxed).wrapping_add(1);
        self.dev_base_seq.store(v.max(1), Ordering::Release);
    }

    pub fn dev_base_seq(&self) -> u32 {
        self.dev_base_seq.load(Ordering::Acquire)
    }

    /// Take a device off this namespace's list (Linux
    /// unlist_netdevice, then synchronize_net; RTNL held by
    /// `rtnl::unregister_netdevice`): no lookup finds it again, and no
    /// reader still walks over it on return; its ifindex is never reused
    pub fn unlist_device(&self, _rtnl: &crate::net::rtnl::RtnlGuard, dev: &NetDevice) {
        let gone = self.devices.remove_first(|d| core::ptr::eq(d, dev));
        self.dev_base_seq_inc();
        drop(gone);
    }
}

// Loopback Device Implementation

/// Loopback device operations
struct LoopbackOps;

impl NetDeviceOps for LoopbackOps {
    /// Linux loopback_xmit: the frame comes straight back as received,
    /// through this CPU's backlog (never processed synchronously, so the
    /// transmit path never re-enters the receive path)
    fn xmit(&self, mut skb: alloc::boxed::Box<crate::net::skb::SkBuff>) -> Result<(), KernelError> {
        // Linux loopback_xmit: skb_orphan (a TX ring frame completes)
        skb.orphan();
        // Linux: skb->len once eth_type_trans took the Ethernet header off
        let len = skb.len().saturating_sub(crate::net::ethernet::ETH_HLEN);
        let dev = skb.dev.clone().ok_or(KernelError::NoDevice)?;
        // Sent and received, or neither (Linux dev_lstats_add)
        if crate::net::core::dev::netif_rx(skb) {
            dev.stats.tx_sent(1, len as u64);
            dev.stats.rx_packet(len);
        }
        Ok(())
    }

    fn features(&self) -> u64 {
        use crate::net::core::features;
        features::SG | features::HW_CSUM | features::RXCSUM | features::GSO_SOFTWARE
    }

    fn fixed_features(&self) -> u64 {
        use crate::net::core::features;
        // Linux gen_lo_setup: hw_features is NETIF_F_GSO_SOFTWARE
        features::SG | features::HW_CSUM | features::RXCSUM
    }

    fn mtu(&self) -> u32 {
        65536 // Loopback has large MTU
    }

    fn max_mtu(&self) -> u32 {
        0 // no limit (Linux loopback leaves max_mtu 0)
    }

    fn set_mac(&self, mac: &[u8; 6]) -> Result<(), KernelError> {
        crate::net::vdev::eth_mac_addr(mac)
    }

    fn tso_max_size(&self) -> u32 {
        crate::net::device::gso::GSO_MAX_SIZE
    }
}

// Global Init Network Namespace

/// Initial (root) network namespace
///
/// Physical network devices are registered here. Created lazily on first access.
pub static INIT_NET_NS: LazyLock<NetRef> = LazyLock::new(NetNamespace::new_init);

/// Every network namespace (Linux net_namespace_list under net_rwsem,
/// a sleeping lock): written at creation, read by the walkers; thread
/// context only
static NET_NAMESPACE_LIST: crate::sync::RwSem<Vec<Weak<NetNamespace>>> =
    crate::sync::RwSem::new(Vec::new());

/// The namespace teardown's queue (Linux netns_wq: cleanup_net waits
/// for grace periods and takes RTNL, so it runs apart from other work)
static NETNS_WQ: Workqueue = Workqueue::new("netns", 0);

/// Namespaces whose last active reference went, each holding one
/// passive reference (`Arc::into_raw`), linked through `cleanup_next`
/// (Linux cleanup_list, an llist: pushed in any context)
static CLEANUP_LIST: AtomicPtr<NetNamespace> = AtomicPtr::new(null_mut());

/// The teardown work (Linux net_cleanup_work: static, so queueing it
/// allocates nothing)
static CLEANUP_WORK: spin::Once<Arc<IrqSpinlock<Work>>> = spin::Once::new();

/// Make the teardown work (boot, before any namespace can go)
pub fn net_ns_init() {
    CLEANUP_WORK.call_once(|| arc_nofail(IrqSpinlock::new(Work::new(cleanup_net))));
}

/// Start the teardown queue's worker (once the scheduler runs)
pub fn net_ns_start() {
    // Linux net_ns_init: panic("Could not create netns workq")
    if let Err(e) = NETNS_WQ.start(None) {
        panic!("netns: no cleanup worker: {:?}", e);
    }
}

/// The last active reference to `ns` went (Linux __put_net): queue its
/// teardown with the passive reference `ns`; no allocation, any context
fn put_net_last(ns: Arc<NetNamespace>) {
    let p = Arc::into_raw(ns).cast_mut();
    let mut head = CLEANUP_LIST.load(Ordering::Relaxed);
    loop {
        // SAFETY: `p` is the passive reference just leaked, live until
        // `cleanup_net` takes it back
        unsafe { (*p).cleanup_next.store(head, Ordering::Relaxed) };
        match CLEANUP_LIST.compare_exchange_weak(head, p, Ordering::Release, Ordering::Relaxed) {
            Ok(_) => break,
            Err(h) => head = h,
        }
    }
    let w = CLEANUP_WORK.get().expect("netns: cleanup before init");
    NETNS_WQ.queue_work(w.clone());
}

/// Tear down the namespaces queued (Linux cleanup_net): unlist them so
/// no walker finds them, unregister their devices (Linux
/// default_device_exit_batch, loopback last) and end their TIME_WAIT
/// entries (tcp_twsk_purge) and Fast Open cookies, wait for the callbacks
/// queued meanwhile (rcu_barrier), then drop the passive references the
/// list held
fn cleanup_net() {
    let mut nets = Vec::new();
    let mut cur = CLEANUP_LIST.swap(null_mut(), Ordering::Acquire);
    while !cur.is_null() {
        // SAFETY: the passive reference `put_net_last` leaked, taken
        // back once (the swap took the whole list)
        let a = unsafe { Arc::from_raw(cur) };
        cur = a.cleanup_next.load(Ordering::Relaxed);
        nets.push(a);
    }
    if nets.is_empty() {
        return;
    }
    // Linux cleanup_net: ns_tree_remove and list_del_rcu under
    // net_rwsem (write)
    let mut l = NET_NAMESPACE_LIST.write();
    for net in &nets {
        tree::remove(&net.ns);
    }
    l.retain(|w| {
        !nets
            .iter()
            .any(|n| core::ptr::eq(w.as_ptr(), Arc::as_ptr(n)))
    });
    drop(l);
    for net in &nets {
        // Linux the sysctl pernet exits: unregister_net_sysctl_table
        net.sysctls.start_unregistering();
        crate::net::rtnl::netns_exit(net);
        // Linux ipv4_frags_exit_net / ipv6_frags_exit_net
        crate::net::inet::frag::net_exit(net);
        crate::net::inet6::frag::net_exit(net);
        // Linux loopback_net_exit: drop `Arc<NetDevice>` outside spinlock
        let lo = net.loopback.write().take();
        drop(lo);
    }
    crate::net::tcp::table::twsk_purge(&nets);
    crate::net::tcp::metrics::flush(&nets);
    crate::sync::rcu::rcu_barrier();
}

/// Active references to the live network namespaces, for work that
/// takes `NET_NAMESPACE_LIST` again (registering sysfs devices sends
/// uevents)
pub fn all_net_ns() -> Vec<NetRef> {
    let l = NET_NAMESPACE_LIST.read();
    l.iter()
        .filter_map(Weak::upgrade)
        .filter_map(|n| n.maybe_get())
        .collect()
}

/// Run `f` on each live network namespace, under `net_rwsem` read (Linux
/// for_each_net with down_read(&net_rwsem)); `f` must not take it again
pub fn for_each_net(mut f: impl FnMut(&Arc<NetNamespace>)) {
    let l = NET_NAMESPACE_LIST.read();
    for net in l.iter().filter_map(Weak::upgrade) {
        f(&net);
    }
}

/// The network namespace of the task the caller numbers `pid` (Linux
/// get_net_ns_by_pid): ESRCH if there is none, or it is exiting
pub fn get_net_ns_by_pid(pid: u32) -> Result<NetRef, KernelError> {
    let t =
        crate::task::tasklist::find_task_by_vpid(u64::from(pid)).ok_or(KernelError::NoProcess)?;
    let np = crate::ns::get_task_ns(&t).ok_or(KernelError::NoProcess)?;
    Ok(np.net_ns.to_net_ref())
}

/// The network namespace namespace file `fd` holds (Linux
/// get_net_ns_by_fd): EBADF for a bad fd, EINVAL for any other file
pub fn get_net_ns_by_fd(fd: u32) -> Result<NetRef, KernelError> {
    use crate::fs::filesystems::pseudo::nsfs;
    let file = crate::fs::io::fget(crate::task::Fd::from_raw(fd.cast_signed()))?;
    if nsfs::proc_ns_file(&file)
        && let Some(NsRef::Net(n)) = file.get_inode().and_then(|i| nsfs::get_proc_ns(&i))
    {
        return Ok(n);
    }
    Err(KernelError::InvalidArgument)
}

/// Get the init network namespace
pub fn init_net_ns() -> NetRef {
    INIT_NET_NS.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ns::{ActiveNsRef, CLONE_NEWNET, CLONE_NEWUSER, UidGidMap};

    /// Create a listed child user namespace owned by `INIT_USER_NS`, not yet active.
    fn make_child_user_ns() -> Arc<UserNamespace> {
        let nodes = tree::Nodes::new().unwrap();
        let u = try_arc(UserNamespace {
            uid_map: UidGidMap::default(),
            gid_map: UidGidMap::default(),
            level: 1,
            parent: Some(INIT_USER_NS.clone()),
            owner: 0,
            ns: NsCommon::new(inum::Inum::alloc().unwrap()),
        })
        .unwrap();
        tree::add(&NsRef::User(u.clone()), nodes);
        u
    }

    /// A network namespace held only by a socket (`NetRef`, Linux `net->ns.count`)
    /// must NOT count as active (`__ns_ref_active`), must NOT appear in `listns(2)`
    /// (`ns::tree::lookup`), and must NOT keep its owning `UserNamespace` active —
    /// yet it MUST remain alive (in `NET_NAMESPACE_LIST` with `lo` intact) until
    /// the last `NetRef` drops, and opening an nsfs/active handle (as `SIOCGSKNS`)
    /// must revive both the netns and its owning `UserNamespace`.
    #[test]
    fn socket_net_ref_does_not_keep_netns_or_owner_active() {
        net_ns_init();
        let user_ns = make_child_user_ns();
        let uid = user_ns.ns.ns_id;

        // Create child netns and install it in an active holder (simulating NsProxy).
        let active_holder =
            ActiveNsRef::from_ns_ref(NsRef::Net(NetNamespace::create(&user_ns).unwrap()));
        let NsRef::Net(sock_net) = active_holder.to_ns_ref() else {
            unreachable!("expected NsRef::Net");
        };
        let nid = sock_net.id;
        let passive = Arc::clone(sock_net.passive());

        // While the active holder (NsProxy) exists, both netns and owner are active & listed.
        assert!(sock_net.ns.is_active());
        assert!(user_ns.ns.is_active());
        assert!(tree::lookup(tree::Tree::Type(CLONE_NEWNET), nid).is_some());
        assert!(tree::lookup(tree::Tree::Type(CLONE_NEWUSER), uid).is_some());
        assert!(tree::lookup(tree::Tree::owned_by(&user_ns), nid).is_some());

        // Process exits (NsProxy drops) while a socket still holds `sock_net: NetRef`.
        drop(active_holder);

        // 1. Neither netns nor its owning child user_ns is active or listed in listns(2).
        assert!(
            !sock_net.ns.is_active(),
            "netns held only by socket must not be active"
        );
        assert!(
            !user_ns.ns.is_active(),
            "owning user_ns must not be kept active by a socket-only netns"
        );
        assert!(tree::lookup(tree::Tree::Type(CLONE_NEWNET), nid).is_none());
        assert!(tree::lookup(tree::Tree::Type(CLONE_NEWUSER), uid).is_none());
        assert!(tree::walk(tree::Tree::owned_by(&user_ns)).next().is_none());

        // 2. The netns is STILL alive (in NET_NAMESPACE_LIST, loopback intact, maybe_get succeeds).
        assert!(sock_net.loopback().is_some());
        assert!(all_net_ns().iter().any(|n| n.id == nid));
        assert!(passive.maybe_get().is_some());

        // 3. Reviving via an active nsfs handle (simulating SIOCGSKNS) re-activates BOTH
        //    the netns and its owning child user_ns.
        let revived = ActiveNsRef::from_ns_ref(NsRef::Net(sock_net.clone()));
        assert!(sock_net.ns.is_active());
        assert!(user_ns.ns.is_active());
        assert!(tree::lookup(tree::Tree::Type(CLONE_NEWNET), nid).is_some());
        assert!(tree::lookup(tree::Tree::Type(CLONE_NEWUSER), uid).is_some());

        // Dropping the nsfs handle makes both inactive again while socket still keeps netns alive.
        drop(revived);
        assert!(!sock_net.ns.is_active());
        assert!(!user_ns.ns.is_active());
        assert!(tree::lookup(tree::Tree::Type(CLONE_NEWNET), nid).is_none());
        assert!(tree::lookup(tree::Tree::Type(CLONE_NEWUSER), uid).is_none());
        assert!(sock_net.loopback().is_some());
        assert!(all_net_ns().iter().any(|n| n.id == nid));

        // 4. Finally dropping the socket's NetRef drops `net->ns.count` to 0
        //    and queues teardown via `put_net_last` onto `CLEANUP_LIST`.
        drop(sock_net);
        assert_eq!(passive.count.load(Ordering::Acquire), 0);
        assert!(passive.maybe_get().is_none());
        assert!(!all_net_ns().iter().any(|n| n.id == nid));
        assert!(tree::lookup(tree::Tree::Type(CLONE_NEWNET), nid).is_none());
        assert!(
            !CLEANUP_LIST.load(Ordering::Acquire).is_null(),
            "put_net_last must queue the unreferenced netns onto CLEANUP_LIST"
        );
    }

    #[test]
    fn dev_get_valid_name_validates_templates_and_duplicates() {
        net_ns_init();
        let user_ns = make_child_user_ns();
        let net = NetNamespace::create(&user_ns).unwrap();

        // Literal "lo" already exists in the new namespace.
        assert_eq!(
            net.dev_get_valid_name("lo"),
            Err(KernelError::AlreadyExists)
        );
        assert_eq!(net.dev_get_valid_name("eth0").as_deref(), Ok("eth0"));

        // Invalid literal names and malformed `%` specifiers.
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a:b",
            "a b",
            "0123456789abcdef",
            "eth%s",
            "eth%%",
            "eth%d%d",
            "eth%",
        ] {
            assert_eq!(
                net.dev_get_valid_name(bad),
                Err(KernelError::InvalidArgument),
                "expected EINVAL for {bad:?}"
            );
        }

        // `%d` picks lowest free unit and skips registered names.
        assert_eq!(net.dev_get_valid_name("veth%d").as_deref(), Ok("veth0"));
        {
            let r = crate::net::rtnl::lock();
            let d0 = crate::net::vdev::new_dummy(
                alloc::string::String::from("veth0"),
                [0x02, 0, 0, 0, 0, 1],
            )
            .unwrap();
            net.passive().register_device(&r, d0);
            assert_eq!(net.dev_get_valid_name("veth%d").as_deref(), Ok("veth1"));

            // Template (< IFNAMSIZ = 16) whose expansion reaches IFNAMSIZ fails
            // with EINVAL: 13-byte prefix + "%d" is 15 bytes (valid); 0..=99
            // expand to 14..=15 bytes, and 100 expands to 16 bytes -> EINVAL.
            assert_eq!(
                net.dev_get_valid_name("abcdefghijkl_%d").as_deref(),
                Ok("abcdefghijkl_0")
            );
            for i in 0..100u8 {
                let d = crate::net::vdev::new_dummy(
                    alloc::format!("abcdefghijkl_{i}"),
                    [0x02, 0, 0, 0, 0, i.wrapping_add(2)],
                )
                .unwrap();
                net.passive().register_device(&r, d);
            }
            assert_eq!(
                net.dev_get_valid_name("abcdefghijkl_%d"),
                Err(KernelError::InvalidArgument)
            );
        }
    }
}
