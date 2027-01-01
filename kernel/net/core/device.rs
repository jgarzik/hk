//! Network device abstraction (`NetDevice`, `NetDeviceOps`, and related types).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

use crate::sync::SpinRwLock;

use crate::net::core::dev_addr::{HwAddr, HwAddrs, RxMode};
use crate::net::core::skb::SkBuff;
use crate::net::inet::ifaddr::InDevice;
use crate::net::inet6::ifaddr::Inet6Dev;
use crate::task::workqueue::{SYSTEM_WQ, Work};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

/// Interface flags (matches Linux IFF_* flags)
pub mod flags {
    /// Interface is up
    pub const IFF_UP: u32 = 1 << 0;
    /// Broadcast address valid
    pub const IFF_BROADCAST: u32 = 1 << 1;
    /// Loopback interface
    pub const IFF_LOOPBACK: u32 = 1 << 3;
    /// Point-to-point link
    pub const IFF_POINTOPOINT: u32 = 1 << 4;
    /// Resources allocated
    pub const IFF_RUNNING: u32 = 1 << 6;
    /// No ARP protocol
    pub const IFF_NOARP: u32 = 1 << 7;
    /// Receive all packets
    pub const IFF_PROMISC: u32 = 1 << 8;
    /// Receive all multicast
    pub const IFF_ALLMULTI: u32 = 1 << 9;
    /// Supports multicast
    pub const IFF_MULTICAST: u32 = 1 << 12;
    /// Driver signals L1 up (reported, never stored)
    pub const IFF_LOWER_UP: u32 = 1 << 16;
    /// Driver signals dormant (reported, never stored)
    pub const IFF_DORMANT: u32 = 1 << 17;

    /// Flags userspace sets as they are (Linux __dev_change_flags);
    /// IFF_UP opens or closes the device, `GFLAGS` count as one user
    pub const CHANGEABLE: u32 = IFF_NOARP | IFF_MULTICAST;
    /// Flags the administrator shares with the kernel's own users (Linux
    /// dev->gflags)
    pub const GFLAGS: u32 = IFF_PROMISC | IFF_ALLMULTI;
}

/// RFC 2863 operational states (Linux IF_OPER_*)
mod operstate {
    pub const IF_OPER_UNKNOWN: u8 = 0;
    pub const IF_OPER_DOWN: u8 = 2;
    pub const IF_OPER_LOWERLAYERDOWN: u8 = 3;
    pub const IF_OPER_TESTING: u8 = 4;
    pub const IF_OPER_DORMANT: u8 = 5;
    pub const IF_OPER_UP: u8 = 6;
}

/// RFC 2863 link modes (Linux IF_LINK_MODE_*)
mod linkmode {
    pub const IF_LINK_MODE_DEFAULT: u8 = 0;
    pub const IF_LINK_MODE_DORMANT: u8 = 1;
    pub const IF_LINK_MODE_TESTING: u8 = 2;
}

/// GSO/GRO limits (Linux include/linux/netdevice.h): indexes of
/// `NetDevice::gso` and the bounds
pub mod gso {
    pub const GSO_MAX_SIZE_I: usize = 0;
    pub const GSO_MAX_SEGS_I: usize = 1;
    pub const GRO_MAX_SIZE_I: usize = 2;
    pub const GSO_IPV4_MAX_SIZE_I: usize = 3;
    pub const GRO_IPV4_MAX_SIZE_I: usize = 4;
    pub const N: usize = 5;
    pub const GSO_LEGACY_MAX_SIZE: u32 = 65536;
    pub const GSO_MAX_SEGS: u32 = 65535;
    pub const GSO_MAX_SIZE: u32 = 8 * GSO_MAX_SEGS;
    pub const GRO_LEGACY_MAX_SIZE: u32 = 65536;
    pub const GRO_MAX_SIZE: u32 = 8 * 65535;
    pub const TSO_LEGACY_MAX_SIZE: u32 = 65536;
    pub const TSO_MAX_SEGS: u32 = 65535;
}

/// A 6-byte address as the low bytes of a word
fn mac_word(m: &[u8; 6]) -> u64 {
    u64::from_le_bytes([m[0], m[1], m[2], m[3], m[4], m[5], 0, 0])
}

/// Where a device's address comes from (Linux NET_ADDR_*)
pub mod addr_assign {
    pub const PERM: u8 = 0;
    pub const RANDOM: u8 = 1;
    pub const SET: u8 = 3;
}

/// Link-layer types (Linux ARPHRD_*)
pub const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;
/// No link-layer header (L3 tunnel such as WireGuard; Linux `ARPHRD_NONE`).
pub const ARPHRD_NONE: u16 = 65534;

/// Registered receive handler on a port device (Linux `dev->rx_handler`).
#[derive(Clone, Copy)]
pub struct RxHandler {
    pub func: unsafe extern "C" fn(*mut core::ffi::c_void, *mut hk_abi::drv::HkSkb) -> u32,
    pub ctx: *mut core::ffi::c_void,
}

// SAFETY: module rx_handler stays valid until unregistered via `set_rx_handler(None)`.
unsafe impl Send for RxHandler {}
// SAFETY: rx_handler is invoked concurrently from softnet RX threads.
unsafe impl Sync for RxHandler {}

/// Network device operations implemented by drivers (Linux `net_device_ops`).
pub trait NetDeviceOps: Send + Sync {
    /// Transmit a packet, taking ownership of `skb` and counting it once sent
    /// (`NetDeviceStats::tx_sent`).
    fn xmit(&self, skb: Box<SkBuff>) -> Result<(), KernelError>;

    /// Initial MTU (default: 1500)
    fn mtu(&self) -> u32 {
        1500
    }

    /// Largest MTU the device supports (Linux max_mtu; 0 = no limit)
    fn max_mtu(&self) -> u32 {
        1500
    }

    /// What it can do (`features::*`)
    fn features(&self) -> u64 {
        0
    }

    /// Those of `features` that cannot be turned off (Linux: not in
    /// hw_features)
    fn fixed_features(&self) -> u64 {
        0
    }

    /// Open/start the interface (Linux ndo_open; called under RTNL with
    /// the device going up). Drivers report the current link state with
    /// `netif_carrier_on/off` from here.
    fn open(&self, _dev: &Arc<NetDevice>) -> Result<(), KernelError> {
        Ok(())
    }

    fn stop(&self, _dev: &Arc<NetDevice>) -> Result<(), KernelError> {
        Ok(())
    }

    /// May take address `mac`, the device up or not (Linux
    /// ndo_set_mac_address; `crate::net::core::dev::dev_set_mac_address` stores it)
    fn set_mac(&self, _mac: &[u8; 6]) -> Result<(), KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    /// Pretend the carrier is on or off (Linux ndo_change_carrier)
    fn change_carrier(&self, _dev: &Arc<NetDevice>, _on: bool) -> Result<(), KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    /// Filter received frames by `mode` from now on (Linux
    /// ndo_set_rx_mode; its sleepable form, ndo_set_rx_mode_async):
    /// called under RTNL with the device up, at each change and once it
    /// opened
    fn set_rx_mode(&self, _mode: &RxMode<'_>) {}

    /// The device can filter by a list of unicast addresses (Linux
    /// IFF_UNICAST_FLT); else it goes promiscuous for one
    fn unicast_filter(&self) -> bool {
        false
    }

    /// Virtual link kind name (e.g. `"dummy"`, `"veth"`), or `None` for
    /// non-deletable hardware/loopback devices (Linux `rtnl_link_ops.kind`).
    fn link_kind(&self) -> Option<&'static str> {
        None
    }

    /// Dynamic virtual link kind name for loadable `rtnl_link_ops` modules.
    fn link_kind_owned(&self) -> Option<String> {
        None
    }

    /// Optional `IFLA_INFO_DATA` attributes appended inside `IFLA_LINKINFO`.
    fn fill_link_info(&self, _out: &mut alloc::vec::Vec<u8>) {}

    /// Enslave `slave` to this master device (Linux `ndo_add_slave`, RTNL held).
    fn add_slave(&self, _dev: &Arc<NetDevice>, _slave: &Arc<NetDevice>) -> Result<(), KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    /// Release `slave` from this master device (Linux `ndo_del_slave`, RTNL held).
    fn del_slave(&self, _dev: &Arc<NetDevice>, _slave: &Arc<NetDevice>) -> Result<(), KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    /// Underlying/peer link index (Linux `ndo_get_iflink`), if distinct from
    /// this device's own `ifindex`.
    fn iflink(&self) -> Option<u32> {
        None
    }

    /// Detach and return any paired virtual peer (e.g. `veth`), called once
    /// during unregistration under RTNL.
    fn detach_peer(&self) -> Option<Arc<NetDevice>> {
        None
    }

    /// Ethtool driver/link/ring metadata (Linux `ethtool_ops`)
    fn ethtool_info(&self) -> crate::net::ethtool::EthtoolInfo {
        crate::net::ethtool::EthtoolInfo::default()
    }

    /// Change one of the things `ethtool_info` has in `set` (Linux
    /// ethtool_ops' set_link_ksettings, set_ringparam, set_channels),
    /// under RTNL
    fn ethtool_set(&self, _set: &crate::net::ethtool::set::EthtoolSet) -> Result<(), KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    /// Largest TSO frame this device takes (Linux `dev->tso_max_size`,
    /// `netif_set_tso_max_size`).
    fn tso_max_size(&self) -> u32 {
        gso::TSO_LEGACY_MAX_SIZE
    }

    /// Most TSO segments this device takes (Linux `dev->tso_max_segs`,
    /// `netif_set_tso_max_segs`).
    fn tso_max_segs(&self) -> u32 {
        gso::TSO_MAX_SEGS
    }
}

/// Network device statistics, per CPU (Linux pcpu_sw_netstats summed by
/// dev_get_stats): each counter a word of this CPU's part, added to
/// without a lock prefix, the parts summed on read
pub struct NetDeviceStats {
    mib: crate::net::mib::Mib<{ stat::N }>,
}

/// The counters of [`NetDeviceStats`] (rtnl_link_stats64 fields)
pub mod stat {
    pub const RX_PACKETS: usize = 0;
    pub const TX_PACKETS: usize = 1;
    pub const RX_BYTES: usize = 2;
    pub const TX_BYTES: usize = 3;
    pub const RX_ERRORS: usize = 4;
    pub const TX_ERRORS: usize = 5;
    pub const RX_DROPPED: usize = 6;
    pub const TX_DROPPED: usize = 7;
    pub const MULTICAST: usize = 8;
    pub const COLLISIONS: usize = 9;
    pub const RX_NOHANDLER: usize = 10;
    pub const N: usize = 11;
}

impl Default for NetDeviceStats {
    fn default() -> Self {
        Self {
            mib: crate::net::mib::Mib::new_nofail(),
        }
    }
}

impl NetDeviceStats {
    /// Counter `f` (a `stat::*`), every CPU's part summed
    pub fn get(&self, f: usize) -> u64 {
        self.mib.fold(f)
    }

    pub fn inc_rx_errors(&self) {
        self.mib.inc(stat::RX_ERRORS);
    }

    fn inc_tx_errors(&self) {
        self.mib.inc(stat::TX_ERRORS);
    }

    pub fn inc_rx_dropped(&self) {
        self.mib.inc(stat::RX_DROPPED);
    }

    pub fn inc_tx_dropped(&self) {
        self.mib.inc(stat::TX_DROPPED);
    }

    pub fn inc_multicast(&self) {
        self.mib.inc(stat::MULTICAST);
    }

    pub fn inc_rx_nohandler(&self) {
        self.mib.inc(stat::RX_NOHANDLER);
    }

    /// Count one received packet of `len` bytes
    pub fn rx_packet(&self, len: usize) {
        self.mib.upd_po(stat::RX_PACKETS, stat::RX_BYTES, len);
    }

    /// Count `packets` sent with `bytes` in all (Linux
    /// dev_sw_netstats_tx_add)
    pub fn tx_sent(&self, packets: u64, bytes: u64) {
        self.mib.add(stat::TX_PACKETS, packets);
        self.mib.add(stat::TX_BYTES, bytes);
    }
}

/// Longest transmit queue that can be asked for (Linux S16_MAX in
/// netif_change_tx_queue_len and ifla_policy): rings are sized by it
pub const TXQLEN_MAX: u32 = i16::MAX as u32;

/// Static link-layer description of a device (Linux net_device fields set
/// by ether_setup/loopback_setup)
pub struct LinkInfo {
    /// ARPHRD_* type
    pub dev_type: u16,
    /// Initial flags (IFF_BROADCAST|IFF_MULTICAST, IFF_LOOPBACK|IFF_NOARP)
    pub flags: u32,
    /// Hardware broadcast address
    pub broadcast: [u8; 6],
    /// Initial transmit queue length (`NetDevice::txqlen` holds the
    /// current one)
    pub txqlen: u32,
    /// Smallest MTU accepted
    pub min_mtu: u32,
}

impl LinkInfo {
    /// Ethernet (Linux ether_setup)
    pub const ETHER: LinkInfo = LinkInfo {
        dev_type: ARPHRD_ETHER,
        flags: flags::IFF_BROADCAST | flags::IFF_MULTICAST,
        broadcast: [0xff; 6],
        txqlen: 1000,
        min_mtu: 68,
    };
    /// Loopback (Linux loopback_setup)
    pub const LOOPBACK: LinkInfo = LinkInfo {
        dev_type: ARPHRD_LOOPBACK,
        flags: flags::IFF_LOOPBACK,
        broadcast: [0; 6],
        txqlen: 1000,
        min_mtu: 68,
    };
    /// Dummy (Linux dummy_setup)
    pub const DUMMY: LinkInfo = LinkInfo {
        dev_type: ARPHRD_ETHER,
        flags: flags::IFF_BROADCAST | flags::IFF_NOARP,
        broadcast: [0xff; 6],
        txqlen: 1000,
        min_mtu: 0,
    };
    /// L3 point-to-point tunnel with no MAC header (e.g. WireGuard).
    pub const NONE: LinkInfo = LinkInfo {
        dev_type: ARPHRD_NONE,
        flags: flags::IFF_POINTOPOINT | flags::IFF_NOARP,
        broadcast: [0; 6],
        txqlen: 1000,
        min_mtu: 68,
    };
}

/// Network device (Linux struct net_device)
///
/// Administrative state (`IFF_UP` and the changeable flags) lives in
/// `flags`; operational state (`IFF_RUNNING`, `IFF_LOWER_UP`, operstate)
/// is derived from it and the carrier on every read, like Linux
/// `dev_get_flags()`. Configuration changes (up/down, MTU, addresses) are
/// serialized by RTNL (`net::core::rtnl`); the fields are atomics or leaf
/// `SpinRwLock`s so the receive path reads them without RTNL.
pub struct NetDevice {
    /// Interface name (e.g., "eth0"); leaf `SpinRwLock`, written only under RTNL
    /// (`dev_change_name` / `dev_change_net_namespace`).
    name: SpinRwLock<Arc<str>>,

    /// Interface index, unique per network namespace (lo = 1); 0 until
    /// registered
    ifindex: AtomicU32,

    /// Link-layer description
    link: LinkInfo,

    /// Hardware address in the low 6 bytes (Linux dev->dev_addr): set
    /// under RTNL, read per frame
    mac: AtomicU64,
    /// Where it comes from (Linux dev->addr_assign_type, NET_ADDR_*)
    assign_type: AtomicU8,
    /// The hardware's own address (Linux dev->perm_addr): set at
    /// registration if the driver found one (`addr_assign::PERM`)
    perm_mac: spin::Once<[u8; 6]>,

    /// Maximum Transmission Unit
    mtu: AtomicU32,

    /// Administrative flags (IFF_UP, IFF_BROADCAST, ...); never contains
    /// IFF_RUNNING / IFF_LOWER_UP (derived)
    flags: AtomicU32,

    /// Device operations (provided by driver): None once the device is
    /// unregistered (Linux reg_state past NETREG_REGISTERED). Leaf
    /// `SpinRwLock`, thread context only; written only under RTNL
    /// (`detach_ops`). Read-held across a driver's `xmit`, so detaching
    /// waits for transmits in flight (Linux synchronize_net after
    /// dev_deactivate): after it no driver callback runs.
    ops: SpinRwLock<Option<Arc<dyn NetDeviceOps>>>,

    /// Virtual link kind (e.g. `"dummy"`, `"veth"`, `"bridge"`), retained past
    /// `detach_ops` so `RTM_DELLINK` still reports `IFLA_INFO_KIND`.
    link_kind: Option<Arc<str>>,

    /// Master device this port is enslaved to (e.g. bridge); leaf `SpinRwLock`,
    /// written under RTNL.
    master: SpinRwLock<Option<Weak<NetDevice>>>,

    /// Optional port receive handler (e.g. bridge RX); leaf `SpinRwLock`,
    /// written under RTNL, read on RX path.
    rx_handler: SpinRwLock<Option<RxHandler>>,

    /// Largest MTU the driver supports (Linux max_mtu; 0 = no limit)
    max_mtu: u32,

    /// What it can do and may be asked to (`features::*`)
    pub features: crate::net::core::features::DevFeatures,

    /// Device statistics
    pub stats: NetDeviceStats,

    /// IPv4 state and addresses (Linux ip_ptr, an in_device): read under
    /// RCU, changed under RTNL
    ip_ptr: InDevice,

    /// IPv6 state and addresses (Linux ip6_ptr, an inet6_dev): read under
    /// RCU, changed under RTNL
    ip6_ptr: Inet6Dev,

    /// Network namespace the device lives in (weak: the namespace owns
    /// its devices). Thread context only; read on every received packet.
    net: SpinRwLock<Weak<crate::net::NetNamespace>>,

    /// Physical link state (Linux carrier)
    carrier: AtomicBool,
    /// Itself, set when it is registered: `link_watch` queues it by
    /// reference
    this: spin::Once<Weak<NetDevice>>,
    /// A carrier change waits to be handled (Linux
    /// __LINK_STATE_LINKWATCH_PENDING)
    pub linkwatch_pending: AtomicBool,
    /// On the queue of carrier changes (Linux link_watch_list;
    /// `net::core::link_watch`)
    pub link_watch_list: crate::util::list::Link,
    /// Transmit was activated with the carrier on (Linux: the queue's
    /// qdisc is not noop); written under RTNL
    tx_active: AtomicBool,
    /// Runs `crate::net::core::dev::dev_restart`, for a driver that asked for it
    /// (`schedule_restart`); made before the registration
    restart_work: spin::Once<Arc<crate::sync::IrqSpinlock<Work>>>,

    /// RFC 2863 operational state (Linux dev->operstate); updated by
    /// `rfc2863_policy` and `set_operstate`.
    operstate: AtomicU8,

    /// RFC 2863 link mode (Linux dev->link_mode: DEFAULT / DORMANT / TESTING)
    link_mode: AtomicU8,

    /// Open (Linux __LINK_STATE_START / netif_running): set before the
    /// driver's open runs and cleared before its stop, so a NAPI poll
    /// racing with either sees whether it may re-enable interrupts
    running: AtomicBool,

    /// Number of carrier transitions (IFLA_CARRIER_CHANGES)
    carrier_changes: AtomicU32,

    /// Device group (IFLA_GROUP; Linux dev->group): set under RTNL,
    /// read without it
    group: AtomicU32,

    /// Transmit queue length (IFLA_TXQLEN; Linux tx_queue_len): set
    /// under RTNL, read without it
    txqlen: AtomicU32,

    /// Hardware broadcast address in the low 6 bytes (IFLA_BROADCAST;
    /// Linux dev->broadcast): set under RTNL, read per received frame
    broadcast: AtomicU64,

    /// Alias (IFLA_IFALIAS; Linux dev->ifalias, RCU): replaced whole
    /// under RTNL, a leaf lock for readers; empty when unset
    ifalias: SpinRwLock<Option<Arc<str>>>,

    /// GSO/GRO limits (Linux gso_max_size, gso_max_segs,
    /// gro_max_size, gso_ipv4_max_size, gro_ipv4_max_size): set under
    /// RTNL, read without it
    gso: [AtomicU32; gso::N],
    /// Driver TSO limits captured at setup (Linux `tso_max_size`, `tso_max_segs`)
    tso_max_size: u32,
    tso_max_segs: u32,

    /// Promiscuity and allmulti users: AF_PACKET memberships and the
    /// administrator's flag (Linux dev->promiscuity / allmulti); changed
    /// under RTNL. IFF_PROMISC and IFF_ALLMULTI in `flags` say whether
    /// there are any
    promiscuity: AtomicU32,
    allmulti: AtomicU32,
    /// The addresses it takes frames for besides its own (Linux
    /// dev->uc, dev->mc); changed under RTNL
    hw_addrs: crate::sync::Mutex<HwAddrs>,
    /// The administrator's IFF_PROMISC and IFF_ALLMULTI, the ones
    /// reported to userspace (Linux dev->gflags); changed under RTNL
    gflags: AtomicU32,

    /// The hardware device it belongs to, set by the driver before
    /// registration (Linux SET_NETDEV_DEV)
    pub parent: spin::Once<Arc<crate::base::Device>>,
    /// Its sysfs device (net/sysfs.rs)
    pub kdev: spin::Once<Arc<crate::base::Device>>,
    /// On its namespace's device list (Linux dev_list, an RCU list)
    dev_list: crate::util::list::Link,
    /// Its ARP entries (Linux dev->neighbours[NEIGH_ARP_TABLE]), under
    /// the ARP table's lock
    pub neighbours: crate::net::core::neigh::DevNeighbours,
    /// Its NDP entries (Linux dev->neighbours[NEIGH_ND_TABLE]), under
    /// the ND table's lock
    pub neighbours6: crate::net::core::neigh::DevNeighbours,
    /// On the unregistration todo list (Linux todo_list; `net::core::dev`)
    todo_list: crate::util::list::Link,
}

crate::adapter!(pub DevList, NetDevice, dev_list);
crate::adapter!(pub TodoList, NetDevice, todo_list);
crate::adapter!(pub LinkWatchList, NetDevice, link_watch_list);

impl NetDevice {
    /// Allocate and initialize a device named `name` directly inside an `Arc`
    /// via `try_arc_with`, avoiding placing the ~2 KiB `NetDevice` struct on
    /// the caller's stack (see `NetNamespace::dev_get_valid_name`).
    pub fn try_new_arc(
        name: String,
        mac: [u8; 6],
        link: LinkInfo,
        ops: Arc<dyn NetDeviceOps>,
    ) -> Result<Arc<Self>, KernelError> {
        crate::util::kalloc::try_arc_with(|| Self::init(name, mac, link, ops))
    }

    /// Infallible variant of [`Self::try_new_arc`] for boot-time driver init.
    pub fn new_arc_nofail(
        name: String,
        mac: [u8; 6],
        link: LinkInfo,
        ops: Arc<dyn NetDeviceOps>,
    ) -> Arc<Self> {
        crate::util::kalloc::arc_nofail_with(|| Self::init(name, mac, link, ops))
    }

    /// Create a device named `name` (test-only by-value constructor).
    #[cfg(test)]
    pub fn new(name: String, mac: [u8; 6], link: LinkInfo, ops: Arc<dyn NetDeviceOps>) -> Self {
        Self::init(name, mac, link, ops)
    }

    #[inline(always)]
    fn init(name: String, mac: [u8; 6], link: LinkInfo, ops: Arc<dyn NetDeviceOps>) -> Self {
        let mtu = ops.mtu();
        let max_mtu = ops.max_mtu();
        let tso_max_size = ops.tso_max_size();
        let tso_max_segs = ops.tso_max_segs();
        let features =
            crate::net::core::features::DevFeatures::new(ops.features(), ops.fixed_features());
        let link_kind = ops
            .link_kind()
            .map(Arc::<str>::from)
            .or_else(|| ops.link_kind_owned().map(|s| Arc::<str>::from(s.as_str())));
        let flags = link.flags;
        let (txqlen, bcast) = (link.txqlen, mac_word(&link.broadcast));
        Self {
            name: SpinRwLock::new(Arc::from(name.as_str())),
            ifindex: AtomicU32::new(0),
            link,
            mac: AtomicU64::new(mac_word(&mac)),
            assign_type: AtomicU8::new(addr_assign::PERM),
            perm_mac: spin::Once::new(),
            mtu: AtomicU32::new(mtu),
            flags: AtomicU32::new(flags),
            ops: SpinRwLock::new(Some(ops)),
            link_kind,
            master: SpinRwLock::new(None),
            rx_handler: SpinRwLock::new(None),
            max_mtu,
            features,
            stats: NetDeviceStats::default(),
            ip_ptr: InDevice::default(),
            ip6_ptr: Inet6Dev::default(),
            net: SpinRwLock::new(Weak::new()),
            carrier: AtomicBool::new(true),
            this: spin::Once::new(),
            linkwatch_pending: AtomicBool::new(false),
            link_watch_list: crate::util::list::Link::new(),
            tx_active: AtomicBool::new(false),
            restart_work: spin::Once::new(),
            operstate: AtomicU8::new(operstate::IF_OPER_UNKNOWN),
            link_mode: AtomicU8::new(linkmode::IF_LINK_MODE_DEFAULT),
            running: AtomicBool::new(false),
            carrier_changes: AtomicU32::new(0),
            group: AtomicU32::new(0),
            txqlen: AtomicU32::new(txqlen),
            broadcast: AtomicU64::new(bcast),
            ifalias: SpinRwLock::new(None),
            gso: [
                AtomicU32::new(gso::GSO_LEGACY_MAX_SIZE),
                AtomicU32::new(gso::GSO_MAX_SEGS),
                AtomicU32::new(gso::GRO_LEGACY_MAX_SIZE),
                AtomicU32::new(gso::GSO_LEGACY_MAX_SIZE),
                AtomicU32::new(gso::GRO_LEGACY_MAX_SIZE),
            ],
            tso_max_size,
            tso_max_segs,
            promiscuity: AtomicU32::new(0),
            allmulti: AtomicU32::new(0),
            hw_addrs: crate::sync::Mutex::new(HwAddrs::default()),
            gflags: AtomicU32::new(0),
            parent: spin::Once::new(),
            kdev: spin::Once::new(),
            dev_list: crate::util::list::Link::new(),
            neighbours: crate::net::core::neigh::dev_neighbours(),
            neighbours6: crate::net::core::neigh::dev_neighbours(),
            todo_list: crate::util::list::Link::new(),
        }
    }

    /// Network namespace of this device
    pub fn net(&self) -> Option<Arc<crate::net::NetNamespace>> {
        self.net.read().upgrade()
    }

    /// The device lives in `net` (Linux net_eq(dev_net(dev), net)),
    /// without taking a reference
    pub fn net_is(&self, net: &crate::net::NetNamespace) -> bool {
        core::ptr::eq(self.net.read().as_ptr(), net)
    }

    /// Move the device into `net` with index `ifindex` (registration)
    pub fn set_net(&self, net: &Arc<crate::net::NetNamespace>, ifindex: u32) {
        let old = core::mem::replace(&mut *self.net.write(), Arc::downgrade(net));
        drop(old);
        self.ifindex.store(ifindex, Ordering::Release);
    }

    /// Interface index (0 = not registered)
    pub fn ifindex(&self) -> u32 {
        self.ifindex.load(Ordering::Acquire)
    }

    /// Virtual link kind (Linux `rtnl_link_ops.kind`), if any
    pub fn link_kind(&self) -> Option<&str> {
        self.link_kind.as_deref()
    }

    /// Optional `IFLA_INFO_DATA` bytes from the driver's ops.
    pub fn fill_link_info(&self, out: &mut alloc::vec::Vec<u8>) {
        if let Some(ops) = self.ops() {
            ops.fill_link_info(out);
        }
    }

    /// Master device this port is enslaved to, if any.
    pub fn master(&self) -> Option<Arc<NetDevice>> {
        self.master.read().as_ref().and_then(Weak::upgrade)
    }

    /// Master device ifindex (0 if not enslaved).
    pub fn master_ifindex(&self) -> u32 {
        self.master().map_or(0, |m| m.ifindex())
    }

    /// Record or clear this device's master (RTNL held).
    pub fn set_master(
        &self,
        _rtnl: &crate::net::core::rtnl::RtnlGuard,
        master: Option<&Arc<NetDevice>>,
    ) {
        let old = core::mem::replace(&mut *self.master.write(), master.map(Arc::downgrade));
        drop(old);
    }

    /// Enslave `slave` to `self` via `NetDeviceOps::add_slave` (RTNL held).
    pub fn add_slave(
        self: &Arc<Self>,
        _rtnl: &crate::net::core::rtnl::RtnlGuard,
        slave: &Arc<NetDevice>,
    ) -> Result<(), KernelError> {
        self.ops()
            .ok_or(KernelError::NoDevice)?
            .add_slave(self, slave)
    }

    /// Release `slave` from `self` via `NetDeviceOps::del_slave` (RTNL held).
    pub fn del_slave(
        self: &Arc<Self>,
        _rtnl: &crate::net::core::rtnl::RtnlGuard,
        slave: &Arc<NetDevice>,
    ) -> Result<(), KernelError> {
        self.ops()
            .ok_or(KernelError::NoDevice)?
            .del_slave(self, slave)
    }

    /// Current port receive handler, if registered.
    pub fn rx_handler(&self) -> Option<RxHandler> {
        *self.rx_handler.read()
    }

    /// Register or clear this device's port receive handler (Linux
    /// `netdev_rx_handler_register` / `netdev_rx_handler_unregister`).
    pub fn set_rx_handler(&self, handler: Option<RxHandler>) -> Result<(), KernelError> {
        let mut g = self.rx_handler.write();
        if handler.is_some() && g.is_some() {
            return Err(KernelError::Busy);
        }
        *g = handler;
        Ok(())
    }

    /// Linked interface index (Linux `dev_get_iflink`): peer's ifindex for
    /// `veth`, otherwise this device's own `ifindex`.
    pub fn iflink(&self) -> u32 {
        self.ops()
            .and_then(|o| o.iflink())
            .filter(|&idx| idx != 0)
            .unwrap_or_else(|| self.ifindex())
    }

    /// Set initial carrier state to off before registration without bumping
    /// `carrier_changes` or emitting notifications.
    pub fn init_carrier_off(&self) {
        self.carrier.store(false, Ordering::Release);
        self.operstate
            .store(operstate::IF_OPER_DOWN, Ordering::Release);
    }

    /// Reconcile initial RFC 2863 operational state at registration
    /// (Linux `linkwatch_init_dev`).
    pub fn linkwatch_init(&self) {
        if !self.carrier_ok() {
            self.update_operstate();
        }
    }

    /// Registered from now on: its carrier changes have effects
    pub(crate) fn set_registered(&self, this: &Arc<Self>) {
        self.this.call_once(|| Arc::downgrade(this));
        if self.addr_assign_type() == addr_assign::PERM {
            self.perm_mac.call_once(|| self.mac());
        }
    }

    /// Transmit is active (see `tx_active`)
    pub fn tx_active(&self) -> bool {
        self.tx_active.load(Ordering::Acquire)
    }

    pub(crate) fn set_tx_active(&self, on: bool) {
        self.tx_active.store(on, Ordering::Release);
    }

    /// Detach any virtual peer link before unregistering (RTNL held).
    pub(crate) fn detach_peer(&self) -> Option<Arc<NetDevice>> {
        self.ops().and_then(|o| o.detach_peer())
    }

    /// Link came up (Linux netif_carrier_on); any context
    pub fn netif_carrier_on(&self) {
        if !self.carrier.swap(true, Ordering::AcqRel) || self.this.get().is_none() {
            self.carrier_changed();
        }
    }

    /// Link went down (Linux netif_carrier_off); any context
    pub fn netif_carrier_off(&self) {
        if self.carrier.swap(false, Ordering::AcqRel) {
            self.carrier_changed();
        }
    }

    /// A registered device's change is counted and handled under RTNL
    /// (`link_watch`); before that only its first state is being set
    fn carrier_changed(&self) {
        let Some(this) = self.this.get() else {
            self.update_operstate();
            return;
        };
        self.carrier_changes.fetch_add(1, Ordering::Relaxed);
        if let Some(this) = this.upgrade() {
            crate::net::core::link_watch::fire_event(&this);
        }
    }

    /// Compute default RFC 2863 operstate from carrier and lower link
    /// (Linux `default_operstate`).
    fn default_operstate(&self) -> u8 {
        if !self.carrier_ok() {
            let iflink = self.iflink();
            if iflink != self.ifindex()
                && let Some(net) = self.net()
                && let Some(peer) = net.dev_get_by_index(iflink)
                && !peer.carrier_ok()
            {
                return operstate::IF_OPER_LOWERLAYERDOWN;
            }
            return operstate::IF_OPER_DOWN;
        }
        operstate::IF_OPER_UP
    }

    /// Apply RFC 2863 policy combining carrier and `link_mode`
    /// (Linux `rfc2863_policy`).
    pub fn rfc2863_policy(&self, _rtnl: &crate::net::core::rtnl::RtnlGuard) {
        self.update_operstate();
    }

    /// `rfc2863_policy`, with RTNL held or before anybody can find the
    /// device
    fn update_operstate(&self) {
        let mut op = self.default_operstate();
        if op == self.operstate.load(Ordering::Acquire) {
            return;
        }
        match self.link_mode.load(Ordering::Acquire) {
            linkmode::IF_LINK_MODE_TESTING if op == operstate::IF_OPER_UP => {
                op = operstate::IF_OPER_TESTING;
            }
            linkmode::IF_LINK_MODE_DORMANT if op == operstate::IF_OPER_UP => {
                op = operstate::IF_OPER_DORMANT;
            }
            _ => {}
        }
        self.operstate.store(op, Ordering::Release);
    }

    /// Userspace RFC 2863 operstate transition (Linux `set_operstate`).
    /// Returns `true` if `dev->operstate` changed.
    pub fn set_operstate(&self, _rtnl: &crate::net::core::rtnl::RtnlGuard, transition: u8) -> bool {
        let cur = self.operstate.load(Ordering::Acquire);
        let oper_up = cur == operstate::IF_OPER_UP || cur == operstate::IF_OPER_UNKNOWN;
        let next = match transition {
            operstate::IF_OPER_UP
                if matches!(
                    cur,
                    operstate::IF_OPER_DORMANT
                        | operstate::IF_OPER_TESTING
                        | operstate::IF_OPER_UNKNOWN
                ) =>
            {
                operstate::IF_OPER_UP
            }
            operstate::IF_OPER_TESTING | operstate::IF_OPER_DORMANT if oper_up => transition,
            _ => cur,
        };
        if next != cur {
            self.operstate.store(next, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Current RFC 2863 link mode (`IF_LINK_MODE_*`)
    pub fn link_mode(&self) -> u8 {
        self.link_mode.load(Ordering::Acquire)
    }

    /// Store RFC 2863 link mode (RTNL held); returns `true` if it changed.
    pub fn set_link_mode(&self, mode: u8) -> bool {
        self.link_mode.swap(mode, Ordering::AcqRel) != mode
    }

    pub fn carrier_ok(&self) -> bool {
        self.carrier.load(Ordering::Acquire)
    }

    pub fn carrier_changes(&self) -> u32 {
        self.carrier_changes.load(Ordering::Relaxed)
    }

    /// Device group (IFLA_GROUP)
    pub fn group(&self) -> u32 {
        self.group.load(Ordering::Relaxed)
    }

    /// Set the group (Linux netif_set_group; RTNL held)
    pub fn set_group(&self, _rtnl: &crate::net::core::rtnl::RtnlGuard, g: u32) {
        self.group.store(g, Ordering::Relaxed);
    }

    /// Transmit queue length (reported only; there is no qdisc)
    pub fn txqlen(&self) -> u32 {
        self.txqlen.load(Ordering::Relaxed)
    }

    pub(crate) fn store_txqlen(&self, q: u32) {
        self.txqlen.store(q, Ordering::Relaxed);
    }

    pub fn broadcast(&self) -> [u8; 6] {
        let b = self.broadcast.load(Ordering::Relaxed).to_le_bytes();
        [b[0], b[1], b[2], b[3], b[4], b[5]]
    }

    /// Set the broadcast address (RTNL held)
    pub(crate) fn store_broadcast(&self, b: &[u8; 6]) {
        self.broadcast.store(mac_word(b), Ordering::Relaxed);
    }

    pub fn ifalias(&self) -> Option<Arc<str>> {
        self.ifalias.read().clone()
    }

    /// Replace the alias (RTNL held); the old one is dropped after the
    /// unlock
    pub(crate) fn swap_ifalias(&self, a: Option<Arc<str>>) -> Option<Arc<str>> {
        core::mem::replace(&mut *self.ifalias.write(), a)
    }

    /// What the device does (Linux dev->features; `features::*`)
    pub fn features(&self) -> u64 {
        self.features.active()
    }

    /// A GSO skb is within what the administrator lets the device have
    /// (Linux gso_within_dev_limits)
    pub fn gso_fits(&self, skb: &SkBuff) -> bool {
        u32::from(skb.gso.segs) <= self.gso(gso::GSO_MAX_SEGS_I)
            && skb.len() < self.gso(gso::GSO_IPV4_MAX_SIZE_I) as usize
    }

    /// GSO/GRO limit `i` (`gso::*` index)
    pub fn gso(&self, i: usize) -> u32 {
        self.gso[i].load(Ordering::Relaxed)
    }

    pub(crate) fn store_gso(&self, i: usize, v: u32) {
        self.gso[i].store(v, Ordering::Relaxed);
    }

    /// Largest TSO frame and segments the device takes (Linux
    /// `tso_max_size`, `tso_max_segs`).
    pub fn tso_max(&self) -> (u32, u32) {
        (self.tso_max_size, self.tso_max_segs)
    }

    pub fn name(&self) -> Arc<str> {
        self.name.read().clone()
    }

    /// Compare interface name without cloning
    pub fn name_eq(&self, other: &str) -> bool {
        &**self.name.read() == other
    }

    /// Update interface name (RTNL held; drops old name outside lock)
    pub(crate) fn set_name(&self, _rtnl: &crate::net::core::rtnl::RtnlGuard, new: &str) {
        let new_arc: Arc<str> = Arc::from(new);
        let old = core::mem::replace(&mut *self.name.write(), new_arc);
        drop(old);
    }

    pub fn ethtool_info(&self) -> crate::net::ethtool::EthtoolInfo {
        self.ops().map(|ops| ops.ethtool_info()).unwrap_or_default()
    }

    pub fn ethtool_set(
        &self,
        _rtnl: &crate::net::core::rtnl::RtnlGuard,
        set: &crate::net::ethtool::set::EthtoolSet,
    ) -> Result<(), KernelError> {
        self.ops().ok_or(KernelError::NoDevice)?.ethtool_set(set)
    }

    pub fn mac(&self) -> [u8; 6] {
        let b = self.mac.load(Ordering::Relaxed).to_le_bytes();
        [b[0], b[1], b[2], b[3], b[4], b[5]]
    }

    /// Set the address, its origin `assign` (RTNL held)
    pub(crate) fn store_mac(&self, m: &[u8; 6], assign: u8) {
        self.mac.store(mac_word(m), Ordering::Relaxed);
        self.assign_type.store(assign, Ordering::Relaxed);
    }

    /// The driver's answer to taking address `m` (RTNL held)
    pub(crate) fn try_mac(&self, m: &[u8; 6]) -> Result<(), KernelError> {
        self.ops().ok_or(KernelError::NoDevice)?.set_mac(m)
    }

    /// Linux netif_change_carrier (RTNL held)
    pub(crate) fn change_carrier(self: &Arc<Self>, on: bool) -> Result<(), KernelError> {
        let ops = self.ops().ok_or(KernelError::NoDevice)?;
        ops.change_carrier(self, on)
    }

    /// The address's origin (`addr_assign`)
    pub fn addr_assign_type(&self) -> u8 {
        self.assign_type.load(Ordering::Relaxed)
    }

    /// The hardware's own address (Linux dev->perm_addr); zeroes if it
    /// has none
    pub fn perm_mac(&self) -> [u8; 6] {
        self.perm_mac.get().copied().unwrap_or_default()
    }

    pub fn link(&self) -> &LinkInfo {
        &self.link
    }

    pub fn mtu(&self) -> u32 {
        self.mtu.load(Ordering::Acquire)
    }

    /// MTU bounds (min, max; max 0 = unlimited)
    pub fn mtu_range(&self) -> (u32, u32) {
        (self.link.min_mtu, self.max_mtu)
    }

    /// Store a validated MTU (RTNL held; see `crate::net::core::dev::dev_set_mtu`)
    pub(crate) fn store_mtu(&self, mtu: u32) {
        self.mtu.store(mtu, Ordering::Release);
    }

    /// The device's flags as stored (Linux dev->flags: no derived bits;
    /// IFF_PROMISC and IFF_ALLMULTI whoever asked for them)
    pub fn admin_flags(&self) -> u32 {
        self.flags.load(Ordering::Acquire)
    }

    /// The administrator's IFF_PROMISC and IFF_ALLMULTI
    pub fn gflags(&self) -> u32 {
        self.gflags.load(Ordering::Acquire)
    }

    /// Store changeable flags (RTNL held)
    pub(crate) fn set_flags(&self, new: u32) {
        let keep = !flags::CHANGEABLE;
        let cur = self.admin_flags();
        self.flags
            .store((cur & keep) | (new & flags::CHANGEABLE), Ordering::Release);
    }

    /// Flags as reported to userspace (Linux dev_get_flags): the
    /// device's, with the administrator's IFF_PROMISC and IFF_ALLMULTI,
    /// plus IFF_RUNNING (operationally up) and IFF_LOWER_UP (carrier)
    /// while the device is up
    pub fn get_flags(&self) -> u32 {
        let own = !(flags::GFLAGS | flags::IFF_RUNNING | flags::IFF_LOWER_UP | flags::IFF_DORMANT);
        let mut f = (self.admin_flags() & own) | self.gflags();
        if f & flags::IFF_UP != 0 {
            let op = self.operstate();
            if op == operstate::IF_OPER_UP || op == operstate::IF_OPER_UNKNOWN {
                f |= flags::IFF_RUNNING;
            }
            if self.carrier_ok() {
                f |= flags::IFF_LOWER_UP;
            }
        }
        f
    }

    /// RFC 2863 operational state as reported to userspace (Linux
    /// `netif_running(dev) ? dev->operstate : IF_OPER_DOWN`)
    pub fn operstate(&self) -> u8 {
        if !self.is_up() {
            operstate::IF_OPER_DOWN
        } else {
            self.operstate.load(Ordering::Acquire)
        }
    }

    pub fn is_up(&self) -> bool {
        self.admin_flags() & flags::IFF_UP != 0
    }

    pub fn is_loopback(&self) -> bool {
        self.admin_flags() & flags::IFF_LOOPBACK != 0
    }

    /// The device is open (Linux netif_running): drivers re-enable
    /// interrupts after a poll only while it is
    pub fn netif_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Open the device (RTNL held; see `crate::net::core::dev::dev_change_flags`). Like
    /// Linux __dev_open, running is set before the driver's open, so a
    /// poll scheduled by an interrupt it enables re-enables them.
    pub(crate) fn open(self: &Arc<Self>) -> Result<(), KernelError> {
        let ops = self.ops().ok_or(KernelError::NoDevice)?;
        self.running.store(true, Ordering::SeqCst);
        if let Err(e) = ops.open(self) {
            self.running.store(false, Ordering::SeqCst);
            return Err(e);
        }
        self.flags.fetch_or(flags::IFF_UP, Ordering::AcqRel);
        self.set_rx_mode();
        // Linux dev_activate
        self.set_tx_active(self.carrier_ok());
        Ok(())
    }

    /// Close the device (RTNL held; Linux __dev_close: running is
    /// cleared before the driver's stop, which disables NAPI)
    pub(crate) fn close(self: &Arc<Self>) {
        self.flags.fetch_and(!flags::IFF_UP, Ordering::AcqRel);
        self.running.store(false, Ordering::SeqCst);
        // Linux dev_deactivate_many
        self.set_tx_active(false);
        if let Some(ops) = self.ops() {
            let _ = ops.stop(self);
        }
    }

    /// Stop the driver and open it again, the device staying up (RTNL
    /// held; see `crate::net::core::dev::dev_restart`). If it does not open, the device is
    /// down.
    pub(crate) fn restart(self: &Arc<Self>) -> Result<(), KernelError> {
        let ops = self.ops().ok_or(KernelError::NoDevice)?;
        self.running.store(false, Ordering::SeqCst);
        let _ = ops.stop(self);
        self.running.store(true, Ordering::SeqCst);
        if let Err(e) = ops.open(self) {
            self.flags.fetch_and(!flags::IFF_UP, Ordering::AcqRel);
            self.running.store(false, Ordering::SeqCst);
            self.set_tx_active(false);
            return Err(e);
        }
        self.set_rx_mode();
        Ok(())
    }

    /// Have the work that restarts a device ready, so that asking for it
    /// allocates nothing (Linux INIT_WORK of a driver's reset_task)
    pub(crate) fn init_restart(dev: &Arc<Self>) -> Result<(), KernelError> {
        let weak = Arc::downgrade(dev);
        // No reference to the device while RTNL is waited for: its
        // unregistration waits for them
        let work = Work::try_new(move || {
            let r = crate::net::core::rtnl::lock();
            if let Some(dev) = weak.upgrade() {
                crate::net::core::dev::dev_restart(&r, &dev);
            }
        })?;
        let work = try_arc(crate::sync::IrqSpinlock::new(work))?;
        dev.restart_work.call_once(|| work);
        Ok(())
    }

    /// Restart the device soon, from a work item (Linux
    /// schedule_work(&adapter->reset_task)); any thread context
    pub fn schedule_restart(&self) {
        if let Some(w) = self.restart_work.get() {
            SYSTEM_WQ.queue_work(Arc::clone(w));
        }
    }

    /// The driver's operations while registered (cloned out: callers
    /// under RTNL may sleep in them)
    fn ops(&self) -> Option<Arc<dyn NetDeviceOps>> {
        self.ops.read().clone()
    }

    /// Unregistered (Linux dev->reg_state past NETREG_REGISTERED): no
    /// driver callback runs any more
    pub fn is_gone(&self) -> bool {
        self.ops.read().is_none()
    }

    /// Detach the driver (RTNL held; `crate::net::core::dev::unregister_netdevice`): waits
    /// for a transmit in flight; no driver callback runs after it
    pub(crate) fn detach_ops(&self, _rtnl: &crate::net::core::rtnl::RtnlGuard) {
        let ops = self.ops.write().take();
        // The driver's last reference may go with it: after the unlock
        drop(ops);
    }

    /// Add or remove a promiscuity user (Linux __dev_set_promiscuity
    /// without its announcement, see `crate::net::core::dev::dev_set_promiscuity`; RTNL
    /// held): the driver is told on the first and last one
    pub(crate) fn set_promiscuity(&self, _rtnl: &crate::net::core::rtnl::RtnlGuard, inc: i32) {
        if self.promisc_users(inc) {
            self.set_rx_mode();
        }
    }

    /// Count a promiscuity user; true if the mode changed
    fn promisc_users(&self, inc: i32) -> bool {
        let changed = self.count_users(&self.promiscuity, flags::IFF_PROMISC, inc);
        if changed {
            let on = self.admin_flags() & flags::IFF_PROMISC != 0;
            crate::printkln!(
                "{}: {} promiscuous mode",
                self.name(),
                if on { "entered" } else { "left" }
            );
        }
        changed
    }

    /// Add or remove an allmulti user (Linux netif_set_allmulti, RTNL
    /// held)
    pub(crate) fn set_allmulti(&self, _rtnl: &crate::net::core::rtnl::RtnlGuard, inc: i32) {
        if self.count_users(&self.allmulti, flags::IFF_ALLMULTI, inc) {
            self.set_rx_mode();
        }
    }

    /// Take frames for the unicast address `a` too, or with `add` unset
    /// no longer for this user (Linux dev_uc_add, dev_uc_del; RTNL held)
    pub(crate) fn uc_change(
        &self,
        _rtnl: &crate::net::core::rtnl::RtnlGuard,
        a: HwAddr,
        add: bool,
    ) -> Result<(), KernelError> {
        {
            let mut l = self.hw_addrs.lock();
            if add { l.uc.add(a) } else { l.uc.del(a) }?;
        }
        self.set_rx_mode();
        Ok(())
    }

    /// The same for the multicast group `a` (Linux dev_mc_add,
    /// dev_mc_del)
    pub(crate) fn mc_change(
        &self,
        _rtnl: &crate::net::core::rtnl::RtnlGuard,
        a: HwAddr,
        add: bool,
    ) -> Result<(), KernelError> {
        {
            let mut l = self.hw_addrs.lock();
            if add { l.mc.add(a) } else { l.mc.del(a) }?;
        }
        self.set_rx_mode();
        Ok(())
    }

    /// Tell the driver which frames to pass on (Linux __dev_set_rx_mode;
    /// RTNL held): nothing while the device is down, opening it comes
    /// here again
    fn set_rx_mode(&self) {
        if !self.is_up() {
            return;
        }
        let Some(ops) = self.ops() else {
            return;
        };
        let mut l = self.hw_addrs.lock();
        // Linux netif_uc_promisc_update
        let want = !ops.unicast_filter() && !l.uc.addrs().is_empty();
        if want != l.uc_promisc {
            l.uc_promisc = want;
            self.promisc_users(if want { 1 } else { -1 });
        }
        let fl = self.admin_flags();
        ops.set_rx_mode(&RxMode {
            promisc: fl & flags::IFF_PROMISC != 0,
            allmulti: fl & flags::IFF_ALLMULTI != 0,
            uc: l.uc.addrs(),
            mc: l.mc.addrs(),
        });
    }

    /// Add `inc` to the user count `n` of `flag`, which is set while
    /// there are any; true if it changed
    fn count_users(&self, n: &AtomicU32, flag: u32, inc: i32) -> bool {
        let new = n.load(Ordering::Acquire).saturating_add_signed(inc);
        n.store(new, Ordering::Release);
        let old = if new == 0 {
            self.flags.fetch_and(!flag, Ordering::AcqRel)
        } else {
            self.flags.fetch_or(flag, Ordering::AcqRel)
        };
        (old & flag == 0) != (new == 0)
    }

    /// Take the administrator's IFF_PROMISC and IFF_ALLMULTI from `new`,
    /// each one user more or less when it changes (Linux
    /// __dev_change_flags)
    pub(crate) fn set_gflags(&self, rtnl: &crate::net::core::rtnl::RtnlGuard, new: u32) {
        let new = new & flags::GFLAGS;
        let changed = self.gflags.swap(new, Ordering::AcqRel) ^ new;
        let inc = |f| if new & f != 0 { 1 } else { -1 };
        if changed & flags::IFF_PROMISC != 0 {
            self.set_promiscuity(rtnl, inc(flags::IFF_PROMISC));
        }
        if changed & flags::IFF_ALLMULTI != 0 {
            self.set_allmulti(rtnl, inc(flags::IFF_ALLMULTI));
        }
    }

    /// Allmulti users (IFLA_ALLMULTI)
    pub fn allmulti(&self) -> u32 {
        self.allmulti.load(Ordering::Acquire)
    }

    /// Promiscuity users (IFLA_PROMISCUITY)
    pub fn promiscuity(&self) -> u32 {
        self.promiscuity.load(Ordering::Acquire)
    }

    /// IPv4 state: the addresses (Linux __in_dev_get_rcu)
    pub fn in_dev(&self) -> &InDevice {
        &self.ip_ptr
    }

    /// IPv6 state: the addresses (Linux __in6_dev_get)
    pub fn in6_dev(&self) -> &Inet6Dev {
        &self.ip6_ptr
    }

    /// Transmit a packet. The driver counts those it sent, at the time
    /// and in the way Linux's does; what it refuses is counted here.
    pub fn xmit(&self, skb: Box<SkBuff>) -> Result<(), KernelError> {
        if !self.is_up() {
            self.stats.inc_tx_dropped();
            return Err(KernelError::NetworkDown);
        }

        // Held across the driver's transmit: `detach_ops` waits for it
        let ops = self.ops.read();
        let Some(ops) = ops.as_ref() else {
            self.stats.inc_tx_dropped();
            return Err(KernelError::NetworkDown);
        };
        match ops.xmit(skb) {
            Ok(()) => Ok(()),
            Err(KernelError::NoBufferSpace) => {
                // Queue (TX ring) full: dropped, like a qdisc drop
                self.stats.inc_tx_dropped();
                Err(KernelError::NoBufferSpace)
            }
            Err(e) => {
                self.stats.inc_tx_errors();
                Err(e)
            }
        }
    }
}
