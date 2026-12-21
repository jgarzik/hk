//! Network Subsystem
//!
//! This module implements a TCP/IP network stack for the hk kernel.
//!
//! ## Architecture
//!
//! ```text
//! Application Layer (userspace)
//!         |
//!         v
//! Socket Syscalls (socket, connect, read, write, etc.)
//!         |
//!         v
//! Socket layer (socket.rs: sockfs + per-family ops; sock.rs: common state)
//!         |
//!         v
//! Transport Layer (tcp/, udp/)
//!         |
//!         v
//! Network Layer (ipv4.rs, inet/{ifaddr,fib,route}.rs, icmp.rs)
//!         |
//!         v
//! Link Layer (ethernet.rs, arp.rs)
//!         |
//!         v
//! Device core (core/dev.rs: netif_receive_skb, NAPI, softnet/N threads)
//!         |
//!         v
//! Device Driver (modules/net/{virtio_net,e1000}; loopback in ns/net.rs)
//!         |
//!         v
//! Hardware (virtio-net / Intel 82540EM via PCI)
//! ```
//!
//! Receive processing never runs in interrupt context: driver ISRs only
//! schedule NAPI, and `softnet/N` kernel threads (or a sending task, for
//! loopback) run the protocol code. The namespace of a received packet is
//! that of its device (`skb.net()`), never the current task's.
//!
//! ## Configuration
//!
//! Like Linux, interfaces start down and unconfigured (`lo` included; it
//! gets 127.0.0.1/8 when brought up). Userspace configures links,
//! addresses and routes with NETLINK_ROUTE (`netlink/`) or SIOC* ioctls
//! (`devioctl.rs`); all changes serialize on RTNL (`rtnl.rs`).

use crate::util::kalloc::arc_nofail;
use alloc::sync::Arc;

pub use crate::ns::{INIT_NET_NS, NetNamespace, NetRef, current_net_ns, init_net_ns};

pub mod af_inet;
pub mod af_inet6;
pub mod arp;
pub mod csum;
#[path = "core/dev.rs"]
pub mod dev;
#[path = "core/dev_addr.rs"]
pub mod dev_addr;
pub mod device;
pub mod devioctl;
pub mod dgram;
pub mod ethernet;
pub mod ethtool;
#[path = "core/features.rs"]
pub mod features;
#[path = "core/fib_rules.rs"]
pub mod fib_rules;
#[path = "core/filter.rs"]
pub mod filter;
pub mod gso;
pub mod icmp;
pub mod icmpv6;
pub mod inet;
pub mod inet6;
pub mod ipv4;
pub mod ipv6;
#[path = "core/link_watch.rs"]
pub mod link_watch;
pub mod mib;
pub mod msg;
pub mod ndisc;
#[path = "core/neigh.rs"]
pub mod neigh;
#[path = "core/neigh_nl.rs"]
pub mod neigh_nl;
#[path = "core/neigh_sysctl.rs"]
pub mod neigh_sysctl;
pub mod netlink;
pub mod packet;
pub mod ping;
pub mod ping6;
#[path = "core/pneigh.rs"]
pub mod pneigh;
pub mod proc;
pub mod raw;
pub mod raw6;
pub mod rtnl;
pub mod skb;
pub mod sock;
#[path = "core/sock_lock.rs"]
pub mod sock_lock;
#[path = "core/sock_reuseport.rs"]
pub mod sock_reuseport;
pub mod sockcm;
pub mod socket;
pub mod syscall;
pub mod sysctl;
pub mod sysfs;
pub mod tcp;
pub mod tcp6;
pub mod udp;
pub mod udp6;
pub mod unix;
pub mod vdev;
pub mod wmem;

pub use device::{NetDevice, NetDeviceOps, NetDeviceStats};
pub use ethernet::EtherType;
pub use ipv4::Ipv4Addr;
pub use ipv6::Ipv6Addr;
pub use skb::SkBuff;

use crate::util::error::KernelError;

/// May the network log another line (Linux net_ratelimit: one limit
/// for all it says about packets)?
pub fn net_ratelimit() -> bool {
    use crate::util::ratelimit::{
        DEFAULT_RATELIMIT_BURST, DEFAULT_RATELIMIT_INTERVAL, RatelimitState,
    };
    static NET_RATELIMIT: RatelimitState =
        RatelimitState::new(DEFAULT_RATELIMIT_INTERVAL, DEFAULT_RATELIMIT_BURST);
    NET_RATELIMIT.ratelimit("net_ratelimit")
}

/// Start the per-CPU softnet threads (after scheduling is enabled)
pub fn start_threads() {
    dev::softnet_init();
    crate::ns::net::net_ns_start();
    tcp::mem::start();
}

/// Initialize the network subsystem
pub fn init() {
    dev::net_dev_init();
    netlink::init();
    link_watch::init();
    crate::ns::net::net_ns_init();
    netlink::genetlink::init();
    ethtool::netlink::init();
    tcp::mem::init();
    init_net_ns().sysctl.tcp_init();
    tcp::table::init();
    tcp::tsq::init();
    udp::init();
    inet::frag::init();
    arp::arp_init();
    ndisc::ndisc_init();
    // Protocol handlers by EtherType (Linux dev_add_pack puts each first)
    static IP_PACKET_TYPE: dev::PacketType =
        dev::PacketType::new(EtherType::Ipv4.to_be(), ipv4::ip_rcv);
    static IPV6_PACKET_TYPE: dev::PacketType =
        dev::PacketType::new(EtherType::Ipv6.to_be(), ipv6::ipv6_rcv);
    static ARP_PACKET_TYPE: dev::PacketType =
        dev::PacketType::new(EtherType::Arp.to_be(), arp::arp_rcv);
    dev::dev_add_pack(&IP_PACKET_TYPE);
    dev::dev_add_pack(&IPV6_PACKET_TYPE);
    dev::dev_add_pack(&ARP_PACKET_TYPE);
    // AF_PACKET sees frames in both directions
    dev::dev_add_tap(packet::tap);
}

/// A new physical device named from `template` ("eth%d"), with RTNL
/// held until `register_netdev` lists it (Linux alloc_netdev +
/// register_netdev: the name is chosen and the device registered under
/// one RTNL hold, so concurrent probes cannot pick the same name)
pub fn alloc_netdev(
    template: &str,
    mac: [u8; 6],
    link: device::LinkInfo,
    ops: Arc<dyn device::NetDeviceOps>,
) -> (rtnl::RtnlGuard, Arc<NetDevice>) {
    let r = rtnl::lock();
    let name = init_net_ns().dev_alloc_name(template);
    // Device probe has no failure path (boot-time driver init)
    (r, arc_nofail(NetDevice::new(name, mac, link, ops)))
}

/// Register a device from `alloc_netdev` in the init namespace and drop
/// RTNL; it starts down and unconfigured
pub fn register_netdev(rtnl: rtnl::RtnlGuard, dev: Arc<NetDevice>) {
    let m = dev.mac();
    crate::printkln!(
        "net: registered {} (MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
        dev.name(),
        m[0],
        m[1],
        m[2],
        m[3],
        m[4],
        m[5]
    );
    let net = init_net_ns();
    net.passive().register_device(&rtnl, dev.clone());
    // Linux register_netdevice's rtmsg_ifinfo(RTM_NEWLINK)
    netlink::rtnetlink::notify_link(&net, &dev, !0);
    drop(rtnl);
}

/// Unregister a driver's device (Linux unregister_netdev: takes RTNL;
/// see `rtnl::unregister_netdevice`; the RTNL release waits until only
/// the caller's reference is left, Linux netdev_run_todo). On return no
/// driver callback runs for it again; the driver then stops its NAPI
/// and frees the hardware.
pub fn unregister_netdev(dev: &Arc<NetDevice>) {
    let r = rtnl::lock();
    rtnl::unregister_netdevice(&r, dev);
    drop(r);
    crate::printkln!("net: unregistered {}", dev.name());
}
