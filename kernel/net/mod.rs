//! Network Subsystem
//!
//! Implements a dual-stack IPv4/IPv6 TCP/IP network stack for the hk kernel.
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
//! Transport Layer (tcp/, udp/, inet/{raw,ping})
//!         |
//!         v
//! Network Layer (inet/{ipv4,ifaddr,fib,route,icmp}, inet6/{ipv6,ifaddr,fib,route,icmpv6,ndisc})
//!         |
//!         v
//! Link Layer (ethernet.rs, inet/arp.rs, core/neigh.rs)
//!         |
//!         v
//! Device core (core/dev.rs: netif_receive_skb, NAPI, softnet/N threads)
//!         |
//!         v
//! Device Driver (modules/net/{virtio_net,e1000,e1000e,r8169}; loopback/dummy/veth in net/vdev.rs)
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
//! gets 127.0.0.1/8 and ::1/128 when brought up). Userspace configures links,
//! addresses and routes with NETLINK_ROUTE (`netlink/`) or SIOC* ioctls
//! (`devioctl.rs`); all changes serialize on RTNL (`rtnl.rs`).

use alloc::sync::Arc;

pub use crate::ns::current_net_ns;
pub use netns::{NetNamespace, NetRef, init_net, init_net_ns};

pub mod core;
pub mod csum;
pub mod device;
pub mod devioctl;
pub mod dgram;
pub mod errqueue;
pub mod ethernet;
pub mod ethtool;
pub mod gso;
pub mod inet;
pub mod inet6;
pub mod mib;
pub mod msg;
pub mod netlink;
pub mod netns;
pub mod packet;
pub mod proc;
pub mod rtnl;
pub mod skb;
pub mod sock;
pub mod sockcm;
pub mod socket;
pub mod syscall;
pub mod sysctl;
pub mod sysfs;
pub mod tcp;
pub mod uapi;
pub mod udp;
pub mod unix;
pub mod vdev;
pub mod wmem;

pub use device::NetDevice;
pub use ethernet::EtherType;
pub use inet::ipv4::Ipv4Addr;
pub use inet6::ipv6::Ipv6Addr;
pub use uapi::IpAddr;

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
    core::dev::softnet_init();
    netns::net_ns_start();
    tcp::mem::start();
}

/// Initialize the network subsystem
pub fn init() {
    core::dev::net_dev_init();
    netlink::init();
    core::link_watch::init();
    netns::net_ns_init();
    netlink::genetlink::init();
    ethtool::netlink::init();
    tcp::mem::init();
    init_net_ns().sysctl.tcp_init();
    tcp::table::init();
    tcp::tsq::init();
    udp::init();
    inet::frag::init();
    inet6::frag::init();
    inet::arp::arp_init();
    inet6::ndisc::ndisc_init();
    // Protocol handlers by EtherType (Linux dev_add_pack puts each first)
    static IP_PACKET_TYPE: core::dev::PacketType =
        core::dev::PacketType::new(EtherType::Ipv4.to_be(), inet::ipv4::ip_rcv);
    static IPV6_PACKET_TYPE: core::dev::PacketType =
        core::dev::PacketType::new(EtherType::Ipv6.to_be(), inet6::ipv6::ipv6_rcv);
    static ARP_PACKET_TYPE: core::dev::PacketType =
        core::dev::PacketType::new(EtherType::Arp.to_be(), inet::arp::arp_rcv);
    core::dev::dev_add_pack(&IP_PACKET_TYPE);
    core::dev::dev_add_pack(&IPV6_PACKET_TYPE);
    core::dev::dev_add_pack(&ARP_PACKET_TYPE);
    // AF_PACKET sees frames in both directions
    core::dev::dev_add_tap(packet::tap);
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
) -> Result<(rtnl::RtnlGuard, Arc<NetDevice>), crate::util::error::KernelError> {
    let r = rtnl::lock();
    let name = match init_net_ns().dev_get_valid_name(template) {
        Ok(name) => name,
        Err(e) => {
            // Drop RTNL before `ops` drops on error so module `drop_ctx` never
            // runs while holding RTNL.
            drop(r);
            return Err(e);
        }
    };
    // Device probe has no allocation failure path (boot-time driver init)
    Ok((r, NetDevice::new_arc_nofail(name, mac, link, ops)))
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
