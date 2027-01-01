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
//! Socket layer (socket.rs: sockfs + per-family ops; core/sock.rs: common state)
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
//! (`core/devioctl.rs`); all changes serialize on RTNL (`core/rtnl.rs`).

pub use crate::ns::current_net_ns;
pub use core::netns::{NetNamespace, NetRef, init_net, init_net_ns};

pub mod core;
pub mod errqueue;
pub mod ethernet;
pub mod ethtool;
pub mod inet;
pub mod inet6;
pub mod mib;
pub mod msg;
pub mod netfilter;
pub mod netlink;
pub mod packet;
pub mod proc;
pub mod sockcm;
pub mod socket;
pub mod syscall;
pub mod sysfs;
pub mod tcp;
pub mod uapi;
pub mod udp;
pub mod unix;
pub mod vdev;

pub use core::device::NetDevice;
pub use ethernet::EtherType;
pub use inet::ipv4::Ipv4Addr;
pub use inet6::ipv6::Ipv6Addr;
pub use uapi::IpAddr;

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
    core::netns::net_ns_start();
    tcp::mem::start();
}

/// Register all built-in netdev and netns-exit lifecycle subscribers in
/// deterministic Linux `netdev_chain` order (idempotent; also invoked by
/// `net_ns_init` in host unit tests).
pub(crate) fn register_builtin_notifiers() {
    static REGISTERED: spin::Once<()> = spin::Once::new();
    REGISTERED.call_once(|| {
        core::dev::register_netdevice_notifier(inet::ifaddr::inetdev_event);
        core::dev::register_netdevice_notifier(inet6::ifaddr::inet6dev_event);
        core::dev::register_netdevice_notifier(inet::arp::arp_netdev_event);
        core::dev::register_netdevice_notifier(inet6::ndisc::ndisc_netdev_event);
        core::dev::register_netdevice_notifier(inet::fib::fib_netdev_event);
        core::dev::register_netdevice_notifier(inet::nexthop::nh_netdev_event);
        core::dev::register_netdevice_notifier(packet::packet_netdev_event);
        core::dev::register_netdevice_notifier(core::fib_rules::fib_rules_netdev_event);
        core::dev::register_netdevice_notifier(netlink::rtnetlink::rtnetlink_netdev_event);
        core::dev::register_netns_exit_notifier(inet::arp::arp_netns_exit);
        core::dev::register_netns_exit_notifier(inet6::ndisc::ndisc_netns_exit);
    });
}

/// Register core and per-family NETLINK_ROUTE handlers and `IFLA_AF_SPEC`
/// callbacks in deterministic order (`AF_INET` before `AF_INET6`; idempotent
/// and serialized via `spin::Once` so parallel host tests cannot interleave
/// family slot ordering).
pub(crate) fn register_builtin_rtnl() {
    static REGISTERED: spin::Once<()> = spin::Once::new();
    REGISTERED.call_once(|| {
        netlink::rtnetlink::init();
        inet::rtnetlink::init();
        inet::nexthop_nl::init();
        inet6::rtnetlink::init();
    });
}

/// Initialize the network subsystem
pub fn init() {
    core::dev::net_dev_init();
    core::sysctl::init();
    inet::devioctl::init();
    inet::sysctl::init();
    inet6::sysctl::init();
    unix::sysctl_init();
    register_builtin_notifiers();
    netlink::init();
    register_builtin_rtnl();
    core::link_watch::init();
    core::netns::net_ns_init();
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

/// Bring up a fresh network namespace with loopback (`127.0.0.1` + `::1`)
/// and wire IPv4/IPv6 packet handlers once for synchronous loopback delivery
/// in host unit tests.
#[cfg(test)]
pub(crate) fn net_with_lo() -> NetRef {
    static INIT: spin::Once<()> = spin::Once::new();
    INIT.call_once(|| {
        crate::time::timer::init_cpu(0);
        core::dev::net_dev_init();
        core::netns::net_ns_init();
        tcp::table::init();
        tcp::tsq::init();
        udp::init();
        inet::arp::arp_init();
        inet6::ndisc::ndisc_init();
        static IP_PT: core::dev::PacketType =
            core::dev::PacketType::new(EtherType::Ipv4.to_be(), inet::ipv4::ip_rcv);
        static IPV6_PT: core::dev::PacketType =
            core::dev::PacketType::new(EtherType::Ipv6.to_be(), inet6::ipv6::ipv6_rcv);
        core::dev::dev_add_pack(&IP_PT);
        core::dev::dev_add_pack(&IPV6_PT);
    });
    let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
    let lo = net.loopback().expect("loopback device");
    let r = core::rtnl::lock();
    lo.in6_dev().cnf.set(inet6::devconf::ci::DAD_TRANSMITS, 0);
    core::dev::dev_change_flags(&r, &net, &lo, core::device::flags::IFF_UP).unwrap();
    drop(r);
    net
}
