//! Family-neutral network UAPI constants and shared types (Linux
//! `include/uapi/linux/{if,rtnetlink,netlink,socket}.h`).

use core::fmt;

use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet6::ipv6::Ipv6Addr;
use crate::util::error::KernelError;

/// Maximum network interface name length including NUL (`IFNAMSIZ`).
pub const IFNAMSIZ: usize = 16;

/// Address family (typed replacement for raw `u8` `AF_*` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Family {
    Unspec = 0,
    Inet = 2,
    Inet6 = 10,
}

impl Family {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Raw address family constants (`AF_*`, Linux `sa_family_t` = `u16`).
pub const AF_UNSPEC: u16 = Family::Unspec as u16;
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = Family::Inet as u16;
pub const AF_INET6: u16 = Family::Inet6 as u16;
pub const AF_NETLINK: u16 = 16;
pub const AF_PACKET: u16 = 17;
/// Linux `AF_MAX` / `NPROTO`.
pub const AF_MAX: u16 = 46;

/// IP protocol numbers (`IPPROTO_*`, Linux `include/uapi/linux/in.h`, `in6.h`).
pub const IPPROTO_IP: u8 = 0;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;
/// Mobility header (RFC 6275).
pub const IPPROTO_MH: u8 = 135;
/// Wildcard protocol for send-only raw sockets.
pub const IPPROTO_RAW: u8 = 255;
/// One past the largest IP protocol number (Linux `IPPROTO_MAX`).
pub const IPPROTO_MAX: i32 = 263;
/// Socket option level for TCP (Linux `SOL_TCP`).
pub const SOL_TCP: i32 = IPPROTO_TCP as i32;

/// Ethernet protocol IDs (`ETH_P_*`, host byte order, Linux `if_ether.h`).
pub const ETH_P_802_3: u16 = 0x0001;
pub const ETH_P_ALL: u16 = 0x0003;
pub const ETH_P_802_2: u16 = 0x0004;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_IPV6: u16 = 0x86DD;

/// Family-neutral IP address (IPv4 or IPv6).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum IpAddr {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

impl Default for IpAddr {
    fn default() -> Self {
        Self::V4(Ipv4Addr(0))
    }
}

impl IpAddr {
    /// Unspecified address of `family` (`0.0.0.0` for `Inet`/`Unspec`, `::`
    /// for `Inet6`).
    #[inline]
    pub const fn unspec(family: Family) -> Self {
        match family {
            Family::Inet6 => Self::V6(Ipv6Addr::UNSPECIFIED),
            Family::Inet | Family::Unspec => Self::V4(Ipv4Addr(0)),
        }
    }

    #[inline]
    pub const fn is_v4(self) -> bool {
        matches!(self, Self::V4(_))
    }

    #[inline]
    pub const fn is_v6(self) -> bool {
        matches!(self, Self::V6(_))
    }

    #[inline]
    pub const fn as_v4(self) -> Option<Ipv4Addr> {
        match self {
            Self::V4(a) => Some(a),
            Self::V6(_) => None,
        }
    }

    #[inline]
    pub const fn family(self) -> Family {
        match self {
            Self::V4(_) => Family::Inet,
            Self::V6(_) => Family::Inet6,
        }
    }

    /// Convert an IPv6 address, unwrapping IPv4-mapped `::ffff:a.b.c.d` into `V4`.
    #[inline]
    pub fn from_v4_mapped(addr: Ipv6Addr) -> Self {
        match addr.to_ipv4_mapped() {
            Some(v4) => Self::V4(v4),
            None => Self::V6(addr),
        }
    }

    /// Represent as IPv6, mapping IPv4 addresses into `::ffff:a.b.c.d`.
    #[inline]
    pub const fn to_v6_mapped(self) -> Ipv6Addr {
        match self {
            Self::V4(a) => Ipv6Addr::from_ipv4_mapped(a),
            Self::V6(a) => a,
        }
    }

    #[inline]
    pub fn is_unspecified(self) -> bool {
        match self {
            Self::V4(a) => a.is_unspecified(),
            Self::V6(a) => a.is_unspecified(),
        }
    }

    /// No address of either family: `0.0.0.0`, `::` or `::ffff:0.0.0.0`
    /// (Linux `ipv6_addr_any() || ipv6_mapped_addr_any()`)
    pub fn is_any(self) -> bool {
        match self {
            Self::V4(a) => a.is_unspecified(),
            Self::V6(a) => {
                a.is_unspecified() || a.to_ipv4_mapped().is_some_and(Ipv4Addr::is_unspecified)
            }
        }
    }

    #[inline]
    pub fn is_loopback(self) -> bool {
        match self {
            Self::V4(a) => a.is_loopback(),
            Self::V6(a) => a.is_loopback(),
        }
    }
}

impl From<Ipv4Addr> for IpAddr {
    #[inline]
    fn from(a: Ipv4Addr) -> Self {
        Self::V4(a)
    }
}

impl From<Ipv6Addr> for IpAddr {
    #[inline]
    fn from(a: Ipv6Addr) -> Self {
        Self::V6(a)
    }
}

impl fmt::Display for IpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(a) => fmt::Display::fmt(a, f),
            Self::V6(a) => fmt::Display::fmt(a, f),
        }
    }
}

/// Routing table IDs (`RT_TABLE_*`).
pub const RT_TABLE_UNSPEC: u32 = 0;
pub const RT_TABLE_DEFAULT: u32 = 253;
pub const RT_TABLE_MAIN: u32 = 254;
pub const RT_TABLE_LOCAL: u32 = 255;

/// Route origin (`RTPROT_*`).
pub const RTPROT_KERNEL: u8 = 2;
pub const RTPROT_BOOT: u8 = 3;

/// Infinite address lifetime (`INFINITY_LIFE_TIME`).
pub const INFINITY_LIFE_TIME: u32 = 0xFFFF_FFFF;

/// Route scopes (`RT_SCOPE_*`).
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RT_SCOPE_HOST: u8 = 254;
pub const RT_SCOPE_NOWHERE: u8 = 255;

/// Nexthop flags (`RTNH_F_*`).
pub const RTNH_F_DEAD: u32 = 1;
pub const RTNH_F_ONLINK: u32 = 4;
pub const RTNH_F_LINKDOWN: u32 = 16;

/// Netlink table-update request flags (`NLM_F_*`).
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;

/// Interface address netlink attributes (`IFA_*`, Linux `if_addr.h`).
pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_LABEL: u16 = 3;
pub const IFA_BROADCAST: u16 = 4;
pub const IFA_CACHEINFO: u16 = 6;
pub const IFA_FLAGS: u16 = 8;
pub const IFA_RT_PRIORITY: u16 = 9;
pub const IFA_TARGET_NETNSID: u16 = 10;
pub const IFA_PROTO: u16 = 11;
pub const IFA_MAX: u16 = 11;

/// Route netlink attributes (`RTA_*`, Linux `rtnetlink.h`).
pub const RTA_DST: u16 = 1;
pub const RTA_SRC: u16 = 2;
pub const RTA_IIF: u16 = 3;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_PREFSRC: u16 = 7;
pub const RTA_METRICS: u16 = 8;
pub const RTA_MULTIPATH: u16 = 9;
pub const RTA_FLOW: u16 = 11;
pub const RTA_CACHEINFO: u16 = 12;
pub const RTA_TABLE: u16 = 15;
pub const RTA_MARK: u16 = 16;
pub const RTA_ENCAP_TYPE: u16 = 21;
pub const RTA_ENCAP: u16 = 22;
pub const RTA_UID: u16 = 25;
pub const RTA_IP_PROTO: u16 = 27;
pub const RTA_SPORT: u16 = 28;
pub const RTA_DPORT: u16 = 29;
pub const RTA_NH_ID: u16 = 30;
pub const RTA_MAX: u16 = 31;

/// Netconf rtnetlink message types (`RTM_*NETCONF`, Linux `rtnetlink.h`).
pub const RTM_NEWNETCONF: u16 = 80;
pub const RTM_DELNETCONF: u16 = 81;
pub const RTM_GETNETCONF: u16 = 82;

/// Netconf attributes (`NETCONFA_*`, Linux `netconf.h`).
pub const NETCONFA_IFINDEX: u16 = 1;
pub const NETCONFA_FORWARDING: u16 = 2;
pub const NETCONFA_RP_FILTER: u16 = 3;
pub const NETCONFA_MC_FORWARDING: u16 = 4;
pub const NETCONFA_PROXY_NEIGH: u16 = 5;
pub const NETCONFA_IGNORE_ROUTES_WITH_LINKDOWN: u16 = 6;
pub const NETCONFA_BC_FORWARDING: u16 = 8;
pub const NETCONFA_MAX: usize = 9;
/// Pseudo ifindex standing for "all" and "default" (`NETCONFA_IFINDEX_*`).
pub const NETCONFA_IFINDEX_ALL: i32 = -1;
pub const NETCONFA_IFINDEX_DEFAULT: i32 = -2;

/// Route types (`RTN_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RouteType {
    Unspec = 0,
    Unicast = 1,
    Local = 2,
    Broadcast = 3,
    Anycast = 4,
    Multicast = 5,
    Blackhole = 6,
    Unreachable = 7,
    Prohibit = 8,
    Throw = 9,
}

/// Largest valid `RTN_*` value (`RTN_XRESOLVE`).
pub const RTN_MAX: u8 = 11;

impl RouteType {
    /// Decode `RTN_*`; NAT/XRESOLVE map to `None` (`EINVAL`).
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Unspec,
            1 => Self::Unicast,
            2 => Self::Local,
            3 => Self::Broadcast,
            4 => Self::Anycast,
            5 => Self::Multicast,
            6 => Self::Blackhole,
            7 => Self::Unreachable,
            8 => Self::Prohibit,
            9 => Self::Throw,
            _ => return None,
        })
    }

    /// Smallest scope a route of this type may have (Linux `fib_props`).
    pub(crate) fn min_scope(self) -> u8 {
        match self {
            Self::Local => RT_SCOPE_HOST,
            Self::Broadcast | Self::Anycast => RT_SCOPE_LINK,
            _ => RT_SCOPE_UNIVERSE,
        }
    }

    /// Lookup error of the error types (Linux `fib_props[].error`).
    pub(crate) fn error(self) -> Option<KernelError> {
        match self {
            Self::Blackhole => Some(KernelError::InvalidArgument),
            Self::Unreachable => Some(KernelError::HostUnreachable),
            Self::Prohibit => Some(KernelError::PermissionDenied),
            Self::Throw => Some(KernelError::WouldBlock),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn ip_addr_helpers_and_mapped_roundtrip() {
        let v4 = Ipv4Addr::new(192, 0, 2, 42);
        let a4 = IpAddr::from(v4);
        assert!(a4.is_v4());
        assert!(!a4.is_v6());
        assert_eq!(a4.as_v4(), Some(v4));
        assert_eq!(a4.family(), Family::Inet);
        assert_eq!(format!("{a4}"), "192.0.2.42");

        let mapped = a4.to_v6_mapped();
        assert_eq!(mapped, Ipv6Addr::from_ipv4_mapped(v4));
        assert_eq!(IpAddr::from_v4_mapped(mapped), a4);

        let v6 = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let a6 = IpAddr::from(v6);
        assert!(a6.is_v6());
        assert!(!a6.is_v4());
        assert_eq!(a6.as_v4(), None);
        assert_eq!(a6.family(), Family::Inet6);
        assert_eq!(a6.to_v6_mapped(), v6);
        assert_eq!(IpAddr::from_v4_mapped(v6), a6);
        assert_eq!(format!("{a6}"), "2001:db8::1");
    }
}
