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
    #[expect(
        dead_code,
        reason = "used by dual-stack socket and fib_rules unification"
    )]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unspec),
            2 => Some(Self::Inet),
            10 => Some(Self::Inet6),
            _ => None,
        }
    }

    #[expect(
        dead_code,
        reason = "used by dual-stack socket and fib_rules unification"
    )]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Raw address family constants (`AF_*`).
pub const AF_UNSPEC: u8 = Family::Unspec as u8;
pub const AF_INET: u8 = Family::Inet as u8;
pub const AF_INET6: u8 = Family::Inet6 as u8;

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
    #[inline]
    #[cfg_attr(not(test), expect(dead_code, reason = "family-neutral IpAddr API"))]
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
    #[cfg_attr(not(test), expect(dead_code, reason = "family-neutral IpAddr API"))]
    pub const fn as_v6(self) -> Option<Ipv6Addr> {
        match self {
            Self::V6(a) => Some(a),
            Self::V4(_) => None,
        }
    }

    #[inline]
    #[cfg_attr(not(test), expect(dead_code, reason = "family-neutral IpAddr API"))]
    pub const fn family(self) -> Family {
        match self {
            Self::V4(_) => Family::Inet,
            Self::V6(_) => Family::Inet6,
        }
    }

    /// Convert an IPv6 address, unwrapping IPv4-mapped `::ffff:a.b.c.d` into `V4`.
    #[inline]
    #[cfg_attr(not(test), expect(dead_code, reason = "family-neutral IpAddr API"))]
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
    #[expect(dead_code, reason = "family-neutral IpAddr API")]
    pub fn is_unspecified(self) -> bool {
        match self {
            Self::V4(a) => a.is_unspecified(),
            Self::V6(a) => a.is_unspecified(),
        }
    }

    #[inline]
    #[expect(dead_code, reason = "family-neutral IpAddr API")]
    pub fn is_loopback(self) -> bool {
        match self {
            Self::V4(a) => a.is_loopback(),
            Self::V6(a) => a.is_loopback(),
        }
    }

    #[inline]
    #[expect(dead_code, reason = "family-neutral IpAddr API")]
    pub fn is_multicast(self) -> bool {
        match self {
            Self::V4(a) => a.is_multicast(),
            Self::V6(a) => a.is_multicast(),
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
        assert_eq!(a4.as_v6(), None);
        assert_eq!(a4.family(), Family::Inet);
        assert_eq!(format!("{a4}"), "192.0.2.42");

        let mapped = a4.to_v6_mapped();
        assert_eq!(mapped, Ipv6Addr::from_ipv4_mapped(v4));
        assert_eq!(IpAddr::from_v4_mapped(mapped), a4);

        let v6 = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let a6 = IpAddr::from(v6);
        assert!(a6.is_v6());
        assert!(!a6.is_v4());
        assert_eq!(a6.as_v6(), Some(v6));
        assert_eq!(a6.as_v4(), None);
        assert_eq!(a6.family(), Family::Inet6);
        assert_eq!(a6.to_v6_mapped(), v6);
        assert_eq!(IpAddr::from_v4_mapped(v6), a6);
        assert_eq!(format!("{a6}"), "2001:db8::1");
    }
}
