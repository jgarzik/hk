//! Family-neutral network UAPI constants and shared types (Linux
//! `include/uapi/linux/{if,rtnetlink,netlink,socket}.h`).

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
