//! The link attribute policies of NETLINK_ROUTE requests (Linux `ifla_policy`).

use super::link::*;
use crate::net::core::device::TXQLEN_MAX;
use crate::net::netlink::policy::{Attr, Kind, Policy, table, with};
use crate::net::uapi::IFNAMSIZ;
use Kind::{Binary, Nested, NulStr, Reject, S32, Str, U8, U32, Unspec};

/// Longest hardware address, switch or port id (Linux MAX_ADDR_LEN,
/// MAX_PHYS_ITEM_ID_LEN)
const MAX_ADDR_LEN: u16 = 32;
const ALTIFNAMSIZ: u16 = 128;
const IFNAME: Kind = Str(IFNAMSIZ as u16 - 1);

// Attributes only their policy knows
const IFLA_WEIGHT: u16 = 15;
const IFLA_PHYS_PORT_ID: u16 = 34;
const IFLA_PHYS_SWITCH_ID: u16 = 36;
const IFLA_EVENT: u16 = 44;
const IFLA_CARRIER_UP_COUNT: u16 = 47;
const IFLA_CARRIER_DOWN_COUNT: u16 = 48;
const IFLA_NEW_IFINDEX: u16 = 49;
const IFLA_PROP_LIST: u16 = 52;
const IFLA_PARENT_DEV_NAME: u16 = 56;
const IFLA_DPLL_PIN: u16 = 65;
const IFLA_MAX_PACING_OFFLOAD_HORIZON: u16 = 66;
const IFLA_PACING_OFFLOAD: u16 = 70;
const IFLA_INFO_SLAVE_KIND: u16 = 4;

/// A GSO size below leaves a TCP segment no room (Linux
/// MAX_TCP_HEADER + 1)
const MIN_GSO: Attr = Attr::range(
    U32,
    crate::net::tcp::buf::MAX_TCP_HEADER as i64 + 1,
    u32::MAX as i64,
);

pub(super) static LINK: Policy = Policy {
    strict_from: IFLA_DPLL_PIN,
    attrs: &with::<{ IFLA_MAX as usize + 1 }>(
        table(&[
            (IFLA_IFNAME, IFNAME),
            (IFLA_ADDRESS, Binary(MAX_ADDR_LEN)),
            (IFLA_BROADCAST, Binary(MAX_ADDR_LEN)),
            // sizeof(struct rtnl_link_ifmap)
            (IFLA_MAP, Unspec(32)),
            (IFLA_MTU, U32),
            (IFLA_LINK, U32),
            (IFLA_MASTER, U32),
            (IFLA_CARRIER, U8),
            (IFLA_WEIGHT, U32),
            (IFLA_OPERSTATE, U8),
            (IFLA_LINKMODE, U8),
            (IFLA_LINKINFO, Nested(None)),
            (IFLA_NET_NS_PID, U32),
            (IFLA_NET_NS_FD, U32),
            (IFLA_IFALIAS, Binary(IFALIASZ as u16 - 1)),
            (IFLA_VFINFO_LIST, Nested(None)),
            (IFLA_VF_PORTS, Nested(None)),
            (IFLA_PORT_SELF, Nested(None)),
            (IFLA_AF_SPEC, Nested(None)),
            (IFLA_EXT_MASK, U32),
            (IFLA_PROMISCUITY, U32),
            (IFLA_NUM_TX_QUEUES, U32),
            (IFLA_NUM_RX_QUEUES, U32),
            (IFLA_GSO_MAX_SEGS, U32),
            (IFLA_PHYS_PORT_ID, Binary(MAX_ADDR_LEN)),
            (IFLA_CARRIER_CHANGES, U32),
            (IFLA_PHYS_SWITCH_ID, Binary(MAX_ADDR_LEN)),
            (IFLA_LINK_NETNSID, S32),
            (IFLA_PROTO_DOWN, U8),
            (IFLA_XDP, Nested(None)),
            (IFLA_EVENT, U32),
            (IFLA_GROUP, U32),
            (IFLA_TARGET_NETNSID, S32),
            (IFLA_CARRIER_UP_COUNT, U32),
            (IFLA_CARRIER_DOWN_COUNT, U32),
            (IFLA_MIN_MTU, U32),
            (IFLA_MAX_MTU, U32),
            (IFLA_PROP_LIST, Nested(None)),
            (IFLA_ALT_IFNAME, Str(ALTIFNAMSIZ - 1)),
            (IFLA_PERM_ADDRESS, Reject),
            (IFLA_PROTO_DOWN_REASON, Nested(None)),
            (IFLA_PARENT_DEV_NAME, NulStr(0)),
            (IFLA_GRO_MAX_SIZE, U32),
            (IFLA_TSO_MAX_SIZE, Reject),
            (IFLA_TSO_MAX_SEGS, Reject),
            (IFLA_ALLMULTI, Reject),
            (IFLA_GRO_IPV4_MAX_SIZE, U32),
            (IFLA_MAX_PACING_OFFLOAD_HORIZON, Reject),
            (IFLA_NETNS_IMMUTABLE, Reject),
            (IFLA_HEADROOM, Reject),
            (IFLA_TAILROOM, Reject),
        ]),
        &[
            (IFLA_TXQLEN, Attr::range(U32, 0, TXQLEN_MAX as i64)),
            (IFLA_GSO_MAX_SIZE, MIN_GSO),
            (IFLA_GSO_IPV4_MAX_SIZE, MIN_GSO),
            (IFLA_NEW_IFINDEX, Attr::range(S32, 1, i32::MAX as i64)),
            (IFLA_PACING_OFFLOAD, Attr::range(U32, 0, 1)),
        ],
    ),
};

pub(super) static LINKINFO: Policy = Policy::new(&table::<{ IFLA_INFO_MAX as usize + 1 }>(&[
    (IFLA_INFO_KIND, Str(0)),
    (IFLA_INFO_DATA, Nested(None)),
    (IFLA_INFO_SLAVE_KIND, Str(0)),
    (IFLA_INFO_SLAVE_DATA, Nested(None)),
]));

pub(super) static VETH: Policy = Policy::new(&table::<{ VETH_INFO_MAX as usize + 1 }>(&[(
    VETH_INFO_PEER,
    Unspec(IFINFOMSG_LEN as u16),
)]));

pub(super) static XDP: Policy = Policy {
    strict_from: IFLA_XDP_EXPECTED_FD,
    attrs: &table::<{ IFLA_XDP_MAX as usize + 1 }>(&[
        (IFLA_XDP_FD, S32),
        (IFLA_XDP_EXPECTED_FD, S32),
        (IFLA_XDP_ATTACHED, U8),
        (IFLA_XDP_FLAGS, U32),
        (IFLA_XDP_PROG_ID, U32),
    ]),
};
