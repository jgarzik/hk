//! The attribute policies of the ethtool commands (Linux ethnl_*_policy)

use super::*;
use crate::net::netlink::policy::{Attr, Kind, table, with};
use Kind::{Binary, Flag, Nested, NulStr, U8, U32};

pub(super) const ALTIFNAMSIZ: u16 = 128;

/// ETHTOOL_FLAG_COMPACT_BITSETS | ETHTOOL_FLAG_OMIT_REPLY
const FLAGS_BASIC: u64 = 3;
/// With ETHTOOL_FLAG_STATS
const FLAGS_STATS: u64 = 7;

// Attributes only their policy knows
const ETHTOOL_A_LINKMODES_MASTER_SLAVE_CFG: u16 = 7;
const ETHTOOL_A_LINKMODES_LANES: u16 = 9;
const ETHTOOL_A_RINGS_RX_MINI: u16 = 7;
const ETHTOOL_A_RINGS_RX_JUMBO: u16 = 8;
const ETHTOOL_A_RINGS_RX_BUF_LEN: u16 = 10;
const ETHTOOL_A_RINGS_TCP_DATA_SPLIT: u16 = 11;
const ETHTOOL_A_RINGS_CQE_SIZE: u16 = 12;
const ETHTOOL_A_RINGS_TX_PUSH: u16 = 13;
const ETHTOOL_A_RINGS_RX_PUSH: u16 = 14;
const ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN: u16 = 15;
const ETHTOOL_A_RINGS_HDS_THRESH: u16 = 17;

const fn header<const N: usize>(flags: u64) -> [Attr; N] {
    with(
        table(&[
            (ETHTOOL_A_HEADER_DEV_INDEX, U32),
            (ETHTOOL_A_HEADER_DEV_NAME, NulStr(ALTIFNAMSIZ - 1)),
        ]),
        &[(ETHTOOL_A_HEADER_FLAGS, Attr::mask(U32, flags))],
    )
}

static HEADER: Policy = Policy::new(&header::<4>(FLAGS_BASIC));
static HEADER_STATS: Policy = Policy::new(&header::<4>(FLAGS_STATS));
static HEADER_PHY: Policy = Policy::new(&with(
    header::<5>(FLAGS_BASIC),
    &[(
        ETHTOOL_A_HEADER_PHY_INDEX,
        Attr::range(U32, 1, u32::MAX as i64),
    )],
));

const HDR: (u16, Kind) = (ETHTOOL_A_HEADER, Nested(Some(&HEADER)));

/// Commands whose request is the header alone
pub(super) static GET: Policy = Policy::new(&table::<2>(&[HDR]));
pub(super) static STATS_GET: Policy = Policy::new(&table::<2>(&[(
    ETHTOOL_A_HEADER,
    Nested(Some(&HEADER_STATS)),
)]));

pub(super) static STRSET_GET: Policy = Policy::new(&table::<4>(&[
    (ETHTOOL_A_HEADER, Nested(Some(&HEADER_PHY))),
    (ETHTOOL_A_STRSET_STRINGSETS, Nested(None)),
    (ETHTOOL_A_STRSET_COUNTS_ONLY, Flag),
]));
pub(super) static STRINGSETS: Policy = Policy::new(&table::<2>(&[(
    ETHTOOL_A_STRINGSETS_STRINGSET,
    Nested(None),
)]));
pub(super) static STRINGSET: Policy = Policy::new(&table::<2>(&[(ETHTOOL_A_STRINGSET_ID, U32)]));

pub(super) static BITSET: Policy = Policy::new(&with::<6>(
    table(&[
        (ETHTOOL_A_BITSET_NOMASK, Flag),
        (ETHTOOL_A_BITSET_BITS, Nested(None)),
        (ETHTOOL_A_BITSET_VALUE, Binary(0)),
        (ETHTOOL_A_BITSET_MASK, Binary(0)),
    ]),
    // ETHNL_MAX_BITSET_SIZE
    &[(ETHTOOL_A_BITSET_SIZE, Attr::range(U32, 0, i16::MAX as i64))],
));
pub(super) static BITS: Policy =
    Policy::new(&table::<2>(&[(ETHTOOL_A_BITSET_BITS_BIT, Nested(None))]));
pub(super) static BIT: Policy = Policy::new(&table::<4>(&[
    (ETHTOOL_A_BITSET_BIT_INDEX, U32),
    (ETHTOOL_A_BITSET_BIT_NAME, NulStr(0)),
    (ETHTOOL_A_BITSET_BIT_VALUE, Flag),
]));

pub(super) static LINKINFO_SET: Policy = Policy::new(&table::<6>(&[
    HDR,
    (ETHTOOL_A_LINKINFO_PORT, U8),
    (ETHTOOL_A_LINKINFO_PHYADDR, U8),
    (ETHTOOL_A_LINKINFO_TP_MDIX_CTRL, U8),
]));

pub(super) static LINKMODES_SET: Policy = Policy::new(&with::<10>(
    table(&[
        HDR,
        (ETHTOOL_A_LINKMODES_AUTONEG, U8),
        (ETHTOOL_A_LINKMODES_OURS, Nested(None)),
        (ETHTOOL_A_LINKMODES_SPEED, U32),
        (ETHTOOL_A_LINKMODES_DUPLEX, U8),
        (ETHTOOL_A_LINKMODES_MASTER_SLAVE_CFG, U8),
    ]),
    &[(ETHTOOL_A_LINKMODES_LANES, Attr::range(U32, 1, 8))],
));

pub(super) static DEBUG_SET: Policy =
    Policy::new(&table::<3>(&[HDR, (ETHTOOL_A_DEBUG_MSGMASK, Nested(None))]));

pub(super) static FEATURES_SET: Policy = Policy::new(&table::<4>(&[
    HDR,
    (ETHTOOL_A_FEATURES_WANTED, Nested(None)),
]));

pub(super) static RINGS_SET: Policy = Policy::new(&with::<18>(
    table(&[
        HDR,
        (ETHTOOL_A_RINGS_RX, U32),
        (ETHTOOL_A_RINGS_RX_MINI, U32),
        (ETHTOOL_A_RINGS_RX_JUMBO, U32),
        (ETHTOOL_A_RINGS_TX, U32),
        (ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN, U32),
        (ETHTOOL_A_RINGS_HDS_THRESH, U32),
    ]),
    &[
        (
            ETHTOOL_A_RINGS_RX_BUF_LEN,
            Attr::range(U32, 1, u32::MAX as i64),
        ),
        (ETHTOOL_A_RINGS_TCP_DATA_SPLIT, Attr::range(U8, 0, 2)),
        (
            ETHTOOL_A_RINGS_CQE_SIZE,
            Attr::range(U32, 1, u32::MAX as i64),
        ),
        (ETHTOOL_A_RINGS_TX_PUSH, Attr::range(U8, 0, 1)),
        (ETHTOOL_A_RINGS_RX_PUSH, Attr::range(U8, 0, 1)),
    ],
));

pub(super) static CHANNELS_SET: Policy = Policy::new(&table::<10>(&[
    HDR,
    (ETHTOOL_A_CHANNELS_RX_COUNT, U32),
    (ETHTOOL_A_CHANNELS_TX_COUNT, U32),
    (ETHTOOL_A_CHANNELS_OTHER_COUNT, U32),
    (ETHTOOL_A_CHANNELS_COMBINED_COUNT, U32),
]));
