//! Ethtool core and driver metadata (Linux net/ethtool/)
//!
//! Provides driver/link/ring/channel/feature/stat queries shared between
//! `SIOCETHTOOL` ioctls (`ioctl.rs`) and `ethtool` generic netlink.

pub mod ioctl;
pub mod netlink;
pub mod set;

use alloc::sync::Arc;

use crate::net::NetNamespace;
use crate::net::device::{NetDevice, stat};
use crate::net::rtnl::RtnlGuard;

/// Speed unknown sentinel (Linux `SPEED_UNKNOWN = -1`)
pub const SPEED_UNKNOWN: u32 = u32::MAX;
/// Duplex constants (Linux `DUPLEX_*`)
pub const DUPLEX_HALF: u8 = 0x00;
pub const DUPLEX_FULL: u8 = 0x01;
pub const DUPLEX_UNKNOWN: u8 = 0xff;
/// Port constants (Linux `PORT_*`)
pub const PORT_TP: u8 = 0x00;
pub const PORT_OTHER: u8 = 0xff;
/// Autoneg constants (Linux `AUTONEG_*`)
pub const AUTONEG_DISABLE: u8 = 0x00;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const AUTONEG_ENABLE: u8 = 0x01;
/// Transceiver constants (Linux `XCVR_*`)
pub const XCVR_INTERNAL: u8 = 0x00;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const XCVR_EXTERNAL: u8 = 0x01;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const XCVR_DUMMY1: u8 = 0x02;

/// Link mode bit indices (Linux `enum ethtool_link_mode_bit_indices`)
pub mod link_mode {
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const BIT_10BASE_T_HALF: u32 = 1 << 0;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const BIT_10BASE_T_FULL: u32 = 1 << 1;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const BIT_100BASE_T_HALF: u32 = 1 << 2;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const BIT_100BASE_T_FULL: u32 = 1 << 3;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const BIT_1000BASE_T_HALF: u32 = 1 << 4;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const BIT_1000BASE_T_FULL: u32 = 1 << 5;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const BIT_AUTONEG: u32 = 1 << 6;
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const BIT_TP: u32 = 1 << 7;

    /// Number of u32 words in link mode bitmaps (Linux
    /// `__ETHTOOL_LINK_MODE_MASK_NU32`, 3 words = 96 bits)
    pub const NWORDS: usize = 3;
}

/// String length for `ETHTOOL_GSTRINGS` / `ETHTOOL_GDRVINFO`
/// (Linux `ETH_GSTRING_LEN`)
pub const ETH_GSTRING_LEN: usize = 32;

/// String set IDs (Linux `enum ethtool_stringset`)
pub const ETH_SS_TEST: u32 = 0;
pub const ETH_SS_STATS: u32 = 1;
pub const ETH_SS_PRIV_FLAGS: u32 = 2;
pub const ETH_SS_FEATURES: u32 = 4;
pub const ETH_SS_PHY_STATS: u32 = 7;
pub const ETH_SS_LINK_MODES: u32 = 9;
pub const ETH_SS_MSG_CLASSES: u32 = 10;
/// Number of string set IDs
pub const ETH_SS_COUNT: u32 = 24;

/// Ring buffer sizing reported by a NIC driver (Linux `ethtool_ringparam`)
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub struct EthtoolRing {
    pub rx_max_pending: u32,
    pub tx_max_pending: u32,
    pub rx_pending: u32,
    pub tx_pending: u32,
}

/// Queue channel counts reported by a NIC driver (Linux `ethtool_channels`)
#[derive(PartialEq, Eq, Default, Clone, Copy, Debug)]
pub struct EthtoolChannels {
    pub max_rx: u32,
    pub max_tx: u32,
    pub max_other: u32,
    pub max_combined: u32,
    pub rx_count: u32,
    pub tx_count: u32,
    pub other_count: u32,
    pub combined_count: u32,
}

/// Fixed-capacity UTF-8 driver name for [`EthtoolInfo`] (stack-allocated,
/// safe across loadable `.ko` module unloads).
#[derive(Clone, Copy, Debug)]
pub struct DriverName {
    buf: [u8; ETH_GSTRING_LEN],
    len: u8,
}

impl DriverName {
    pub fn new(name: &str) -> Self {
        let mut buf = [0u8; ETH_GSTRING_LEN];
        let mut len = name.len().min(ETH_GSTRING_LEN);
        while len > 0 && !name.is_char_boundary(len) {
            len -= 1;
        }
        buf[..len].copy_from_slice(&name.as_bytes()[..len]);
        Self {
            buf,
            len: len as u8,
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..usize::from(self.len)]).unwrap_or("")
    }
}

/// Static + link metadata returned by `NetDeviceOps::ethtool_info`.
///
/// Loopback and virtual devices without `ethtool_ops` return `None` for
/// `driver` / `link_settings` / `ring` / `channels`, matching Linux `lo`
/// (`EOPNOTSUPP` on `ETHTOOL_GDRVINFO` and `ETHTOOL_GLINKSETTINGS`, while
/// `ETHTOOL_GLINK` and `ETHTOOL_GPERMADDR` still succeed).
#[derive(Clone, Copy, Debug)]
pub struct EthtoolInfo {
    /// Driver name (None -> `ETHTOOL_GDRVINFO` returns `EOPNOTSUPP` unless
    /// parent device exists, matching Linux `ethtool_get_drvinfo`)
    pub driver: Option<DriverName>,
    /// The driver tells its link (Linux `->get_link`)
    pub has_link: bool,
    /// The driver has statistics (Linux `->get_ethtool_stats`)
    pub has_stats: bool,
    /// The driver's message mask (None: no `->get_msglevel`)
    pub msglevel: Option<u32>,
    /// Whether `ETHTOOL_GSET` / `ETHTOOL_GLINKSETTINGS` are supported
    pub has_link_settings: bool,
    /// Link speed in Mbps (`SPEED_UNKNOWN` when unknown)
    pub speed: u32,
    /// `DUPLEX_*`
    pub duplex: u8,
    /// `PORT_*`
    pub port: u8,
    /// `AUTONEG_*`
    pub autoneg: u8,
    /// Low 32 bits of supported link modes (`link_mode::BIT_*`)
    pub supported: u32,
    /// Low 32 bits of advertised link modes (`link_mode::BIT_*`)
    pub advertising: u32,
    /// Ring parameters (None -> `EOPNOTSUPP`)
    pub ring: Option<EthtoolRing>,
    /// Channel counts (None -> `EOPNOTSUPP`)
    pub channels: Option<EthtoolChannels>,
    /// What of these can be changed
    pub set: set::SetOps,
}

impl Default for EthtoolInfo {
    fn default() -> Self {
        Self {
            driver: None,
            has_link: true,
            has_stats: false,
            msglevel: None,
            has_link_settings: false,
            speed: SPEED_UNKNOWN,
            duplex: DUPLEX_UNKNOWN,
            port: PORT_OTHER,
            autoneg: AUTONEG_DISABLE,
            supported: 0,
            advertising: 0,
            ring: None,
            channels: None,
            set: set::SetOps::default(),
        }
    }
}

/// Feature names for `ETH_SS_FEATURES`
pub use crate::net::core::features::NAMES as FEATURE_NAMES;

/// Link mode names for indices 0..8 (`ETH_SS_LINK_MODES`, Linux
/// `link_mode_names`)
pub const LINK_MODE_NAMES: &[&str] = &[
    "10baseT/Half",
    "10baseT/Full",
    "100baseT/Half",
    "100baseT/Full",
    "1000baseT/Half",
    "1000baseT/Full",
    "Autoneg",
    "TP",
];

/// Message class names (`ETH_SS_MSG_CLASSES`, Linux `netif_msg_class_names`)
pub const MSG_CLASS_NAMES: &[&str] = &[
    "drv",
    "probe",
    "link",
    "timer",
    "ifdown",
    "ifup",
    "rx_err",
    "tx_err",
    "tx_queued",
    "intr",
    "tx_done",
    "rx_status",
    "pktdata",
    "hw",
    "wol",
];

/// Standard statistics names for `ETH_SS_STATS` when a driver exposes
/// ethtool stats
pub const STAT_NAMES: &[&str] = &[
    "rx_packets",
    "tx_packets",
    "rx_bytes",
    "tx_bytes",
    "rx_errors",
    "tx_errors",
    "rx_dropped",
    "tx_dropped",
];

/// Read the 8 standard statistics values matching [`STAT_NAMES`]
pub fn stat_values(dev: &NetDevice) -> [u64; 8] {
    [
        dev.stats.get(stat::RX_PACKETS),
        dev.stats.get(stat::TX_PACKETS),
        dev.stats.get(stat::RX_BYTES),
        dev.stats.get(stat::TX_BYTES),
        dev.stats.get(stat::RX_ERRORS),
        dev.stats.get(stat::TX_ERRORS),
        dev.stats.get(stat::RX_DROPPED),
        dev.stats.get(stat::TX_DROPPED),
    ]
}

/// The link of `dev`: down while the device is, else its carrier with
/// any change of it put into effect; None if the driver cannot tell
/// (Linux `__ethtool_get_link`, `ethtool_op_get_link`)
pub fn get_link(rtnl: &RtnlGuard, dev: &Arc<NetDevice>) -> Option<bool> {
    if !dev.ethtool_info().has_link {
        return None;
    }
    if !dev.is_up() {
        return Some(false);
    }
    crate::net::core::link_watch::sync_dev(rtnl, dev);
    Some(dev.carrier_ok())
}

/// Ask for `val` of the features in `mask`, and announce it if those in
/// use changed (Linux __netdev_update_features, netdev_features_change:
/// NETDEV_FEAT_CHANGE)
pub fn want_features(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    val: u64,
    mask: u64,
) {
    if dev.features.want(rtnl, val, mask) {
        netlink::notify(rtnl, net, dev, netlink::Ntf::Features);
        crate::net::rtnl::call_netdevice_notifiers(
            rtnl,
            net,
            dev,
            crate::net::rtnl::NetdevEvent::ChangeFeatures,
        );
    }
}

/// Number of `ETH_SS_STATS` entries for `dev` (0 for a driver without any)
pub fn stats_count(dev: &NetDevice) -> usize {
    if dev.ethtool_info().has_stats {
        STAT_NAMES.len()
    } else {
        0
    }
}
