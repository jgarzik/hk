//! What a device can do for its sender and its receiver (Linux
//! netdev_features_t, the NETIF_F_* bits hk has a use for)

use core::sync::atomic::{AtomicU64, Ordering};

use crate::net::core::rtnl::RtnlGuard;

/// Takes skbs with fragments (NETIF_F_SG)
pub const SG: u64 = 1 << 0;
/// Finishes any checksum described by its start and field
/// (NETIF_F_HW_CSUM)
pub const HW_CSUM: u64 = 1 << 1;
/// Verifies received checksums (NETIF_F_RXCSUM)
pub const RXCSUM: u64 = 1 << 2;

/// Cuts TCP over IPv4 into segments (NETIF_F_TSO)
pub const TSO: u64 = 1 << 3;
/// Does so with CWR set (NETIF_F_TSO_ECN)
pub const TSO_ECN: u64 = 1 << 4;
/// Cuts UDP into datagrams (NETIF_F_GSO_UDP_L4)
pub const GSO_UDP_L4: u64 = 1 << 5;

/// The stack may hand the device's queue skbs of many segments, which it
/// cuts up itself if the device cannot (NETIF_F_GSO)
pub const GSO: u64 = 1 << 6;

/// What lo, veth and dummy take whole (Linux NETIF_F_GSO_SOFTWARE)
pub const GSO_SOFTWARE: u64 = TSO | TSO_ECN | GSO_UDP_L4;

/// Every bit a driver may announce
pub const ALL: u64 = SG | HW_CSUM | RXCSUM | GSO_SOFTWARE;

/// The ethtool name of each bit (Linux netdev_features_strings)
pub const NAMES: &[&str] = &[
    "tx-scatter-gather",
    "tx-checksum-ip-generic",
    "rx-checksum",
    "tx-tcp-segmentation",
    "tx-tcp-ecn-segmentation",
    "tx-udp-segmentation",
    "tx-generic-segmentation",
];

/// `f` as a device may have it (Linux netdev_fix_features): unknown bits
/// go, so does SG without a checksum, as copying a user's data computes
/// it on the way, and segmentation without both, as each segment needs
/// its own checksum and is made of fragments
pub const fn fix(f: u64) -> u64 {
    let f = f & (ALL | GSO);
    if f & HW_CSUM == 0 {
        f & !(SG | GSO_SOFTWARE | GSO)
    } else if f & SG == 0 {
        f & !(GSO_SOFTWARE | GSO)
    } else if f & TSO == 0 {
        f & !TSO_ECN
    } else {
        f
    }
}

/// A device's features (Linux net_device's features, hw_features and
/// wanted_features)
pub struct DevFeatures {
    /// Those that can be changed
    hw: u64,
    /// Of those, the ones asked for; what `fix` took is back once it can
    /// be. Written under RTNL.
    wanted: AtomicU64,
    /// Those in use: written under RTNL, read by any sender, for which
    /// each value is a right one
    active: AtomicU64,
}

impl DevFeatures {
    /// `can`: what the device can do, `fixed`: of that, what cannot be
    /// turned off. The stack's own segmentation is always there to ask
    /// for (Linux register_netdevice, NETIF_F_SOFT_FEATURES).
    pub fn new(can: u64, fixed: u64) -> Self {
        let can = can | GSO;
        let hw = can & ALL & !fixed | GSO;
        Self {
            hw,
            wanted: AtomicU64::new(can & hw),
            active: AtomicU64::new(fix(can)),
        }
    }

    pub fn active(&self) -> u64 {
        self.active.load(Ordering::Relaxed)
    }

    pub fn hw(&self) -> u64 {
        self.hw
    }

    pub fn wanted(&self) -> u64 {
        self.wanted.load(Ordering::Relaxed)
    }

    /// Ask for `val` of the features in `mask`, as far as they can be
    /// changed: true if those in use did change (Linux
    /// __netdev_update_features)
    pub fn want(&self, _rtnl: &RtnlGuard, val: u64, mask: u64) -> bool {
        self.change(val, mask)
    }

    fn change(&self, val: u64, mask: u64) -> bool {
        let mask = mask & self.hw;
        let wanted = self.wanted() & !mask | val & mask;
        self.wanted.store(wanted, Ordering::Relaxed);
        let old = self.active();
        let new = fix(old & !self.hw | wanted);
        self.active.store(new, Ordering::Relaxed);
        new != old
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_by_bit() {
        assert_eq!((ALL | GSO).trailing_ones() as usize, NAMES.len());
        assert_eq!(NAMES[TSO.trailing_zeros() as usize], "tx-tcp-segmentation");
        assert_eq!(
            NAMES[GSO.trailing_zeros() as usize],
            "tx-generic-segmentation"
        );
    }

    #[test]
    fn fixed() {
        assert_eq!(fix(SG | TSO | RXCSUM), RXCSUM);
        assert_eq!(fix(HW_CSUM | TSO), HW_CSUM);
        assert_eq!(fix(u64::MAX), ALL | GSO);
        assert_eq!(fix(SG | HW_CSUM | TSO_ECN), SG | HW_CSUM);
    }

    #[test]
    fn changes_come_back() {
        let d = DevFeatures::new(ALL, SG | HW_CSUM | RXCSUM);
        assert_eq!(d.hw(), GSO_SOFTWARE | GSO);
        // What cannot be changed stays
        assert!(!d.change(0, SG));
        assert!(d.change(0, TSO));
        assert_eq!(d.active() & (TSO | TSO_ECN), 0);
        // TSO_ECN was only taken away with TSO: it is still wanted
        assert!(d.change(TSO, TSO));
        assert_eq!(d.active(), ALL | GSO);

        let d = DevFeatures::new(ALL, 0);
        assert!(d.change(0, SG));
        assert_eq!(d.active(), HW_CSUM | RXCSUM);
        // Wanted, but not to be had now
        assert!(!d.change(TSO, TSO));
        assert!(d.change(SG, SG));
        assert_eq!(d.active(), ALL | GSO);

        // A device that can do nothing has nothing to change but GSO
        let d = DevFeatures::new(0, 0);
        assert_eq!((d.hw(), d.active()), (GSO, 0));
        assert!(!d.change(GSO, GSO));
    }
}
