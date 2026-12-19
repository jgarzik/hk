//! What a device can do for its sender and its receiver (Linux
//! netdev_features_t, the NETIF_F_* bits hk has a use for)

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
/// its own checksum and is made of fragments. With both, the stack's own
/// segmentation is there too (register_netdevice, NETIF_F_SOFT_FEATURES)
pub const fn fix(f: u64) -> u64 {
    let f = f & ALL;
    if f & HW_CSUM == 0 {
        f & !(SG | GSO_SOFTWARE)
    } else if f & SG == 0 {
        f & !GSO_SOFTWARE
    } else {
        f | GSO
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
    }
}
