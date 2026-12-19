//! What a device can do for its sender and its receiver (Linux
//! netdev_features_t, the NETIF_F_* bits hk has a use for)

/// Takes skbs with fragments (NETIF_F_SG)
pub const SG: u64 = 1 << 0;
/// Finishes any checksum described by its start and field
/// (NETIF_F_HW_CSUM)
pub const HW_CSUM: u64 = 1 << 1;
/// Verifies received checksums (NETIF_F_RXCSUM)
pub const RXCSUM: u64 = 1 << 2;

/// Every bit a driver may announce
pub const ALL: u64 = SG | HW_CSUM | RXCSUM;

/// `f` as a device may have it (Linux netdev_fix_features): unknown bits
/// go, and so does SG without a checksum, as copying a user's data
/// computes it on the way
pub const fn fix(f: u64) -> u64 {
    let f = f & ALL;
    if f & HW_CSUM == 0 { f & !SG } else { f }
}
