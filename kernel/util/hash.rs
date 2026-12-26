//! Fast multiplicative hashes of words and pointers (Linux
//! include/linux/hash.h)

/// Linux GOLDEN_RATIO_32: 2^32 over the golden ratio, negated
pub const GOLDEN_RATIO_32: u32 = 0x61C8_8647;
/// Linux GOLDEN_RATIO_64
pub const GOLDEN_RATIO_64: u64 = 0x61C8_8646_80B5_83EB;

const _: () = assert!(usize::BITS == 64, "hash_long is hash_64");

/// The top `bits` bits of `val` times the golden ratio (Linux hash_32);
/// 0 for a table of one bucket
#[inline]
pub fn hash_32(val: u32, bits: u32) -> u32 {
    val.wrapping_mul(GOLDEN_RATIO_32)
        .checked_shr(32u32.saturating_sub(bits))
        .unwrap_or(0)
}

/// Linux hash_64: as [`hash_32`], of a 64-bit value
#[inline]
pub fn hash_64(val: u64, bits: u32) -> u32 {
    let h = val
        .wrapping_mul(GOLDEN_RATIO_64)
        .checked_shr(64u32.saturating_sub(bits))
        .unwrap_or(0);
    // Truncation intended: Linux returns the low 32 bits of at most `bits`
    h as u32
}

/// Linux hash_long: [`hash_64`] of a machine word (hash_ptr: of an
/// address)
#[inline]
pub fn hash_long(val: usize, bits: u32) -> u32 {
    hash_64(val as u64, bits)
}

/// An address folded to 32 bits (Linux hash32_ptr)
#[inline]
pub fn hash32_ptr<T>(p: *const T) -> u32 {
    let v = p.addr() as u64;
    // Truncation intended: the fold
    (v ^ (v >> 32)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values computed from Linux's hash.h definitions
    #[test]
    fn known_values() {
        assert_eq!(hash_32(1, 8), 0x61);
        assert_eq!(hash_32(0xdead_beef, 10), 0x1b7);
        assert_eq!(hash_64(1, 8), 0x61);
        assert_eq!(hash_64(0xdead_beef_cafe_babe, 20), 0xf1136);
        assert_eq!(hash_long(1, 8), hash_64(1, 8));
    }

    #[test]
    fn range_and_edges() {
        for bits in 1..=32 {
            for v in [0u32, 1, 0x8000_0000, u32::MAX] {
                assert!(u64::from(hash_32(v, bits)) < 1u64 << bits);
                assert!(u64::from(hash_64(u64::from(v) << 17, bits)) < 1u64 << bits);
            }
        }
        // One bucket: index 0
        assert_eq!(hash_32(u32::MAX, 0), 0);
        assert_eq!(hash_64(u64::MAX, 0), 0);
        assert_eq!(hash_32(7, 32), 7u32.wrapping_mul(GOLDEN_RATIO_32));
    }

    #[test]
    fn pointers() {
        let p = core::ptr::without_provenance::<u8>(0xffff_8000_1234_5678);
        assert_eq!(hash32_ptr(p), 0xffff_8000 ^ 0x1234_5678);
    }
}
