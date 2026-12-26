//! The 64-bit string hash the kernel and modules share. It makes
//! lockdep class keys: a lock class is keyed by where its lock was made
//! (Linux: the address of a static lock_class_key), and a module hashes
//! its own locations.

/// FNV-1a's 64-bit offset basis: the `h` of a new hash
pub const FNV1A_64_INIT: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x100_0000_01b3;

/// `h` extended over `bytes` (64-bit FNV-1a)
#[must_use]
pub fn fnv1a_64(h: u64, bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(h, |h, &b| (h ^ u64::from(b)).wrapping_mul(FNV1A_64_PRIME))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reference vectors of the FNV authors
    #[test]
    fn known_values() {
        assert_eq!(fnv1a_64(FNV1A_64_INIT, b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a_64(FNV1A_64_INIT, b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a_64(FNV1A_64_INIT, b"foobar"), 0x8594_4171_f739_67e8);
        let h = fnv1a_64(FNV1A_64_INIT, b"foo");
        assert_eq!(fnv1a_64(h, b"bar"), fnv1a_64(FNV1A_64_INIT, b"foobar"));
    }
}
