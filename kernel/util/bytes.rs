//! Bounds-checked little-, big-, and native-endian integer readers over byte slices.
//!
//! All readers return `None` when `off` is past the end of `b` or fewer bytes
//! than the integer width remain, so callers parsing disk, device, firmware, or
//! user buffers never panic on short slices.

macro_rules! reader {
    ($(#[$meta:meta])* $name:ident, $ty:ty, $conv:ident) => {
        $(#[$meta])*
        #[inline]
        pub fn $name(b: &[u8], off: usize) -> Option<$ty> {
            b.get(off..)?.first_chunk().map(|a| <$ty>::$conv(*a))
        }
    };
}

reader!(le16, u16, from_le_bytes);
reader!(le32, u32, from_le_bytes);
reader!(le64, u64, from_le_bytes);
reader!(
    #[cfg(test)]
    be16,
    u16,
    from_be_bytes
);
reader!(
    #[cfg_attr(
        all(target_arch = "x86_64", not(test)),
        expect(dead_code, reason = "aarch64 only")
    )]
    be32,
    u32,
    from_be_bytes
);
reader!(
    #[cfg_attr(
        all(target_arch = "x86_64", not(test)),
        expect(dead_code, reason = "aarch64 only")
    )]
    be64,
    u64,
    from_be_bytes
);
reader!(ne16, u16, from_ne_bytes);
reader!(ne32, u32, from_ne_bytes);
reader!(ne64, u64, from_ne_bytes);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_and_be_bounds() {
        let buf = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(le16(&buf, 0), Some(0x0201));
        assert_eq!(be16(&buf, 0), Some(0x0102));
        assert_eq!(le32(&buf, 4), Some(0x0807_0605));
        assert_eq!(be32(&buf, 4), Some(0x0506_0708));
        assert_eq!(le64(&buf, 0), Some(0x0807_0605_0403_0201));
        assert_eq!(be64(&buf, 0), Some(0x0102_0304_0506_0708));
        assert_eq!(ne32(&buf, 0), Some(u32::from_ne_bytes([1, 2, 3, 4])));
        assert_eq!(ne64(&buf, 0), Some(u64::from_ne_bytes(buf)));

        // Short slices and overflowing offsets return None without panicking.
        assert_eq!(le16(&buf, 7), None);
        assert_eq!(be32(&buf, 5), None);
        assert_eq!(le64(&buf, 1), None);
        assert_eq!(be64(&buf, usize::MAX), None);
    }
}
