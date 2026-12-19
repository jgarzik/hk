//! The Internet checksum (Linux lib/checksum.c, skb_checksum)
//!
//! A one's complement sum of 16-bit words does not depend on their byte
//! order (RFC 1071): it is taken in the machine's order, 32 bits at a
//! time, and turned into network order at the end. A piece that starts
//! at an odd offset of the packet has its sum's bytes swapped (Linux
//! csum_block_add).

use crate::net::skb::data::View;

/// Add up to 16 bits, carries around
const fn fold(mut sum: u64) -> u16 {
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff) + (sum >> 16 & 0xffff) + (sum >> 32);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    sum as u16
}

/// The sum of `d`'s words in the machine's byte order, an odd last byte
/// padded with a zero after it
fn sum(d: &[u8]) -> u16 {
    // No carry is lost: a slice has fewer than 2^32 words
    let (words, rest) = d.as_chunks::<4>();
    let mut s: u64 = words
        .iter()
        .map(|w| u64::from(u32::from_ne_bytes(*w)))
        .sum();
    let (halves, last) = rest.as_chunks::<2>();
    for h in halves {
        s += u64::from(u16::from_ne_bytes(*h));
    }
    if let [b] = last {
        s += u64::from(u16::from_ne_bytes([*b, 0]));
    }
    fold(s)
}

/// The sum of `d`'s big-endian words, folded, not complemented (Linux
/// csum_partial + csum_fold)
pub fn csum(d: &[u8]) -> u16 {
    u16::from_be(sum(d))
}

/// [`csum`] of a packet or a part of it, wherever its bytes lie (Linux
/// skb_checksum)
pub fn csum_view(v: View<'_>) -> u16 {
    let (mut s, mut odd) = (0u64, false);
    for d in v.pieces() {
        let p = sum(d);
        s += u64::from(if odd { p.swap_bytes() } else { p });
        odd ^= d.len() & 1 != 0;
    }
    u16::from_be(fold(s))
}

/// The checksum field of a packet whose words, with a pseudo header's
/// `init`, sum to `sum` (Linux csum_fold of csum_tcpudp_nofold)
pub const fn finish(init: u32, sum: u16) -> u16 {
    !fold(init as u64 + sum as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::page_alloc::Gfp;
    use crate::mm::page_frag::PageFrag;
    use crate::net::skb::data::SkbData;
    use alloc::vec::Vec;

    /// RFC 1071, word by word
    fn model(d: &[u8]) -> u16 {
        let mut s = 0u64;
        for w in d.chunks(2) {
            s += u64::from(w[0]) << 8 | u64::from(*w.get(1).unwrap_or(&0));
        }
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        s as u16
    }

    #[test]
    fn matches_rfc_1071() {
        let d: Vec<u8> = (0..70000u32).map(|i| (i * 31 >> 3) as u8).collect();
        for n in (0..40).chain([1499, 1500, 65535, 70000]) {
            assert_eq!(csum(&d[..n]), model(&d[..n]), "{n} bytes");
        }
        let ones = alloc::vec![0xffu8; 70000];
        assert_eq!(csum(&ones), 0xffff);
        assert_eq!(csum(&[0; 64]), 0);
        assert_eq!(finish(0x1_fffe, 0xffff), 0);
    }

    /// Pieces of odd length sum as the bytes in one piece do
    #[test]
    fn odd_pieces() {
        let d: Vec<u8> = (0..4000u32).map(|i| (i * 7 + 3) as u8).collect();
        let (mut p, mut q) = (PageFrag::new(), PageFrag::new());
        let mut s = SkbData::alloc(0, 33, Gfp::KERNEL).unwrap();
        s.put(33).unwrap().copy_from_slice(&d[..33]);
        let mut at = 33;
        for (i, n) in [1usize, 700, 1, 1, 999, 2, 13].into_iter().enumerate() {
            let w = if i % 2 == 0 { &mut p } else { &mut q };
            w.refill(Gfp::KERNEL).unwrap();
            let f: Result<_, ()> = w.fill(n, |b| {
                b.copy_from_slice(&d[at..at + n]);
                Ok(n)
            });
            assert!(s.add_frag(f.unwrap().unwrap(), Gfp::KERNEL).is_ok());
            at += n;
        }
        assert_eq!(s.nr_frags(), 7);
        for (off, n) in [
            (0, at),
            (1, at - 1),
            (20, 14),
            (33, 1),
            (34, 701),
            (5, 1000),
        ] {
            let v = s.view().skip(off).first(n);
            assert_eq!(csum_view(v), model(&d[off..off + n]), "{off}+{n}");
        }
    }
}
