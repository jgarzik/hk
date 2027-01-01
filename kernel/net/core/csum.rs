//! The Internet checksum (Linux lib/checksum.c, skb_checksum)
//!
//! A one's complement sum of 16-bit words does not depend on their byte
//! order (RFC 1071): it is taken in the machine's order, 32 bits at a
//! time, and turned into network order at the end. A piece that starts
//! at an odd offset of the packet has its sum's bytes swapped (Linux
//! csum_block_add).
//!
//! ## Who sums
//!
//! A sender to a device that can do it leaves the transport checksum
//! undone ([`Summed::Partial`], Linux CHECKSUM_PARTIAL): the field holds
//! the folded pseudo header sum, and the device adds the bytes from the
//! skb's checksum mark to its end. `dev::validate_xmit_skb` does it
//! instead for a device that cannot (`SkBuff::checksum_help`), and so
//! does IP before it fragments. A partial skb that loops back, through
//! lo or a veth pair, never left memory: its receiver takes it as right.

use crate::net::core::skb::SkBuff;
use crate::net::core::skb_data::View;

/// What is known of an skb's transport checksum (Linux ip_summed)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Summed {
    /// Nothing: complete when sent, to be verified when received
    #[default]
    None,
    /// Left to the device: the field's offset from the checksum mark
    /// (Linux csum_offset)
    Partial(u16),
    /// Checksum already verified or unnecessary (Linux CHECKSUM_UNNECESSARY)
    Unnecessary,
}

impl SkBuff {
    /// The data start at a transport header whose checksum field, `off`
    /// bytes in, holds its pseudo header's sum: the rest is left to the
    /// device (Linux CHECKSUM_PARTIAL, as __tcp_v4_send_check sets it)
    pub fn csum_partial(&mut self, off: u16) {
        self.csum_partial_at(0, off);
    }

    /// [`Self::csum_partial`] for a transport header `th` bytes into
    /// the data
    pub fn csum_partial_at(&mut self, th: usize, off: u16) {
        self.mark_csum(th);
        self.ip_summed = Summed::Partial(off);
    }

    /// Where the checksum left to the device starts in the frame, its
    /// link header being at or before the data
    pub fn csum_from_mac(&self) -> Option<usize> {
        match self.ip_summed {
            Summed::Partial(_) => self.d_csum_from_mac(),
            _ => None,
        }
    }

    /// The receiver need not verify the checksum of the header at its
    /// data (Linux skb_csum_unnecessary)
    pub fn csum_unnecessary(&self) -> bool {
        match self.ip_summed {
            Summed::None => false,
            Summed::Unnecessary => true,
            Summed::Partial(_) => self.csum_start().is_some(),
        }
    }

    /// Finish a checksum left to the device (Linux skb_checksum_help);
    /// false without memory or if the field is not in the packet
    #[must_use]
    pub fn checksum_help(&mut self) -> bool {
        let Summed::Partial(off) = self.ip_summed else {
            return true;
        };
        let Some(start) = self.csum_start() else {
            return false;
        };
        let at = start + usize::from(off);
        if !self.may_pull(at + 2) {
            return false;
        }
        let sum = !csum_view(self.view().skip(start));
        // 0 would say there is none (Linux CSUM_MANGLED_0)
        let sum = if sum == 0 { 0xffff } else { sum };
        let Some(h) = self.head_mut() else {
            return false;
        };
        h[at..at + 2].copy_from_slice(&sum.to_be_bytes());
        self.ip_summed = Summed::None;
        true
    }
}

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

/// What the field of a checksum left to the device holds: the folded
/// sum `init` of the pseudo header (Linux ~tcp_v4_check(len, saddr,
/// daddr, 0))
pub const fn pseudo(init: u32) -> u16 {
    fold(init as u64)
}

/// The checksum field of a packet whose words, with a pseudo header's
/// `init`, sum to `sum` (Linux csum_fold of csum_tcpudp_nofold)
pub const fn finish(init: u32, sum: u16) -> u16 {
    !fold(init as u64 + sum as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::alloc::page_alloc::Gfp;
    use crate::mm::alloc::page_frag::PageFrag;
    use crate::net::core::skb_data::SkbData;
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

    /// A checksum left to the device, finished in software, is the one
    /// computed at once, with the payload in fragments and the header in
    /// a head a clone shares (the clone's field stays); a field outside
    /// the packet is refused
    #[test]
    fn help_finishes_partial() {
        use crate::net::inet::ipv4::{Ipv4Addr, pseudo_header_checksum};
        let (a, b) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let mut p = PageFrag::new();
        for n in [0usize, 1, 7, 1000] {
            let mut s = SkBuff::alloc_tx(20, Gfp::KERNEL).unwrap();
            s.put(20).unwrap().fill(0x35);
            p.refill(Gfp::KERNEL).unwrap();
            let f: Result<_, ()> = p.fill(n, |d| {
                d.iter_mut().zip(0..).for_each(|(d, i)| *d = i as u8);
                Ok(n)
            });
            if let Some(f) = f.unwrap() {
                assert!(s.add_frag(f, Gfp::KERNEL).is_ok());
            }
            let init = pseudo_header_checksum(a, b, 6, (20 + n) as u16);
            s.head_mut().unwrap()[16..18].fill(0);
            let want = finish(init, csum_view(s.view()));
            s.head_mut().unwrap()[16..18].copy_from_slice(&pseudo(init).to_be_bytes());
            s.csum_partial(16);
            s.push(20).unwrap().fill(0xee);
            assert_eq!(s.csum_start(), Some(20));
            let c = s.clone_gfp(Gfp::KERNEL).unwrap();
            assert!(s.checksum_help());
            assert_eq!(s.view().be16(36), Some(want));
            assert_eq!(c.view().be16(36), Some(pseudo(init)));
            assert_eq!(
                (s.ip_summed, c.ip_summed),
                (Summed::None, Summed::Partial(16))
            );
            s.pull(20).unwrap();
            assert_eq!(finish(init, csum_view(s.view())), 0);
        }
        let mut s = SkBuff::alloc_tx(20, Gfp::KERNEL).unwrap();
        s.put(20).unwrap().fill(0);
        s.csum_partial(19);
        assert!(!s.checksum_help());
        assert_eq!(s.head(), [0; 20]);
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
