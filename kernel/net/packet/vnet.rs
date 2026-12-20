//! PACKET_VNET_HDR: a struct virtio_net_hdr before each frame (Linux
//! af_packet.c packet_rcv_vnet, packet_snd_vnet_parse,
//! include/linux/virtio_net.h virtio_net_hdr_to_skb / _from_skb)
//!
//! Received frames get a header describing their checksum and GSO
//! state; sent frames bring one, validated as Linux, which becomes the
//! skb's: the checksum is left to the device and a frame longer than one
//! segment is a GSO skb, `dodgy` until `net/gso.rs` checked its headers
//! (`dev::dev_queue_xmit`), as the sender may have written anything.

use crate::net::csum::Summed;
use crate::net::dev::Tap;
use crate::net::ethernet::{ETH_HLEN, PktType};
use crate::net::gso::{Gso, GsoType, TCP_MIN_GSO_SIZE};
use crate::net::skb::SkBuff;
use crate::net::skb::data::View;
use crate::util::error::KernelError;

/// sizeof(struct virtio_net_hdr), sizeof(struct
/// virtio_net_hdr_mrg_rxbuf)
pub const VNET_HDR_LEN: usize = 10;
pub const VNET_HDR_MRG_LEN: usize = 12;

const ETH_P_IP: u16 = 0x0800;
const F_NEEDS_CSUM: u8 = 1;
const F_DATA_VALID: u8 = 2;
const GSO_NONE: u8 = 0;
const GSO_TCPV4: u8 = 1;
const GSO_UDP: u8 = 3;
const GSO_TCPV6: u8 = 4;
const GSO_UDP_L4: u8 = 5;
const GSO_ECN: u8 = 0x80;
/// Linux GSO_BY_FRAGS, UDP_MAX_SEGMENTS
const GSO_BY_FRAGS: u16 = 0xffff;
const UDP_MAX_SEGMENTS: usize = 128;

/// struct virtio_net_hdr (little-endian fields: virtio 1.0, and
/// Linux's legacy endianness on x86-64 and arm64)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VnetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VnetHdr {
    pub fn parse(b: &[u8]) -> Self {
        let w = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        Self {
            flags: b[0],
            gso_type: b[1],
            hdr_len: w(2),
            gso_size: w(4),
            csum_start: w(6),
            csum_offset: w(8),
        }
    }

    /// The header and, for the 12-byte form, num_buffers 0
    pub fn bytes(&self) -> [u8; VNET_HDR_MRG_LEN] {
        let mut b = [0u8; VNET_HDR_MRG_LEN];
        b[0] = self.flags;
        b[1] = self.gso_type;
        b[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        b[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        b[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        b[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
        b
    }
}

/// Linux virtio_net_hdr_from_skb (has_data_valid) of a tapped frame
pub fn from_tap(t: &Tap<'_>) -> VnetHdr {
    let mut h = VnetHdr::default();
    if t.gso.is_gso() {
        // "This is a hint as to how much should be linear"
        h.hdr_len = t.frame.head().len() as u16;
        h.gso_size = t.gso.size;
        h.gso_type = match t.gso.ty {
            GsoType::UdpL4 => GSO_UDP_L4,
            _ => GSO_TCPV4,
        } | if t.gso.ecn { GSO_ECN } else { 0 };
    }
    match (t.ip_summed, t.csum_start) {
        (Summed::Partial(off), Some(start)) => {
            h.flags = F_NEEDS_CSUM;
            h.csum_start = start as u16;
            h.csum_offset = off;
        }
        (Summed::Unnecessary, _) if t.pkt_type != PktType::Outgoing => h.flags = F_DATA_VALID,
        _ => {}
    }
    h
}

/// Linux __packet_snd_vnet_parse: hdr_len covers the checksum field;
/// EINVAL past the frame of `len` bytes
pub fn snd_parse(h: &mut VnetHdr, len: usize) -> Result<(), KernelError> {
    let csum_end = u32::from(h.csum_start) + u32::from(h.csum_offset) + 2;
    if h.flags & F_NEEDS_CSUM != 0 && csum_end > u32::from(h.hdr_len) {
        // Linux __cpu_to_virtio16: truncated to 16 bits
        h.hdr_len = csum_end as u16;
    }
    if usize::from(h.hdr_len) > len {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// The IPv4 transport header offset and protocol of a frame
fn ipv4_thoff(frame: View<'_>) -> Option<(usize, u8)> {
    let ip: [u8; 20] = frame.bytes(ETH_HLEN)?;
    if frame.be16(12)? != ETH_P_IP || ip[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0xf) * 4;
    if ihl < 20 || ETH_HLEN + ihl > frame.len() {
        return None;
    }
    Some((ETH_HLEN + ihl, ip[9]))
}

/// Linux virtio_net_hdr_to_skb on a frame from its link header, whose
/// headers it brings into the head: EINVAL for what Linux refuses, and
/// for UFO and IPv6 TCP frames longer than one segment, which hk cannot
/// cut up
pub fn to_skb(h: &VnetHdr, skb: &mut SkBuff) -> Result<(), KernelError> {
    let inval = Err(KernelError::InvalidArgument);
    let len = skb.len();
    let mut nh_min_len = 20usize;
    let (mut thlen, mut ip_proto) = (0usize, 0u8);
    if h.gso_type != GSO_NONE {
        (thlen, ip_proto) = match h.gso_type & !GSO_ECN {
            GSO_TCPV4 => (20, 6),
            GSO_TCPV6 => {
                nh_min_len = 40;
                (20, 6)
            }
            GSO_UDP | GSO_UDP_L4 => (8, 17),
            _ => return inval,
        };
        if h.gso_size == 0 {
            return inval;
        }
    }
    let mut p_off = 0;
    let mut partial = None;
    if h.flags & F_NEEDS_CSUM != 0 {
        let start = usize::from(h.csum_start);
        let off = usize::from(h.csum_offset);
        let needed = start + thlen.max(off + 2);
        if !skb.may_pull(needed) {
            return inval;
        }
        p_off = nh_min_len.max(start) + thlen;
        if !skb.may_pull(p_off) {
            return inval;
        }
        partial = Some((start, off));
    } else if h.gso_type != GSO_NONE {
        // Linux probes the flow (skb_flow_dissect_flow_keys_basic)
        let Some((thoff, proto)) = ipv4_thoff(skb.view()) else {
            return inval;
        };
        p_off = thoff + thlen;
        if proto != ip_proto || !skb.may_pull(p_off) {
            return inval;
        }
    }
    if h.gso_type != GSO_NONE {
        let mut size = h.gso_size;
        let gso_size = usize::from(size);
        let mut nh_off = p_off;
        match h.gso_type & !GSO_ECN {
            GSO_UDP => nh_off -= thlen,
            GSO_UDP_L4
                if h.flags & F_NEEDS_CSUM == 0
                    || h.csum_offset != 6
                    || len - p_off > gso_size * UDP_MAX_SEGMENTS
                    || h.gso_type & GSO_ECN != 0 =>
            {
                return inval;
            }
            GSO_TCPV4 | GSO_TCPV6 => {
                if partial.is_some_and(|(_, off)| off != 16) {
                    return inval;
                }
                size = size.max(TCP_MIN_GSO_SIZE);
            }
            _ => {}
        }
        if size == GSO_BY_FRAGS {
            return inval;
        }
        // "Too small packets are not really GSO ones"
        if len - nh_off > usize::from(size) {
            let ty = match h.gso_type & !GSO_ECN {
                GSO_TCPV4 => GsoType::Tcp4,
                GSO_UDP_L4 => GsoType::UdpL4,
                _ => return inval,
            };
            skb.gso = Gso {
                ty,
                size,
                segs: 0,
                ecn: h.gso_type & GSO_ECN != 0,
                dodgy: true,
            };
        }
    }
    if let Some((start, off)) = partial {
        skb.csum_partial_at(start, off as u16);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(flags: u8, gso: u8, hdr_len: u16, gso_size: u16, start: u16, off: u16) -> VnetHdr {
        VnetHdr {
            flags,
            gso_type: gso,
            hdr_len,
            gso_size,
            csum_start: start,
            csum_offset: off,
        }
    }

    #[test]
    fn parse_bytes() {
        let h = hdr(1, 0, 34, 0, 34, 6);
        assert_eq!(VnetHdr::parse(&h.bytes()), h);
    }

    #[test]
    fn snd_parse_rules() {
        let mut h = hdr(F_NEEDS_CSUM, 0, 0, 0, 34, 6);
        assert_eq!(snd_parse(&mut h, 60), Ok(()));
        assert_eq!(h.hdr_len, 42);
        let mut h = hdr(F_NEEDS_CSUM, 0, 0, 0, 34, 6);
        assert_eq!(snd_parse(&mut h, 41), Err(KernelError::InvalidArgument));
        let mut h = hdr(0, 0, 61, 0, 0, 0);
        assert_eq!(snd_parse(&mut h, 60), Err(KernelError::InvalidArgument));
    }

    /// An Ethernet + IPv4 + UDP frame with `n` payload bytes
    fn udp_frame(n: usize) -> alloc::vec::Vec<u8> {
        let mut f = alloc::vec![0u8; 42 + n];
        f[12] = 8;
        f[14] = 0x45;
        f[23] = 17;
        f
    }

    fn skb(f: &[u8]) -> alloc::boxed::Box<SkBuff> {
        let mut s = SkBuff::alloc_tx(f.len(), crate::mm::page_alloc::Gfp::KERNEL).unwrap();
        s.put_slice(f).unwrap();
        s
    }

    #[test]
    fn to_skb_rules() {
        let e = Err(KernelError::InvalidArgument);
        let f = skb(&udp_frame(10));
        let bad = |h: VnetHdr, f: &SkBuff| assert_eq!(to_skb(&h, &mut skb(f.head())), e);
        bad(hdr(0, 9, 0, 100, 0, 0), &f);
        bad(hdr(0, GSO_UDP_L4, 0, 0, 0, 0), &f);
        // checksum field past the frame
        bad(hdr(F_NEEDS_CSUM, 0, 0, 0, 34, 50), &f);
        // a UDP checksum is left to the device
        let mut s = skb(f.head());
        assert_eq!(to_skb(&hdr(F_NEEDS_CSUM, 0, 0, 0, 34, 6), &mut s), Ok(()));
        assert_eq!(
            (s.ip_summed, s.csum_start()),
            (Summed::Partial(6), Some(34))
        );
        assert!(s.checksum_help());
        assert_eq!(s.head()[40..42], [0xff, 0xff]);
        // A frame within one segment is not a GSO skb; beyond it is one,
        // its headers unchecked
        let f = skb(&udp_frame(100));
        let mut s = skb(f.head());
        assert_eq!(
            to_skb(&hdr(F_NEEDS_CSUM, GSO_UDP_L4, 0, 1000, 34, 6), &mut s),
            Ok(())
        );
        assert!(!s.gso.is_gso());
        assert_eq!(
            to_skb(&hdr(F_NEEDS_CSUM, GSO_UDP_L4, 0, 50, 34, 6), &mut s),
            Ok(())
        );
        assert!(s.gso.ty == GsoType::UdpL4 && s.gso.size == 50 && s.gso.dodgy);
        // UDP_L4 needs its checksum left to the device; UFO longer than a
        // segment is refused
        bad(hdr(0, GSO_UDP_L4, 0, 50, 0, 0), &f);
        bad(hdr(F_NEEDS_CSUM, GSO_UDP, 0, 50, 34, 6), &f);
        // TCPV4: the protocol must match without NEEDS_CSUM, the field
        // with it
        bad(hdr(0, GSO_TCPV4, 0, 1000, 0, 0), &f);
        bad(hdr(F_NEEDS_CSUM, GSO_TCPV4, 0, 50, 34, 6), &f);
    }

    /// A frame with only its Ethernet header in the head is checked as a
    /// linear one, its other headers brought there
    #[test]
    fn to_skb_paged() {
        let f = udp_frame(5000);
        let mut pf = crate::mm::page_frag::PageFrag::new();
        for flags in [0, F_NEEDS_CSUM] {
            let mut s = skb(&f[..ETH_HLEN]);
            assert!(s.append_frags(&mut pf, &f[ETH_HLEN..]));
            let gso = if flags == 0 { GSO_NONE } else { GSO_UDP_L4 };
            assert_eq!(to_skb(&hdr(flags, gso, 0, 1000, 34, 6), &mut s), Ok(()));
            assert_eq!(s.gso.is_gso(), flags != 0);
            assert!(flags == 0 || (s.headlen() >= 42 && s.csum_start() == Some(34)));
            assert_eq!(s.len(), f.len());
            let mut b = alloc::vec![0; f.len()];
            assert!(s.view().copy_bits(0, &mut b) && b == f);
        }
        // The protocol read from a fragment, and a frame too short
        let mut s = skb(&f[..ETH_HLEN]);
        assert!(s.append_frags(&mut pf, &f[ETH_HLEN..]));
        let e = Err(KernelError::InvalidArgument);
        assert_eq!(to_skb(&hdr(0, GSO_TCPV4, 0, 1000, 0, 0), &mut s), e);
        let h = hdr(F_NEEDS_CSUM, 0, 0, 0, 5041, 0);
        assert_eq!(to_skb(&h, &mut s), e);
    }
}
