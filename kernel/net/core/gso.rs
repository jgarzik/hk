//! Generic segmentation offload (Linux net/core/gso.c, inet_gso_segment,
//! tcp4_gso_segment, __udp_gso_segment)
//!
//! A sender hands down one skb that stands for several packets: one set
//! of headers, the payload of all, and in [`Gso`] the payload each
//! packet gets. It crosses the stack once. A device that can cut it up
//! (`features::TSO`, `features::GSO_UDP_L4`), and lo and veth, whose
//! receiver takes it whole, get it as it is; for any other,
//! `dev::dev_queue_xmit` calls [`segment`] last of all.
//!
//! ## What is trusted
//!
//! TCP and UDP sockets build their own headers. A packet socket's, and
//! a device's, may say anything ([`Gso::dodgy`], Linux SKB_GSO_DODGY):
//! [`headers`] pulls and bounds-checks each header, the TCP data offset
//! included, before it counts segments, and no dodgy skb reaches a
//! device before it did. Segments are counted from the payload, never
//! taken from the skb's word, and a count past 16 bits is refused.
//!
//! ## What a segment is
//!
//! An skb of its own: the headers copied into its own head, then its
//! part of the payload, by reference if the device takes fragments. The
//! IP length, ID (one each, counting up) and checksum, the TCP sequence
//! number or the UDP length, and the pseudo header's checksum are its
//! own; FIN and PSH stay with the last segment, CWR with the first. Each
//! is charged to the sending socket by itself (`wmem::Charge::another`).

use alloc::boxed::Box;

use super::csum::{Summed, pseudo};
use super::features;
use super::skb::{SkBuff, SkbHead};
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::inet::ipv4::{IP_HLEN_MIN, IPPROTO_TCP, IPPROTO_UDP, Ipv4Addr, ip_checksum};
use crate::net::inet6::ipv6::{IPV6_HLEN, Ipv6Addr, NEXTHDR_UDP};
use crate::util::error::KernelError;

/// Smallest payload of a TCP segment (Linux TCP_MIN_GSO_SIZE): with it
/// no packet has more segments than 16 bits count
pub const TCP_MIN_GSO_SIZE: u16 = 8;

const TCP_HLEN: usize = 20;
const UDP_HLEN: usize = 8;
/// Link, IP and TCP header at their longest
const HDR_MAX: usize = 14 + 60 + 60;

/// What cuts the skb up (Linux gso_type)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GsoType {
    /// Not a GSO skb
    #[default]
    None,
    /// TCP over IPv4 (SKB_GSO_TCPV4)
    Tcp4,
    /// UDP datagrams (SKB_GSO_UDP_L4)
    UdpL4,
}

/// The packets an skb stands for (Linux skb_shinfo's gso_size, gso_segs
/// and gso_type)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gso {
    pub ty: GsoType,
    /// Payload of each packet but perhaps the last; not 0 with a type
    pub size: u16,
    /// How many packets; 0 while `dodgy`
    pub segs: u16,
    /// CWR is set (SKB_GSO_TCP_ECN)
    pub ecn: bool,
    /// The headers are unchecked (SKB_GSO_DODGY)
    pub dodgy: bool,
}

impl Gso {
    /// `len` payload bytes in packets of `size` from a socket of ours;
    /// not a GSO skb if one packet holds them
    pub fn new(ty: GsoType, size: u16, len: usize) -> Self {
        match count(len, size) {
            Some(segs) if segs > 1 => Self {
                ty,
                size,
                segs,
                ..Self::default()
            },
            _ => Self::default(),
        }
    }

    pub fn is_gso(&self) -> bool {
        self.ty != GsoType::None
    }

    /// The feature a device needs to cut it up itself
    fn feature(&self) -> u64 {
        match self.ty {
            GsoType::None => 0,
            GsoType::Tcp4 if self.ecn => features::TSO | features::TSO_ECN,
            GsoType::Tcp4 => features::TSO,
            GsoType::UdpL4 => features::GSO_UDP_L4,
        }
    }
}

/// Packets of `size` payload bytes that `len` bytes make; None if 16
/// bits do not count them or `size` is 0
fn count(len: usize, size: u16) -> Option<u16> {
    if size == 0 {
        return None;
    }
    u16::try_from(len.div_ceil(usize::from(size))).ok()
}

/// Where a GSO skb's headers are, all in the linear part
#[derive(Clone, Copy, Debug)]
pub struct Hdrs {
    /// The transport header's offset
    pub th: usize,
    /// The payload's offset
    pub len: usize,
}

/// Check the headers of `skb`, whose IPv4 header is `nhoff` bytes into
/// its data, against its GSO type, and pull them into the linear part;
/// EINVAL if they are not whole or the payload is no longer than one
/// packet's (Linux inet_gso_segment, tcp_gso_segment)
pub fn headers(skb: &mut SkBuff, nhoff: usize) -> Result<Hdrs, KernelError> {
    let bad = KernelError::InvalidArgument;
    let (proto, min) = match skb.gso.ty {
        GsoType::Tcp4 => (IPPROTO_TCP, TCP_HLEN),
        GsoType::UdpL4 => (IPPROTO_UDP, UDP_HLEN),
        GsoType::None => return Err(bad),
    };
    if !skb.may_pull(nhoff + 1) {
        return Err(bad);
    }
    let th = match skb.head()[nhoff] >> 4 {
        4 => {
            if !skb.may_pull(nhoff + IP_HLEN_MIN) {
                return Err(bad);
            }
            let ip = &skb.head()[nhoff..];
            let ihl = usize::from(ip[0] & 0xf) * 4;
            if ihl < IP_HLEN_MIN || ip[9] != proto {
                return Err(bad);
            }
            nhoff + ihl
        }
        6 if skb.gso.ty == GsoType::UdpL4 => {
            if !skb.may_pull(nhoff + IPV6_HLEN) {
                return Err(bad);
            }
            let ip = &skb.head()[nhoff..];
            if ip[6] != NEXTHDR_UDP {
                return Err(bad);
            }
            nhoff + IPV6_HLEN
        }
        _ => return Err(bad),
    };
    if !skb.may_pull(th + min) {
        return Err(bad);
    }
    let thlen = match skb.gso.ty {
        GsoType::Tcp4 => usize::from(skb.head()[th + 12] >> 4) * 4,
        _ => UDP_HLEN,
    };
    let len = th + thlen;
    if thlen < min || len > HDR_MAX || !skb.may_pull(len) {
        return Err(bad);
    }
    // A checksum left to the device must be this header's
    if matches!(skb.ip_summed, Summed::Partial(_)) && skb.csum_start() != Some(th) {
        return Err(bad);
    }
    if skb.len() - len <= usize::from(skb.gso.size) {
        return Err(bad);
    }
    Ok(Hdrs { th, len })
}

/// Check a dodgy skb's headers and count its packets, after which it is
/// as good as one of ours (Linux: GSO_ROBUST devices reset gso_segs)
pub fn validate(skb: &mut SkBuff, nhoff: usize) -> Result<(), KernelError> {
    if !skb.gso.dodgy {
        return Ok(());
    }
    let h = headers(skb, nhoff)?;
    skb.gso.segs = count(skb.len() - h.len, skb.gso.size).ok_or(KernelError::InvalidArgument)?;
    skb.gso.dodgy = false;
    Ok(())
}

/// Each packet of the GSO skb `skb`, whose IPv4 header is `nhoff` bytes
/// into its data, fits `mtu` with its IP and transport headers (Linux
/// skb_gso_validate_network_len). It is judged by its segments, not by its
/// own length; one whose headers are not whole does not fit.
pub fn validate_network_len(skb: &mut SkBuff, nhoff: usize, mtu: usize) -> bool {
    let size = usize::from(skb.gso.size);
    headers(skb, nhoff).is_ok_and(|h| h.len - nhoff + size <= mtu)
}

/// A device with features `f` cuts `skb` up itself (Linux !netif_needs_gso)
pub fn dev_can(skb: &SkBuff, f: u64) -> bool {
    let need = skb.gso.feature();
    f & need == need && matches!(skb.ip_summed, Summed::Partial(_))
}

/// The packets a GSO `skb` stands for, in order, for a device with
/// features `f`; its IPv4 header is `nhoff` bytes into its data. An
/// error leaves nothing to send.
pub fn segment(
    skb: &mut SkBuff,
    nhoff: usize,
    f: u64,
    gfp: Gfp,
) -> Result<SkbHead<Box<SkBuff>>, KernelError> {
    let h = headers(skb, nhoff)?;
    let size = usize::from(skb.gso.size);
    let segs = count(skb.len() - h.len, skb.gso.size).ok_or(KernelError::InvalidArgument)?;
    let mut hdr = [0u8; HDR_MAX];
    let hdr = &mut hdr[..h.len];
    hdr.copy_from_slice(&skb.head()[..h.len]);
    let cut = Cut::new(hdr, nhoff, h.th, skb.gso.ty);
    let mut out = SkbHead::new();
    for i in 0..segs {
        let off = h.len + usize::from(i) * size;
        let n = size.min(skb.len() - off);
        cut.header(hdr, usize::from(i) * size, n, i, i + 1 == segs);
        let mut s = skb
            .segment(hdr, off, n, f & features::SG != 0, gfp)
            .ok_or(KernelError::OutOfMemory)?;
        if i != 0 {
            s.dst_pending_confirm = false;
        }
        s.csum_partial_at(h.th, cut.csum_off);
        if f & features::HW_CSUM == 0 && !s.checksum_help() {
            return Err(KernelError::OutOfMemory);
        }
        out.push_back(s);
    }
    Ok(out)
}

/// Network-layer fields that differ between IPv4 and IPv6 GSO segments
enum CutNet {
    V4 {
        saddr: Ipv4Addr,
        daddr: Ipv4Addr,
        id: u16,
    },
    V6 {
        saddr: Ipv6Addr,
        daddr: Ipv6Addr,
    },
}

/// What differs between the headers of a GSO skb's packets
struct Cut {
    nhoff: usize,
    th: usize,
    tcp: bool,
    net: CutNet,
    seq: u32,
    flags: u8,
    /// The checksum field's offset in the transport header
    csum_off: u16,
}

const FIN_PSH: u8 = 0x09;
const CWR: u8 = 0x80;

impl Cut {
    fn new(h: &[u8], nhoff: usize, th: usize, ty: GsoType) -> Self {
        let tcp = ty == GsoType::Tcp4;
        let be32 = |o: usize| u32::from_be_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
        let net = if h[nhoff] >> 4 == 6 {
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&h[nhoff + 8..nhoff + 24]);
            d.copy_from_slice(&h[nhoff + 24..nhoff + 40]);
            CutNet::V6 {
                saddr: Ipv6Addr::from_bytes(s),
                daddr: Ipv6Addr::from_bytes(d),
            }
        } else {
            CutNet::V4 {
                saddr: Ipv4Addr(be32(nhoff + 12)),
                daddr: Ipv4Addr(be32(nhoff + 16)),
                id: u16::from_be_bytes([h[nhoff + 4], h[nhoff + 5]]),
            }
        };
        Self {
            nhoff,
            th,
            tcp,
            net,
            seq: be32(th + 4),
            flags: if tcp { h[th + 13] } else { 0 },
            csum_off: if tcp { 16 } else { 6 },
        }
    }

    /// Make `h` the headers of packet `i`, with the `n` payload bytes
    /// from `at` on
    fn header(&self, h: &mut [u8], at: usize, n: usize, i: u16, last: bool) {
        let len = (h.len() - self.th + n) as u16;
        let tot = (h.len() - self.nhoff + n) as u16;
        let (ip, t) = h[self.nhoff..].split_at_mut(self.th - self.nhoff);
        let init = match self.net {
            CutNet::V4 { saddr, daddr, id } => {
                ip[2..4].copy_from_slice(&tot.to_be_bytes());
                // Linux inet_gso_segment: one ID each, 16 bits going round
                ip[4..6].copy_from_slice(&id.wrapping_add(i).to_be_bytes());
                ip[10..12].fill(0);
                let c = ip_checksum(ip);
                ip[10..12].copy_from_slice(&c.to_be_bytes());
                let proto = if self.tcp {
                    t[4..8].copy_from_slice(&self.seq.wrapping_add(at as u32).to_be_bytes());
                    let mut fl = self.flags;
                    if !last {
                        fl &= !FIN_PSH;
                    }
                    if i != 0 {
                        fl &= !CWR;
                    }
                    t[13] = fl;
                    IPPROTO_TCP
                } else {
                    t[4..6].copy_from_slice(&len.to_be_bytes());
                    IPPROTO_UDP
                };
                crate::net::inet::ipv4::pseudo_header_checksum(saddr, daddr, proto, len)
            }
            CutNet::V6 { saddr, daddr } => {
                ip[4..6].copy_from_slice(&len.to_be_bytes());
                t[4..6].copy_from_slice(&len.to_be_bytes());
                crate::net::inet6::ipv6::pseudo_header_checksum(
                    saddr,
                    daddr,
                    NEXTHDR_UDP,
                    u32::from(len),
                )
            }
        };
        let o = usize::from(self.csum_off);
        t[o..o + 2].copy_from_slice(&pseudo(init).to_be_bytes());
    }
}

impl SkBuff {
    /// The longest IP packet this skb, its data at the transport header,
    /// makes behind an IP header of `ihl` bytes (Linux
    /// skb_gso_network_seglen)
    pub fn network_seglen(&self, ihl: usize) -> usize {
        let thlen = match self.gso.ty {
            GsoType::None => return ihl + self.len(),
            GsoType::Tcp4 => self
                .view()
                .bytes::<1>(12)
                .map_or(TCP_HLEN, |b| usize::from(b[0] >> 4) * 4),
            GsoType::UdpL4 => UDP_HLEN,
        };
        ihl + (thlen + usize::from(self.gso.size)).min(self.len())
    }

    /// The packets a received GSO skb stands for, each like it: its data
    /// past the transport header, its network header marked (Linux
    /// udp_rcv_segment). `self`'s data is past its transport header.
    pub fn rcv_segments(&mut self, gfp: Gfp) -> Result<SkbHead<Box<Self>>, KernelError> {
        let bad = KernelError::InvalidArgument;
        let n = self.network_offset().ok_or(bad)?;
        self.unpull(n).ok_or(bad)?;
        let h = headers(self, 0)?;
        let mut out = SkbHead::new();
        // Their checksums stay unfinished: nobody reads them again
        let mut q = segment(self, 0, features::SG | features::HW_CSUM, gfp)?;
        while let Some(mut s) = q.pop_front() {
            s.mark_network_header();
            s.pull(h.len).ok_or(bad)?;
            out.push_back(s);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::alloc::page_frag::PageFrag;
    use crate::net::core::csum::{csum_view, finish};
    use crate::net::inet::ipv4::pseudo_header_checksum;
    use alloc::vec::Vec;

    const A: Ipv4Addr = Ipv4Addr(0x0a00_0001);
    const B: Ipv4Addr = Ipv4Addr(0x0a00_0002);

    /// A frame of `n` payload bytes (`i % 251`), the first `lin` of them
    /// linear, the rest in fragments of at most 1000
    fn frame(ty: GsoType, opts: usize, n: usize, lin: usize, size: u16) -> Box<SkBuff> {
        let thlen = if ty == GsoType::Tcp4 { 20 + opts } else { 8 };
        let mut s = SkBuff::alloc_tx(34 + thlen + lin, Gfp::KERNEL).unwrap();
        let h = s.put(34 + thlen).unwrap();
        h.fill(0);
        h[12] = 8;
        h[14] = 0x45;
        h[18..20].copy_from_slice(&0xfffeu16.to_be_bytes());
        h[23] = if ty == GsoType::Tcp4 { 6 } else { 17 };
        h[26..30].copy_from_slice(&A.to_be_bytes());
        h[30..34].copy_from_slice(&B.to_be_bytes());
        if ty == GsoType::Tcp4 {
            h[38..42].copy_from_slice(&0xffff_ff00u32.to_be_bytes());
            h[46] = ((thlen / 4) << 4) as u8;
            h[47] = 0x10 | FIN_PSH | CWR;
        }
        let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        s.put_slice(&data[..lin]).unwrap();
        let mut p = PageFrag::new();
        for c in data[lin..].chunks(1000) {
            p.refill(Gfp::KERNEL).unwrap();
            let f: Result<_, ()> = p.fill(c.len(), |d| {
                d.copy_from_slice(c);
                Ok(c.len())
            });
            assert!(s.add_frag(f.unwrap().unwrap(), Gfp::KERNEL).is_ok());
        }
        s.gso = Gso::new(ty, size, n);
        s.csum_partial_at(34, if ty == GsoType::Tcp4 { 16 } else { 6 });
        s
    }

    /// Every packet has right lengths, checksums, IDs and flags, and
    /// together they carry the payload, whatever the device can do and
    /// wherever the bytes lie
    #[test]
    fn segments_carry_the_payload() {
        let both = features::SG | features::HW_CSUM;
        for (ty, opts) in [(GsoType::Tcp4, 12), (GsoType::Tcp4, 0), (GsoType::UdpL4, 0)] {
            for (n, size) in [(2000, 999), (14_480, 1448), (9000, 1000), (101, 100)] {
                for lin in [0, 50, n.min(5000), n] {
                    for f in [0, features::HW_CSUM, both] {
                        let mut s = frame(ty, opts, n, lin, size);
                        assert_eq!(usize::from(s.gso.segs), n.div_ceil(size.into()));
                        let segs = s.gso.segs;
                        let mut out = segment(&mut s, 14, f, Gfp::KERNEL).unwrap();
                        let (mut got, mut i) = (Vec::new(), 0u16);
                        while let Some(mut p) = out.pop_front() {
                            assert!(!p.gso.is_gso());
                            assert_eq!(p.ip_summed == Summed::None, f & features::HW_CSUM == 0);
                            assert!(p.checksum_help());
                            assert!(p.linearize());
                            let b = p.data();
                            let ip = &b[14..34];
                            assert_eq!(ip_checksum(ip), 0);
                            assert_eq!(
                                usize::from(u16::from_be_bytes([ip[2], ip[3]])),
                                b.len() - 14
                            );
                            let id = u16::from_be_bytes([ip[4], ip[5]]);
                            assert_eq!(id, 0xfffeu16.wrapping_add(i));
                            let t = &b[34..];
                            let proto = if ty == GsoType::Tcp4 { 6 } else { 17 };
                            let init = pseudo_header_checksum(A, B, proto, t.len() as u16);
                            assert_eq!(finish(init, csum_view(t.into())), 0);
                            if ty == GsoType::Tcp4 {
                                let seq = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
                                assert_eq!(seq, 0xffff_ff00u32.wrapping_add(got.len() as u32));
                                assert_eq!(t[13] & FIN_PSH != 0, i + 1 == segs);
                                assert_eq!(t[13] & CWR != 0, i == 0);
                                got.extend_from_slice(&t[20 + opts..]);
                            } else {
                                assert_eq!(usize::from(u16::from_be_bytes([t[4], t[5]])), t.len());
                                got.extend_from_slice(&t[8..]);
                            }
                            i += 1;
                        }
                        assert_eq!(i, segs);
                        assert!(got.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
                        assert_eq!(got.len(), n);
                    }
                }
            }
        }
    }

    /// Headers that lie are refused before anything is counted
    #[test]
    fn untrusted_headers() {
        let ok = || {
            let mut s = frame(GsoType::Tcp4, 0, 3000, 10, 1000);
            s.gso.dodgy = true;
            s.gso.segs = 0;
            s
        };
        let mut s = ok();
        assert!(validate(&mut s, 14).is_ok());
        assert_eq!((s.gso.segs, s.gso.dodgy), (3, false));
        // (offset, byte): IP version, short IHL, long IHL, another
        // protocol, TCP data offset below and above what there is
        for (o, b) in [
            (14, 0x65),
            (14, 0x44),
            (14, 0x4f),
            (23, 17),
            (46, 0x40),
            (46, 0),
        ] {
            let mut s = ok();
            s.head_mut().unwrap()[o] = b;
            assert!(validate(&mut s, 14).is_err(), "{o} {b:#x}");
            assert!(segment(&mut s, 14, 0, Gfp::KERNEL).is_err());
            assert!(s.gso.dodgy);
        }
        // A data offset past the end of the packet
        let mut s = frame(GsoType::Tcp4, 0, 30, 30, 8);
        s.gso.dodgy = true;
        s.head_mut().unwrap()[46] = 0xf0;
        assert!(validate(&mut s, 14).is_err());
        // A checksum of something else
        let mut s = ok();
        s.csum_partial_at(30, 16);
        assert!(validate(&mut s, 14).is_err());
        // One packet's worth only, and more packets than 16 bits count
        let mut s = ok();
        s.gso.size = 3000;
        assert!(validate(&mut s, 14).is_err());
        assert_eq!(count(65_536, 1), None);
        assert_eq!(count(65_535, 1), Some(65_535));
        assert_eq!(count(10, 0), None);
        assert!(!Gso::new(GsoType::Tcp4, 100, 100).is_gso());
    }

    /// A received GSO datagram's payloads
    #[test]
    fn receive_segments() {
        let mut s = frame(GsoType::UdpL4, 0, 2500, 700, 1000);
        s.pull(14).unwrap();
        s.mark_network_header();
        s.pull(28).unwrap();
        let mut q = s.rcv_segments(Gfp::KERNEL).unwrap();
        let (mut got, mut lens) = (Vec::new(), Vec::new());
        while let Some(mut p) = q.pop_front() {
            assert!(!p.gso.is_gso());
            assert!(p.linearize());
            let ip = p.network_view().unwrap();
            assert_eq!(ip.be16(2), Some(28 + p.len() as u16));
            lens.push(p.len());
            got.extend_from_slice(p.data());
        }
        assert_eq!(lens, [1000, 1000, 500]);
        assert!(got.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
    }

    /// The longest packet decides what fits an MTU
    #[test]
    fn seglen() {
        let mut s = frame(GsoType::Tcp4, 12, 5000, 0, 1448);
        s.pull(34).unwrap();
        assert_eq!(s.network_seglen(20), 1500);
        s.gso = Gso::default();
        assert_eq!(s.network_seglen(20), 5052);
    }

    /// The MTU bounds a packet with its IP and transport headers,
    /// wherever the IP header starts and however long the skb is
    #[test]
    fn fits_mtu() {
        for (ty, hlen) in [(GsoType::Tcp4, 52), (GsoType::UdpL4, 28)] {
            let mut s = frame(ty, 12, 5000, 100, 1000);
            assert!(validate_network_len(&mut s, 14, hlen + 1000));
            assert!(!validate_network_len(&mut s, 14, hlen + 999));
            s.pull(14).unwrap();
            assert!(validate_network_len(&mut s, 0, hlen + 1000));
            assert!(!validate_network_len(&mut s, 0, hlen + 999));
        }
        // A TCP header that claims more than there is
        let mut s = frame(GsoType::Tcp4, 0, 5000, 100, 1000);
        s.head_mut().unwrap()[46] = 0x10;
        assert!(!validate_network_len(&mut s, 14, 65535));
    }
}
