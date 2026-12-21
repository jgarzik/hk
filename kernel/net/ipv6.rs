//! IPv6 address, fixed header, extension-header constants, and helpers
//! (RFC 8200, RFC 4291, RFC 5952; Linux `include/net/ipv6.h`, `net/ipv6/`).

use core::fmt;

use crate::net::ipv4::Ipv4Addr;

pub const IPV6_HLEN: usize = 40;
pub const IPV6_MIN_MTU: u32 = 1280;
pub const IPV6_DEFAULT_HOPLIMIT: u8 = 64;
pub const IPV6_DEFAULT_MCASTHOPS: u8 = 1;

/// IPv6 Next Header protocol numbers (Linux `include/net/ipv6.h`).
pub const NEXTHDR_HOP: u8 = 0;
pub const NEXTHDR_IPV4: u8 = 4;
pub const NEXTHDR_TCP: u8 = 6;
pub const NEXTHDR_UDP: u8 = 17;
pub const NEXTHDR_IPV6: u8 = 41;
pub const NEXTHDR_ROUTING: u8 = 43;
pub const NEXTHDR_FRAGMENT: u8 = 44;
pub const NEXTHDR_ESP: u8 = 50;
pub const NEXTHDR_AUTH: u8 = 51;
pub const NEXTHDR_ICMP: u8 = 58;
pub const NEXTHDR_NONE: u8 = 59;
pub const NEXTHDR_DEST: u8 = 60;
pub const NEXTHDR_MAX: u8 = 255;

/// Hard limit on traversed IPv6 extension headers (Linux `IP6_MAX_EXT_HDRS_CNT`).
pub const IP6_MAX_EXT_HDRS_CNT: usize = 12;

/// Address type bits (Linux `IPV6_ADDR_*` in `include/net/ipv6.h`).
pub mod addr_type {
    pub const ANY: u32 = 0x0000;
    pub const UNICAST: u32 = 0x0001;
    pub const MULTICAST: u32 = 0x0002;
    pub const LOOPBACK: u32 = 0x0010;
    pub const LINKLOCAL: u32 = 0x0020;
    pub const SITELOCAL: u32 = 0x0040;
    pub const COMPATV4: u32 = 0x0080;
    pub const SCOPE_MASK: u32 = 0x00f0;
    pub const MAPPED: u32 = 0x1000;
}

/// Multicast / IPv6 address scopes (Linux `IPV6_ADDR_SCOPE_*`).
pub mod scope {
    pub const NODELOCAL: u8 = 0x01;
    pub const LINKLOCAL: u8 = 0x02;
    pub const SITELOCAL: u8 = 0x05;
    pub const ORGLOCAL: u8 = 0x08;
    pub const GLOBAL: u8 = 0x0e;
}

/// IPv6 address stored in network byte order (`[u8; 16]`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct Ipv6Addr(pub [u8; 16]);

impl Ipv6Addr {
    pub const UNSPECIFIED: Self = Self([0; 16]);
    pub const LOOPBACK: Self = Self([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    /// `ff02::1` (all nodes on link).
    pub const ALL_NODES_LINK_LOCAL: Self =
        Self([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    /// `ff02::2` (all routers on link).
    pub const ALL_ROUTERS_LINK_LOCAL: Self =
        Self([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    /// `ff01::1` (interface-local all nodes).
    pub const ALL_NODES_IF_LOCAL: Self =
        Self([0xff, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

    pub const fn from_segments(segs: [u16; 8]) -> Self {
        let mut out = [0u8; 16];
        let mut i = 0;
        while i < 8 {
            let b = segs[i].to_be_bytes();
            out[2 * i] = b[0];
            out[2 * i + 1] = b[1];
            i += 1;
        }
        Self(out)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn octets(self) -> [u8; 16] {
        self.0
    }

    pub fn segments(self) -> [u16; 8] {
        let mut s = [0u16; 8];
        for i in 0..8 {
            s[i] = u16::from_be_bytes([self.0[2 * i], self.0[2 * i + 1]]);
        }
        s
    }

    pub fn words_be(self) -> [u32; 4] {
        [
            u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]]),
            u32::from_be_bytes([self.0[4], self.0[5], self.0[6], self.0[7]]),
            u32::from_be_bytes([self.0[8], self.0[9], self.0[10], self.0[11]]),
            u32::from_be_bytes([self.0[12], self.0[13], self.0[14], self.0[15]]),
        ]
    }

    pub fn to_u128(self) -> u128 {
        u128::from_be_bytes(self.0)
    }

    pub const fn from_u128(v: u128) -> Self {
        Self(v.to_be_bytes())
    }

    pub const fn is_unspecified(self) -> bool {
        u128::from_be_bytes(self.0) == 0
    }

    pub const fn is_loopback(self) -> bool {
        u128::from_be_bytes(self.0) == 1
    }

    pub const fn is_multicast(self) -> bool {
        self.0[0] == 0xff
    }

    pub const fn is_link_local(self) -> bool {
        self.0[0] == 0xfe && (self.0[1] & 0xc0) == 0x80
    }

    pub const fn is_site_local(self) -> bool {
        self.0[0] == 0xfe && (self.0[1] & 0xc0) == 0xc0
    }

    pub const fn is_unique_local(self) -> bool {
        (self.0[0] & 0xfe) == 0xfc
    }

    /// `::ffff:0:0/96` IPv4-mapped IPv6 address (RFC 4291).
    pub const fn from_ipv4_mapped(v4: Ipv4Addr) -> Self {
        let o = v4.0.to_be_bytes();
        Self([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, o[0], o[1], o[2], o[3],
        ])
    }

    pub fn to_ipv4_mapped(self) -> Option<Ipv4Addr> {
        (self.0[0..10] == [0; 10] && self.0[10] == 0xff && self.0[11] == 0xff)
            .then(|| Ipv4Addr::from_be_bytes([self.0[12], self.0[13], self.0[14], self.0[15]]))
    }

    pub fn is_ipv4_mapped(self) -> bool {
        self.to_ipv4_mapped().is_some()
    }

    /// Solicited-node multicast address `ff02::1:ffXX:XXXX` (RFC 4291).
    pub const fn solicited_node_multicast(self) -> Self {
        Self([
            0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff, self.0[13], self.0[14], self.0[15],
        ])
    }

    /// Multicast scope nibble (RFC 4291 section 2.7; Linux `IPV6_ADDR_MC_SCOPE`).
    pub const fn mc_scope(self) -> u8 {
        self.0[1] & 0x0f
    }

    /// Mask this address to the leading `plen` bits (`0..=128`).
    pub fn prefix(self, plen: u8) -> Self {
        if plen == 0 {
            return Self::UNSPECIFIED;
        }
        if plen >= 128 {
            return self;
        }
        let mask = !0u128 << (128 - u32::from(plen));
        Self::from_u128(self.to_u128() & mask)
    }

    /// Leading common prefix length between `self` and `other` (`0..=128`).
    pub fn common_prefix_len(self, other: Self) -> u8 {
        (self.to_u128() ^ other.to_u128()).leading_zeros() as u8
    }

    /// True if `self` and `other` match on their leading `plen` bits.
    pub fn prefix_eq(self, other: Self, plen: u8) -> bool {
        self.common_prefix_len(other) >= plen.min(128)
    }

    /// Address classification bitmask (Linux `__ipv6_addr_type`).
    pub fn addr_type(self) -> u32 {
        let [w0, w1, w2, w3] = self.words_be();
        if (w0 & 0xe000_0000) != 0 && (w0 & 0xe000_0000) != 0xe000_0000 {
            return addr_type::UNICAST;
        }
        if (w0 & 0xff00_0000) == 0xff00_0000 {
            let mut t = addr_type::MULTICAST;
            match self.mc_scope() {
                scope::NODELOCAL => t |= addr_type::LOOPBACK,
                scope::LINKLOCAL => t |= addr_type::LINKLOCAL,
                scope::SITELOCAL => t |= addr_type::SITELOCAL,
                _ => {}
            }
            return t;
        }
        if (w0 & 0xffc0_0000) == 0xfe80_0000 {
            return addr_type::LINKLOCAL | addr_type::UNICAST;
        }
        if (w0 & 0xffc0_0000) == 0xfec0_0000 {
            return addr_type::SITELOCAL | addr_type::UNICAST;
        }
        if (w0 | w1) == 0 {
            if w2 == 0 {
                if w3 == 0 {
                    return addr_type::ANY;
                }
                if w3 == 1 {
                    return addr_type::LOOPBACK | addr_type::UNICAST;
                }
                return addr_type::COMPATV4 | addr_type::UNICAST;
            }
            if w2 == 0x0000_ffff {
                return addr_type::MAPPED;
            }
        }
        addr_type::UNICAST
    }

    /// Address scope in Linux `IPV6_ADDR_SCOPE_*` values (Linux `__ipv6_addr_src_scope`).
    pub fn src_scope(self) -> u8 {
        if self.is_multicast() {
            return self.mc_scope();
        }
        let ty = self.addr_type();
        if ty & (addr_type::LOOPBACK | addr_type::LINKLOCAL) != 0 {
            scope::LINKLOCAL
        } else if ty & addr_type::SITELOCAL != 0 {
            scope::SITELOCAL
        } else {
            scope::GLOBAL
        }
    }

    /// RTNL/ifaddr scope (`RT_SCOPE_*`, Linux `ipv6_addr_scope2type` inverse).
    pub fn rt_scope(self) -> u8 {
        use crate::net::inet::ifaddr::{RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE};
        const RT_SCOPE_SITE: u8 = 200;
        let ty = self.addr_type();
        if ty & addr_type::LOOPBACK != 0 {
            RT_SCOPE_HOST
        } else if ty & addr_type::LINKLOCAL != 0 {
            RT_SCOPE_LINK
        } else if ty & addr_type::SITELOCAL != 0 {
            RT_SCOPE_SITE
        } else {
            RT_SCOPE_UNIVERSE
        }
    }

    /// Link-local address requires an interface scope (`sin6_scope_id`)
    /// (Linux `__ipv6_addr_needs_scope_id`).
    pub fn needs_scope_id(self) -> bool {
        let ty = self.addr_type();
        (ty & addr_type::LINKLOCAL != 0)
            || ((ty & addr_type::MULTICAST != 0) && (ty & addr_type::LOOPBACK != 0))
    }

    /// Construct link-local address `fe80::EUI-64` from an Ethernet MAC
    /// (RFC 4291 Appendix A; Linux `ipv6_generate_eui64`).
    pub const fn link_local_from_mac(mac: [u8; 6]) -> Self {
        Self([
            0xfe,
            0x80,
            0,
            0,
            0,
            0,
            0,
            0,
            mac[0] ^ 0x02,
            mac[1],
            mac[2],
            0xff,
            0xfe,
            mac[3],
            mac[4],
            mac[5],
        ])
    }

    /// Combine a `/64` prefix with an EUI-64 interface identifier from `mac`.
    pub const fn slaac_from_prefix(prefix: Self, mac: [u8; 6]) -> Self {
        Self([
            prefix.0[0],
            prefix.0[1],
            prefix.0[2],
            prefix.0[3],
            prefix.0[4],
            prefix.0[5],
            prefix.0[6],
            prefix.0[7],
            mac[0] ^ 0x02,
            mac[1],
            mac[2],
            0xff,
            0xfe,
            mac[3],
            mac[4],
            mac[5],
        ])
    }
}

/// Ethernet multicast MAC for an IPv6 multicast address: `33:33:xx:xx:xx:xx`
/// (RFC 2464 section 7; Linux `ipv6_eth_mc_map`).
pub const fn mc_map(addr: Ipv6Addr) -> [u8; 6] {
    [0x33, 0x33, addr.0[12], addr.0[13], addr.0[14], addr.0[15]]
}

/// RFC 5952 canonical text formatting.
impl fmt::Display for Ipv6Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(v4) = self.to_ipv4_mapped() {
            return write!(f, "::ffff:{v4}");
        }
        let segs = self.segments();
        let (mut best_start, mut best_len) = (8usize, 0usize);
        let mut i = 0;
        while i < 8 {
            if segs[i] == 0 {
                let start = i;
                while i < 8 && segs[i] == 0 {
                    i += 1;
                }
                let len = i - start;
                if len > best_len && len >= 2 {
                    best_start = start;
                    best_len = len;
                }
            } else {
                i += 1;
            }
        }
        let mut idx = 0;
        while idx < 8 {
            if idx == best_start {
                f.write_str("::")?;
                idx += best_len;
                continue;
            }
            if idx > 0 && idx != best_start + best_len {
                f.write_str(":")?;
            }
            write!(f, "{:x}", segs[idx])?;
            idx += 1;
        }
        Ok(())
    }
}

impl fmt::Debug for Ipv6Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Fixed 40-byte IPv6 header (RFC 8200 section 3; Linux `struct ipv6hdr`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Ipv6Hdr {
    /// Version (4 bits) | Traffic Class (8 bits) | Flow Label (20 bits), BE.
    pub vtf: [u8; 4],
    pub payload_len: [u8; 2],
    pub nexthdr: u8,
    pub hop_limit: u8,
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
}
crate::pod!(Ipv6Hdr {
    vtf,
    payload_len,
    nexthdr,
    hop_limit,
    saddr,
    daddr
});

impl Ipv6Hdr {
    pub fn build(
        saddr: Ipv6Addr,
        daddr: Ipv6Addr,
        payload_len: u16,
        nexthdr: u8,
        hop_limit: u8,
        tclass: u8,
        flow_label: u32,
    ) -> Self {
        let word = (6u32 << 28) | (u32::from(tclass) << 20) | (flow_label & 0x000f_ffff);
        Self {
            vtf: word.to_be_bytes(),
            payload_len: payload_len.to_be_bytes(),
            nexthdr,
            hop_limit,
            saddr: saddr.octets(),
            daddr: daddr.octets(),
        }
    }

    pub fn version(&self) -> u8 {
        self.vtf[0] >> 4
    }

    pub fn tclass(&self) -> u8 {
        ((self.vtf[0] & 0x0f) << 4) | (self.vtf[1] >> 4)
    }

    pub fn flow_label(&self) -> u32 {
        u32::from_be_bytes(self.vtf) & 0x000f_ffff
    }

    pub fn payload_len(&self) -> u16 {
        u16::from_be_bytes(self.payload_len)
    }

    pub fn src(&self) -> Ipv6Addr {
        Ipv6Addr(self.saddr)
    }

    pub fn dst(&self) -> Ipv6Addr {
        Ipv6Addr(self.daddr)
    }
}

/// Unfolded IPv6 pseudo-header sum (RFC 8200 section 8.1; Linux `csum_ipv6_magic`).
/// Feeds directly into `csum::pseudo(init)` and `csum::finish(init, sum)`.
pub fn pseudo_header_checksum(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, len: u32) -> u32 {
    let mut s = 0u64;
    for chunk in src.0.as_chunks::<2>().0 {
        s += u64::from(u16::from_be_bytes(*chunk));
    }
    for chunk in dst.0.as_chunks::<2>().0 {
        s += u64::from(u16::from_be_bytes(*chunk));
    }
    s += u64::from(len >> 16) + u64::from(len & 0xffff);
    s += u64::from(proto);
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::csum;
    use alloc::format;

    #[test]
    fn addr_classification_and_formatting() {
        assert_eq!(format!("{}", Ipv6Addr::UNSPECIFIED), "::");
        assert_eq!(format!("{}", Ipv6Addr::LOOPBACK), "::1");
        assert_eq!(format!("{}", Ipv6Addr::ALL_NODES_LINK_LOCAL), "ff02::1");
        let g = Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]);
        assert_eq!(format!("{g}"), "2001:db8::1");
        let mapped = Ipv6Addr::from_ipv4_mapped(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(format!("{mapped}"), "::ffff:192.0.2.1");
        assert_eq!(mapped.to_ipv4_mapped(), Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(mapped.addr_type(), addr_type::MAPPED);

        let ll = Ipv6Addr::link_local_from_mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        assert_eq!(format!("{ll}"), "fe80::5054:ff:fe12:3456");
        assert!(ll.is_link_local());
        assert!(ll.needs_scope_id());
        assert_eq!(
            ll.solicited_node_multicast(),
            Ipv6Addr::from_segments([0xff02, 0, 0, 0, 0, 1, 0xff12, 0x3456])
        );
        assert_eq!(
            mc_map(ll.solicited_node_multicast()),
            [0x33, 0x33, 0xff, 0x12, 0x34, 0x56]
        );
    }

    #[test]
    fn prefix_and_pseudo_csum() {
        let a = Ipv6Addr::from_segments([0x2001, 0xdb8, 0x1234, 0x5678, 0, 0, 0, 1]);
        assert_eq!(
            a.prefix(64),
            Ipv6Addr::from_segments([0x2001, 0xdb8, 0x1234, 0x5678, 0, 0, 0, 0])
        );
        assert_eq!(a.prefix(0), Ipv6Addr::UNSPECIFIED);
        assert_eq!(a.prefix(128), a);
        assert!(a.prefix_eq(
            Ipv6Addr::from_segments([0x2001, 0xdb8, 0x1234, 0x5678, 9, 9, 9, 9]),
            64
        ));
        assert!(!a.prefix_eq(
            Ipv6Addr::from_segments([0x2001, 0xdb8, 0x1234, 0x5679, 0, 0, 0, 1]),
            64
        ));

        // Verify IPv6 pseudo-header checksum against direct byte buffer sum.
        let src = Ipv6Addr::LOOPBACK;
        let dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        let payload = [0x80u8, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01];
        let mut raw = [0u8; 40 + 8];
        raw[0..16].copy_from_slice(&src.0);
        raw[16..32].copy_from_slice(&dst.0);
        raw[32..36].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        raw[39] = NEXTHDR_ICMP;
        raw[40..48].copy_from_slice(&payload);
        let init = pseudo_header_checksum(src, dst, NEXTHDR_ICMP, payload.len() as u32);
        let got = csum::finish(init, csum::csum(&payload));
        let want = !csum::csum(&raw);
        assert_eq!(got, want);
    }
}
