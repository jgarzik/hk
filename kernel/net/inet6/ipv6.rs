//! IPv6 address, fixed header, extension-header constants, and helpers
//! (RFC 8200, RFC 4291, RFC 5952; Linux `include/net/ipv6.h`, `net/ipv6/`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::fmt;

use crate::net::NetNamespace;
use crate::net::core::neigh::Lladdr;
use crate::net::device::NetDevice;
use crate::net::ethernet::{self, EtherType};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet6::frag::{
    FRAG6_HLEN, Frag6Hdr, Frag6Params, Reasm6, fragment_ipv6, ipv6_select_ident,
};
use crate::net::inet6::icmpv6;
use crate::net::inet6::route::{Input6, Rt6Info, ip6_route_input};
use crate::net::mib::*;
use crate::net::skb::{Ip6Meta, SkBuff};
use crate::util::error::KernelError;

pub const IPV6_HLEN: usize = 40;
pub const IPV6_MIN_MTU: u32 = 1280;
pub const IPV6_DEFAULT_HOPLIMIT: u8 = 64;

/// IPv6 Next Header protocol numbers (Linux `include/net/ipv6.h`).
pub const NEXTHDR_HOP: u8 = 0;
pub const NEXTHDR_TCP: u8 = 6;
pub const NEXTHDR_UDP: u8 = 17;
pub const NEXTHDR_ROUTING: u8 = 43;
pub const NEXTHDR_FRAGMENT: u8 = 44;
pub const NEXTHDR_AUTH: u8 = 51;
pub const NEXTHDR_ICMP: u8 = 58;
pub const NEXTHDR_NONE: u8 = 59;
pub const NEXTHDR_DEST: u8 = 60;

/// Skip the extension headers of the packet `pkt`, where a header of
/// type `nexthdr` starts at `start`: where its transport header starts
/// and of which protocol it is (Linux ipv6_skip_exthdr). The fragment
/// header of a later fragment ends the walk: what follows it is no
/// header. None if a header is cut short or names no next header: the
/// start returned is never past the packet's end (Linux's may be,
/// "if the last recognized header is truncated in the middle", for its
/// callers to find out).
pub fn skip_exthdr(pkt: &[u8], mut start: usize, mut nexthdr: u8) -> Option<(usize, u8)> {
    while matches!(
        nexthdr,
        NEXTHDR_HOP
            | NEXTHDR_ROUTING
            | NEXTHDR_FRAGMENT
            | NEXTHDR_AUTH
            | NEXTHDR_NONE
            | NEXTHDR_DEST
    ) {
        if nexthdr == NEXTHDR_NONE {
            return None;
        }
        let &[next, len, off_hi, off_lo] = pkt.get(start..)?.first_chunk()?;
        let hdrlen = match nexthdr {
            NEXTHDR_FRAGMENT if u16::from_be_bytes([off_hi, off_lo]) & !7 != 0 => break,
            NEXTHDR_FRAGMENT => 8,
            NEXTHDR_AUTH => (usize::from(len) + 2) << 2,
            _ => (usize::from(len) + 1) << 3,
        };
        nexthdr = next;
        start += hdrlen;
        if start > pkt.len() {
            return None;
        }
    }
    Some((start, nexthdr))
}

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
    pub const MAPPED: u32 = 0x1000;
}

/// Multicast / IPv6 address scopes (Linux `IPV6_ADDR_SCOPE_*`).
pub mod scope {
    pub const NODELOCAL: u8 = 0x01;
    pub const LINKLOCAL: u8 = 0x02;
    pub const SITELOCAL: u8 = 0x05;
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
    /// `ff05::2` (all routers in site).
    pub const ALL_ROUTERS_SITE_LOCAL: Self =
        Self([0xff, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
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

    /// One of the solicited-node multicast addresses, ff02::1:ffXX:XXXX
    /// (Linux `ipv6_addr_is_solict_mult`).
    pub fn is_solicited_node_multicast(self) -> bool {
        self.0[..13] == Self::UNSPECIFIED.solicited_node_multicast().0[..13]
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
        use crate::net::uapi::{RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE};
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

/// Receive an IPv6 packet from the link layer (Linux `ipv6_rcv`).
pub fn ipv6_rcv(mut skb: Box<SkBuff>) {
    let Some(dev) = skb.dev.clone() else {
        return;
    };
    let Some(net) = dev.net() else {
        return;
    };
    net.mib.ip6.inc(IPSTATS_MIB_INPKTS);
    if crate::net::inet6::devconf::disabled(&net, &dev) {
        net.mib.ip6.inc(IPSTATS_MIB_INDISCARDS);
        return;
    }
    if skb.len() < IPV6_HLEN || !skb.may_pull(IPV6_HLEN) {
        net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
        return;
    }
    let Some(hdr) = <Ipv6Hdr as crate::util::pod::FromBytes>::ref_from(skb.head()).copied() else {
        net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
        return;
    };
    if hdr.version() != 6 {
        net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
        return;
    }
    let plen = usize::from(hdr.payload_len());
    let total = IPV6_HLEN + plen;
    if total > skb.len() {
        net.mib.ip6.inc(IPSTATS_MIB_INTRUNCATEDPKTS);
        return;
    }
    if total < skb.len() {
        skb.trim(total);
    }
    net.mib.ip6.add(IPSTATS_MIB_INOCTETS, total as u64);

    let saddr = hdr.src();
    let daddr = hdr.dst();
    let is_lo = dev.is_loopback();
    // RFC 4291: multicast source, IPv4-mapped on wire, loopback source on non-lo,
    // multicast scope 0 (reserved), and interface-local multicast on non-lo are invalid.
    if saddr.is_multicast()
        || saddr.is_ipv4_mapped()
        || daddr.is_ipv4_mapped()
        || (saddr.is_loopback() && !is_lo)
    {
        net.mib.ip6.inc(IPSTATS_MIB_INADDRERRORS);
        return;
    }
    if daddr.is_multicast() {
        let scope = daddr.octets()[1] & 0x0f;
        if scope == 0 || (scope == 1 && !is_lo) {
            net.mib.ip6.inc(IPSTATS_MIB_INADDRERRORS);
            return;
        }
    }

    skb.mark_network_header();
    skb.set_v6(Ip6Meta {
        saddr,
        daddr,
        hop_limit: hdr.hop_limit,
        tclass: hdr.tclass(),
        orig_nexthdr: hdr.nexthdr,
    });

    match ip6_route_input(&net, &dev, saddr, daddr, hdr.tclass(), hdr.flow_label()) {
        Input6::Local => ip6_local_deliver(&net, &dev, hdr, skb),
        Input6::Forward(rt) => ip6_forward(&net, &dev, hdr, &rt, skb),
        Input6::Drop => {
            net.mib.ip6.inc(IPSTATS_MIB_INADDRERRORS);
        }
    }
}

/// Forward an IPv6 packet to `rt` (RFC 8200 / RFC 4443; Linux `ip6_forward`).
/// Tell the sender of the packet `skb`, received on `in_dev`, why it
/// is not forwarded
fn fwd_error(
    net: &NetNamespace,
    in_dev: &Arc<NetDevice>,
    hdr: &Ipv6Hdr,
    skb: &SkBuff,
    err: (u8, u8, u32),
) {
    let Ok(mut orig) = crate::util::kmem::try_vec(skb.len(), 0u8) else {
        return;
    };
    if !skb.view().copy_bits(0, &mut orig) {
        return;
    }
    icmpv6::icmpv6_send(
        net,
        in_dev,
        &icmpv6::Icmp6Send {
            orig_saddr: hdr.src(),
            orig_daddr: hdr.dst(),
            orig_nexthdr: hdr.nexthdr,
            orig_pkt: &orig,
            err_type: err.0,
            err_code: err.1,
            info: err.2,
        },
    );
}

/// May a packet from `hdr`'s source leave by another device than it
/// came in on (Linux ip6_forward: "This check is security critical")?
/// Not from the unspecified, a multicast or the loopback address; a
/// link-local source is told that the destination is beyond its
/// scope.
fn fwd_saddr_ok(net: &NetNamespace, in_dev: &Arc<NetDevice>, hdr: &Ipv6Hdr, skb: &SkBuff) -> bool {
    let saddr = hdr.src();
    if saddr.is_unspecified() || saddr.is_multicast() || saddr.is_loopback() {
        return false;
    }
    if saddr.is_link_local() {
        let err = (icmpv6::ty::DEST_UNREACH, icmpv6::code::NOT_NEIGHBOUR, 0);
        fwd_error(net, in_dev, hdr, skb, err);
        return false;
    }
    true
}

fn ip6_forward(
    net: &NetNamespace,
    in_dev: &Arc<NetDevice>,
    hdr: Ipv6Hdr,
    rt: &Rt6Info,
    mut skb: Box<SkBuff>,
) {
    if hdr.hop_limit <= 1 {
        let err = (icmpv6::ty::TIME_EXCEED, icmpv6::code::EXC_HOPLIMIT, 0);
        fwd_error(net, in_dev, &hdr, &skb, err);
        net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
        return;
    }

    if rt.dev.ifindex() != in_dev.ifindex() && !fwd_saddr_ok(net, in_dev, &hdr, &skb) {
        net.mib.ip6.inc(IPSTATS_MIB_INADDRERRORS);
        return;
    }

    if skb.len() > rt.mtu as usize {
        fwd_error(net, in_dev, &hdr, &skb, (icmpv6::ty::PKT_TOOBIG, 0, rt.mtu));
        net.mib.ip6.inc(IPSTATS_MIB_FRAGFAILS);
        return;
    }

    if !skb.may_pull(IPV6_HLEN) {
        return;
    }
    let Some(h) = skb.head_mut() else {
        return;
    };
    h[7] = hdr.hop_limit - 1;
    if let Some(m) = skb.v6_mut() {
        m.hop_limit = hdr.hop_limit - 1;
    }
    skb.dev = Some(Arc::clone(&rt.dev));
    net.mib.ip6.inc(IPSTATS_MIB_OUTFORWDATAGRAMS);
    let _ = crate::net::inet6::ndisc::output(&rt.dev, rt.nexthop(), skb);
}

/// Walk IPv6 extension headers and deliver to the upper-layer protocol
/// (Linux `ip6_input_finish`).
fn ip6_local_deliver(
    net: &Arc<NetNamespace>,
    dev: &Arc<NetDevice>,
    mut hdr: Ipv6Hdr,
    mut skb: Box<SkBuff>,
) {
    let daddr = hdr.dst();
    let mut nexthdr = hdr.nexthdr;
    let mut nexthdr_off = 6usize;
    let mut off = IPV6_HLEN;
    let mut reached_upper = false;

    // Linearize if extension headers are present so TLV/fragment walking is safe.
    for step in 0..IP6_MAX_EXT_HDRS_CNT {
        match nexthdr {
            NEXTHDR_HOP if step > 0 => {
                // RFC 8200 4.1: Hop-by-Hop options may only appear immediately after IPv6 header.
                send_param_prob(
                    net,
                    dev,
                    &skb,
                    &hdr,
                    icmpv6::code::UNK_NEXTHDR,
                    nexthdr_off as u32,
                );
                net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
                return;
            }
            NEXTHDR_HOP | NEXTHDR_DEST => {
                if !skb.may_pull(off + 2) {
                    net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
                    return;
                }
                let next = skb.head()[off];
                let ext_len = (usize::from(skb.head()[off + 1]) + 1) * 8;
                if off + ext_len > skb.len() || !skb.may_pull(off + ext_len) {
                    net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
                    return;
                }
                if let Err(param_ptr) = parse_tlv_options(
                    &skb.head()[off + 2..off + ext_len],
                    off + 2,
                    daddr.is_multicast(),
                ) {
                    if let Some(ptr) = param_ptr {
                        send_param_prob(net, dev, &skb, &hdr, icmpv6::code::UNK_OPTION, ptr);
                    }
                    net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
                    return;
                }
                nexthdr_off = off;
                nexthdr = next;
                off += ext_len;
            }
            NEXTHDR_ROUTING => {
                if !skb.may_pull(off + 4) {
                    net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
                    return;
                }
                let next = skb.head()[off];
                let ext_len = (usize::from(skb.head()[off + 1]) + 1) * 8;
                let seg_left = skb.head()[off + 3];
                if off + ext_len > skb.len() {
                    net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
                    return;
                }
                // RFC 5095: Routing Header Type 0 with segments_left > 0 is deprecated and rejected.
                if seg_left != 0 {
                    send_param_prob(
                        net,
                        dev,
                        &skb,
                        &hdr,
                        icmpv6::code::HDR_FIELD,
                        (off + 2) as u32,
                    );
                    net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
                    return;
                }
                nexthdr_off = off;
                nexthdr = next;
                off += ext_len;
            }
            NEXTHDR_FRAGMENT => {
                if off + FRAG6_HLEN > skb.len() || !skb.may_pull(off + FRAG6_HLEN) {
                    net.mib.ip6.inc(IPSTATS_MIB_REASMFAILS);
                    return;
                }
                let Some(fh) = <Frag6Hdr as crate::util::pod::FromBytes>::ref_from(
                    &skb.head()[off..off + FRAG6_HLEN],
                )
                .copied() else {
                    net.mib.ip6.inc(IPSTATS_MIB_REASMFAILS);
                    return;
                };
                // A fragment stands for itself: clear GSO metadata before queuing.
                skb.gso = crate::net::gso::Gso::default();
                match net.frags6.add(net, skb, off, nexthdr_off, fh) {
                    Reasm6::Pending | Reasm6::Invalid => return,
                    Reasm6::ParamProblem { skb: bad, ptr } => {
                        send_param_prob(net, dev, &bad, &hdr, icmpv6::code::HDR_FIELD, ptr);
                        return;
                    }
                    Reasm6::Complete {
                        mut packet,
                        nexthdr: nh,
                        nexthdr_off: nh_off,
                        payload_off,
                    } => {
                        net.mib.ip6.inc(IPSTATS_MIB_REASMOKS);
                        packet.dev = Some(Arc::clone(dev));
                        packet.mark_network_header();
                        if let Some(new_hdr) = packet
                            .head()
                            .get(..IPV6_HLEN)
                            .and_then(crate::util::pod::FromBytes::ref_from)
                            .copied()
                        {
                            hdr = new_hdr;
                        }
                        packet.set_v6(Ip6Meta {
                            saddr: hdr.src(),
                            daddr: hdr.dst(),
                            hop_limit: hdr.hop_limit,
                            tclass: hdr.tclass(),
                            orig_nexthdr: hdr.nexthdr,
                        });
                        skb = packet;
                        nexthdr = nh;
                        nexthdr_off = nh_off;
                        off = payload_off;
                    }
                }
            }
            NEXTHDR_NONE => {
                net.mib.ip6.inc(IPSTATS_MIB_INDELIVERS);
                return;
            }
            _ => {
                reached_upper = true;
                break;
            }
        }
    }

    if !reached_upper {
        net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
        return;
    }

    if skb.pull(off).is_none() {
        net.mib.ip6.inc(IPSTATS_MIB_INHDRERRORS);
        return;
    }
    skb.ip_protocol = nexthdr;
    net.mib.ip6.inc(IPSTATS_MIB_INDELIVERS);
    let raw_delivered = crate::net::inet::raw::raw6_rcv(net, &skb);

    match nexthdr {
        NEXTHDR_ICMP => icmpv6::icmpv6_rcv(skb),
        NEXTHDR_TCP => crate::net::tcp::tcp6_rcv(skb),
        NEXTHDR_UDP => crate::net::udp::udp6_rcv(skb),
        _ => {
            if !raw_delivered {
                net.mib.ip6.inc(IPSTATS_MIB_INUNKNOWNPROTOS);
                if skb.unpull(off).is_some() {
                    send_param_prob(
                        net,
                        dev,
                        &skb,
                        &hdr,
                        icmpv6::code::UNK_NEXTHDR,
                        nexthdr_off as u32,
                    );
                }
            }
        }
    }
}

/// Validate RFC 8200 Hop-by-Hop / Destination Options TLVs.
/// Returns `Err(Some(ptr))` to send Parameter Problem code 2, `Err(None)` to drop silently.
fn parse_tlv_options(opts: &[u8], base_off: usize, dst_multicast: bool) -> Result<(), Option<u32>> {
    let mut i = 0;
    while i < opts.len() {
        let opt_type = opts[i];
        if opt_type == 0 {
            // Pad1
            i += 1;
            continue;
        }
        if i + 1 >= opts.len() {
            return Err(None);
        }
        let opt_len = usize::from(opts[i + 1]);
        if i + 2 + opt_len > opts.len() {
            return Err(None);
        }
        if opt_type != 1 {
            // Unknown option: top two bits determine action (RFC 8200 section 4.2).
            match opt_type >> 6 {
                0b00 => {}                                       // skip
                0b01 => return Err(None),                        // discard silently
                0b10 => return Err(Some((base_off + i) as u32)), // discard + ParamProb
                0b11 => {
                    // Discard; send ParamProb only if destination is NOT multicast.
                    return Err((!dst_multicast).then_some((base_off + i) as u32));
                }
                _ => {}
            }
        }
        i += 2 + opt_len;
    }
    Ok(())
}

/// ICMPv6 Parameter Problem `code` for the packet `skb` with header
/// `hdr`, pointing at byte `ptr` (Linux `icmpv6_param_prob`)
fn send_param_prob(
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    skb: &SkBuff,
    hdr: &Ipv6Hdr,
    code: u8,
    ptr: u32,
) {
    let len = skb.len().min(IPV6_MIN_MTU as usize);
    if let Ok(mut orig) =
        crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
            crate::util::kmem::try_vec(len, 0u8)
        })
        && skb.view().copy_bits(0, &mut orig)
    {
        icmpv6::icmpv6_send(
            net,
            dev,
            &icmpv6::Icmp6Send {
                orig_saddr: hdr.src(),
                orig_daddr: hdr.dst(),
                orig_nexthdr: hdr.nexthdr,
                orig_pkt: &orig,
                err_type: icmpv6::ty::PARAMPROB,
                err_code: code,
                info: ptr,
            },
        );
    }
}

/// Wrap upper-layer payload `skb` with a 40-byte `Ipv6Hdr`, fragmenting if
/// needed, and transmit through `ndisc::output` (Linux `ip6_xmit` / `ip6_output`).
pub fn ip6_output(
    net: &NetNamespace,
    rt: &Rt6Info,
    mut skb: Box<SkBuff>,
    nexthdr: u8,
    hop_limit: u8,
    tclass: u8,
    flow_label: u32,
) -> Result<(), KernelError> {
    let payload_len = skb.len();
    if payload_len > usize::from(u16::MAX) {
        return Err(KernelError::MessageTooLong);
    }
    let total = IPV6_HLEN + payload_len;
    let mtu = rt.mtu.max(IPV6_MIN_MTU) as usize;

    if skb.gso.is_gso() {
        let hdr = Ipv6Hdr::build(
            rt.saddr,
            rt.daddr,
            payload_len as u16,
            nexthdr,
            hop_limit,
            tclass,
            flow_label,
        );
        let dst = skb.push(IPV6_HLEN).ok_or(KernelError::OutOfMemory)?;
        dst.copy_from_slice(crate::util::pod::IntoBytes::as_bytes(&hdr));
        skb.mark_network_header();
        skb.dev = Some(Arc::clone(&rt.dev));
        skb.ip_protocol = nexthdr;
        skb.set_v6(Ip6Meta {
            saddr: rt.saddr,
            daddr: rt.daddr,
            hop_limit,
            tclass,
            orig_nexthdr: nexthdr,
        });
        if crate::net::gso::validate_network_len(&mut skb, 0, mtu) {
            net.mib
                .ip6
                .upd_po(IPSTATS_MIB_OUTPKTS, IPSTATS_MIB_OUTOCTETS, skb.len());
            return crate::net::inet6::ndisc::output(&rt.dev, rt.nexthop(), skb);
        }
        // Segments exceed current MTU: cut up in software and output each
        // segment (fragmenting if needed, Linux ip6_finish_output_gso).
        let f = rt.dev.features() & !crate::net::core::features::GSO_SOFTWARE;
        let mut q =
            crate::net::gso::segment(&mut skb, 0, f, crate::mm::alloc::page_alloc::Gfp::ATOMIC)?;
        let mut r = Ok(());
        while let Some(mut s) = q.pop_front() {
            if s.pull(IPV6_HLEN).is_none() {
                r = Err(KernelError::InvalidArgument);
                continue;
            }
            if let Err(e) = ip6_output(net, rt, s, nexthdr, hop_limit, tclass, flow_label) {
                r = Err(e);
            }
        }
        return r;
    }

    if total > mtu {
        if !skb.checksum_help() {
            return Err(KernelError::OutOfMemory);
        }
        let mut payload = crate::util::kmem::try_vec(payload_len, 0u8)?;
        if !skb.view().copy_bits(0, &mut payload) {
            return Err(KernelError::InvalidArgument);
        }
        let frags = fragment_ipv6(
            Frag6Params {
                saddr: rt.saddr,
                daddr: rt.daddr,
                nexthdr,
                hop_limit,
                tclass,
                flow_label,
                mtu: rt.mtu,
                frag_id: ipv6_select_ident(net, rt.daddr, rt.saddr),
            },
            &payload,
        )?;
        net.mib.ip6.inc(IPSTATS_MIB_FRAGOKS);
        for mut frag in frags {
            frag.dev = Some(Arc::clone(&rt.dev));
            frag.mark_network_header();
            frag.ip_protocol = NEXTHDR_FRAGMENT;
            frag.set_v6(Ip6Meta {
                saddr: rt.saddr,
                daddr: rt.daddr,
                hop_limit,
                tclass,
                orig_nexthdr: NEXTHDR_FRAGMENT,
            });
            net.mib
                .ip6
                .upd_po(IPSTATS_MIB_OUTPKTS, IPSTATS_MIB_OUTOCTETS, frag.len());
            net.mib.ip6.inc(IPSTATS_MIB_FRAGCREATES);
            crate::net::inet6::ndisc::output(&rt.dev, rt.nexthop(), frag)?;
        }
        return Ok(());
    }

    let hdr = Ipv6Hdr::build(
        rt.saddr,
        rt.daddr,
        payload_len as u16,
        nexthdr,
        hop_limit,
        tclass,
        flow_label,
    );
    let dst = skb.push(IPV6_HLEN).ok_or(KernelError::OutOfMemory)?;
    dst.copy_from_slice(crate::util::pod::IntoBytes::as_bytes(&hdr));
    skb.mark_network_header();
    skb.dev = Some(Arc::clone(&rt.dev));
    skb.ip_protocol = nexthdr;
    skb.set_v6(Ip6Meta {
        saddr: rt.saddr,
        daddr: rt.daddr,
        hop_limit,
        tclass,
        orig_nexthdr: nexthdr,
    });
    net.mib
        .ip6
        .upd_po(IPSTATS_MIB_OUTPKTS, IPSTATS_MIB_OUTOCTETS, skb.len());
    crate::net::inet6::ndisc::output(&rt.dev, rt.nexthop(), skb)
}

/// Neighbour output callback: prepend Ethernet header (`EtherType::Ipv6`) and
/// transmit via `dev_queue_xmit` (Linux `ip6_finish_output2`).
pub fn ip6_finish_output(mut skb: Box<SkBuff>, dst_mac: Lladdr) -> Result<(), KernelError> {
    let dev = skb.dev.clone().ok_or(KernelError::NoDevice)?;
    ethernet::eth_header(&mut skb, &dst_mac, &dev.mac(), EtherType::Ipv6)
        .ok_or(KernelError::OutOfMemory)?;
    crate::net::core::dev::dev_queue_xmit(skb)
}

/// Neighbour resolution failure callback: send ICMPv6 Address Unreachable back
/// to the local sender if possible (Linux `ndisc_error_report`).
pub fn ip6_link_failure(skb: Box<SkBuff>) {
    let Some(dev) = skb.dev.clone() else {
        return;
    };
    let Some(net) = dev.net() else {
        return;
    };
    let len = skb.len();
    if len < IPV6_HLEN {
        return;
    }
    let Ok(mut orig) = crate::util::kmem::try_vec(len, 0u8) else {
        return;
    };
    if !skb.view().copy_bits(0, &mut orig) {
        return;
    }
    let Some(hdr) = <Ipv6Hdr as crate::util::pod::FromBytes>::ref_from(&orig[..IPV6_HLEN]) else {
        return;
    };
    icmpv6::icmpv6_send(
        &net,
        &dev,
        &icmpv6::Icmp6Send {
            orig_saddr: hdr.src(),
            orig_daddr: hdr.dst(),
            orig_nexthdr: hdr.nexthdr,
            orig_pkt: &orig,
            err_type: icmpv6::ty::DEST_UNREACH,
            err_code: icmpv6::code::ADDR_UNREACH,
            info: 0,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The walk over a quoted packet's extension headers (Linux
    /// ipv6_skip_exthdr)
    #[test]
    fn skip_exthdr_walks() {
        // Hop-by-hop (8 bytes), routing (16), first fragment, then UDP
        let mut p = [0u8; 40];
        (p[0], p[1]) = (NEXTHDR_ROUTING, 0);
        (p[8], p[9]) = (NEXTHDR_FRAGMENT, 1);
        p[24] = NEXTHDR_UDP;
        assert_eq!(skip_exthdr(&p, 0, NEXTHDR_HOP), Some((32, NEXTHDR_UDP)));
        // A later fragment's data is no header
        p[27] = 8;
        assert_eq!(
            skip_exthdr(&p, 0, NEXTHDR_HOP),
            Some((24, NEXTHDR_FRAGMENT))
        );
        // An authentication header counts in 4-byte words, less two
        let mut a = [0u8; 16];
        (a[0], a[1]) = (NEXTHDR_TCP, 1);
        assert_eq!(skip_exthdr(&a, 0, NEXTHDR_AUTH), Some((12, NEXTHDR_TCP)));
        // No next header, a header cut short, and no header at all
        assert_eq!(skip_exthdr(&p, 0, NEXTHDR_NONE), None);
        assert_eq!(skip_exthdr(&p[..10], 0, NEXTHDR_HOP), None);
        assert_eq!(skip_exthdr(&p, 7, NEXTHDR_UDP), Some((7, NEXTHDR_UDP)));
        // The last header cut in the middle: nothing starts past the
        // end, but something may start at it
        assert_eq!(skip_exthdr(&p[..20], 0, NEXTHDR_HOP), None);
        assert_eq!(skip_exthdr(&a[..11], 0, NEXTHDR_AUTH), None);
        assert_eq!(
            skip_exthdr(&a[..12], 0, NEXTHDR_AUTH),
            Some((12, NEXTHDR_TCP))
        );
    }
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
