//! Ethernet frame parsing, building, and EtherType demultiplexing.

use crate::net::core::device::NetDevice;
use crate::net::core::skb::SkBuff;
use crate::util::error::KernelError;

pub const ETH_ALEN: usize = 6;
pub const ETH_HLEN: usize = 14;
/// Linux `ETH_MAX_MTU`
pub const ETH_MAX_MTU: u32 = 65535;
pub const ETH_BROADCAST: [u8; 6] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];

/// Generate a random locally-administered unicast Ethernet MAC address
/// (Linux `eth_hw_addr_random`).
pub fn eth_hw_addr_random() -> [u8; 6] {
    let r0 = crate::random::get_random_u32().to_ne_bytes();
    let r1 = crate::random::get_random_u32().to_ne_bytes();
    let mut mac = [r0[0], r0[1], r0[2], r0[3], r1[0], r1[1]];
    // Clear multicast bit (bit 0), set local-admin bit (bit 1).
    mac[0] = (mac[0] & !0x01) | 0x02;
    mac
}

/// Check that `addr` is a valid unicast Ethernet address (not multicast and
/// not all zeroes; Linux `is_valid_ether_addr`).
pub fn is_valid_ether_addr(addr: &[u8; 6]) -> bool {
    (addr[0] & 0x01) == 0 && *addr != [0; 6]
}

/// `set_mac` of a device that takes any station's address, up or not
/// (Linux eth_mac_addr with IFF_LIVE_ADDR_CHANGE)
pub fn eth_mac_addr(mac: &[u8; 6]) -> Result<(), KernelError> {
    if is_valid_ether_addr(mac) {
        Ok(())
    } else {
        Err(KernelError::AddressNotAvailable)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtherType {
    Ipv4,
    Arp,
    Ipv6,
    Vlan,
    Unknown(u16),
}

impl EtherType {
    /// Decode from big-endian wire value (host-order `u16`).
    pub fn from_be(value: u16) -> Self {
        match value {
            0x0800 => EtherType::Ipv4,
            0x0806 => EtherType::Arp,
            0x86DD => EtherType::Ipv6,
            0x8100 => EtherType::Vlan,
            v => EtherType::Unknown(v),
        }
    }

    /// Encode to wire EtherType value (host-order `u16`).
    pub const fn to_be(self) -> u16 {
        match self {
            EtherType::Ipv4 => 0x0800,
            EtherType::Arp => 0x0806,
            EtherType::Ipv6 => 0x86DD,
            EtherType::Vlan => 0x8100,
            EtherType::Unknown(v) => v,
        }
    }
}

impl Default for EtherType {
    fn default() -> Self {
        EtherType::Unknown(0)
    }
}

/// Classification of a received frame by destination MAC (Linux PACKET_*)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PktType {
    /// To us
    #[default]
    Host,
    /// To all
    Broadcast,
    /// To a group
    Multicast,
    /// To someone else (seen in promiscuous mode / by taps)
    OtherHost,
    /// Sent by us (taps only)
    Outgoing,
    /// Our own broadcast, looped back above the link layer: IP only,
    /// no taps
    Loopback,
}

impl PktType {
    /// Linux PACKET_* value (sll_pkttype)
    pub fn num(self) -> u8 {
        match self {
            PktType::Host => 0,
            PktType::Broadcast => 1,
            PktType::Multicast => 2,
            PktType::OtherHost => 3,
            PktType::Outgoing => 4,
            PktType::Loopback => 5,
        }
    }
}

/// Classify a received frame and strip its Ethernet header (Linux
/// `eth_type_trans`)
///
/// Sets `skb.protocol`, `skb.pkt_type` and the MAC header offset, pulls
/// the 14-byte header and returns the EtherType (host order), or None for
/// a runt frame.
pub fn eth_type_trans(skb: &mut SkBuff, dev: &NetDevice) -> Option<u16> {
    if !skb.may_pull(ETH_HLEN) {
        return None;
    }
    let data = skb.head();
    let mut dest = [0u8; ETH_ALEN];
    dest.copy_from_slice(&data[0..ETH_ALEN]);
    let proto = u16::from_be_bytes([data[12], data[13]]);

    // Linux order: our address first (lo's is all zeros), then group
    // addresses against the device's broadcast address (lo has none)
    skb.pkt_type = if dest == dev.mac() {
        PktType::Host
    } else if dest[0] & 0x01 != 0 {
        if dest == dev.broadcast() {
            PktType::Broadcast
        } else {
            PktType::Multicast
        }
    } else {
        PktType::OtherHost
    };
    skb.protocol = EtherType::from_be(proto);
    skb.mark_mac_header();
    skb.pull(ETH_HLEN)?;
    Some(proto)
}

/// Prepend an Ethernet header to `skb`.
pub fn eth_header(
    skb: &mut SkBuff,
    dest: &[u8; ETH_ALEN],
    source: &[u8; ETH_ALEN],
    proto: EtherType,
) -> Option<()> {
    let hdr = skb.push(ETH_HLEN)?;
    hdr[0..6].copy_from_slice(dest);
    hdr[6..12].copy_from_slice(source);
    let proto_bytes = proto.to_be().to_be_bytes();
    hdr[12..14].copy_from_slice(&proto_bytes);
    Some(())
}
