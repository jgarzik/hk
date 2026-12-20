//! Virtual network link kinds: `dummy` and `veth`
//!
//! Linux equivalents: `drivers/net/dummy.c`, `drivers/net/veth.c`.
//!
//! - `dummy`: Ethernet-like blackhole interface (`IFF_BROADCAST | IFF_NOARP`,
//!   `min_mtu = 0`, `max_mtu = 0`, drops all transmitted frames cleanly).
//! - `veth`: virtual Ethernet pair (`IFF_BROADCAST | IFF_MULTICAST`,
//!   `min_mtu = 68`, `max_mtu = 65535`). Carrier is off until both ends are
//!   administratively up (`IFF_UP`). Transmitted frames are delivered to the
//!   peer's receive path via `netif_rx`. Deleting either end unregisters both.
//!
//! ## Locking
//!
//! `VethOps.peer` is a leaf `spin::RwLock<Weak<NetDevice>>`, thread context
//! only: read under `NetDevice.ops` (transmit, open, stop, iflink) and written
//! under RTNL (pair creation and `detach_peer`). Peer upgrades and carrier
//! updates always run after dropping the lock.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};

use crate::net::device::{LinkInfo, NetDevice, NetDeviceOps};
use crate::net::ethernet::ETH_HLEN;
use crate::net::ethtool::set::{EthtoolSet, SetOps};
use crate::net::ethtool::{DUPLEX_FULL, EthtoolChannels, EthtoolInfo, PORT_TP};
use crate::net::features;
use crate::net::skb::SkBuff;
use crate::sync::spin::RwLock;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

/// Linux `IFNAMSIZ`
pub const IFNAMSIZ: usize = 16;
/// Linux `ETH_MAX_MTU`
pub const ETH_MAX_MTU: u32 = 65535;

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

/// Validate a network interface name (Linux `dev_valid_name`): non-empty,
/// shorter than `IFNAMSIZ`, not `"."` or `".."`, and containing no `'/'`,
/// `':'`, or ASCII whitespace.
pub fn dev_valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() >= IFNAMSIZ || name == "." || name == ".." {
        return false;
    }
    !name
        .bytes()
        .any(|b| b == b'/' || b == b':' || b.is_ascii_whitespace())
}

// ============================================================================
// dummy (Linux drivers/net/dummy.c)
// ============================================================================

/// Driver operations for a `dummy` interface.
pub struct DummyOps {
    mac: [u8; 6],
}

impl DummyOps {
    pub fn new(mac: [u8; 6]) -> Self {
        Self { mac }
    }
}

impl NetDeviceOps for DummyOps {
    /// Linux dummy_xmit
    fn xmit(&self, skb: Box<SkBuff>) -> Result<(), KernelError> {
        if let Some(dev) = &skb.dev {
            dev.stats.tx_sent(1, skb.len() as u64);
        }
        Ok(())
    }

    fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    fn mtu(&self) -> u32 {
        1500
    }

    fn features(&self) -> u64 {
        // Linux dummy_setup
        features::SG | features::HW_CSUM | features::GSO_SOFTWARE
    }

    fn max_mtu(&self) -> u32 {
        // Linux dummy_setup: max_mtu = 0 (unlimited)
        0
    }

    fn set_mac(&self, mac: &[u8; 6]) -> Result<(), KernelError> {
        eth_mac_addr(mac)
    }

    /// Linux dummy_change_carrier
    fn change_carrier(&self, dev: &NetDevice, on: bool) -> Result<(), KernelError> {
        if on {
            dev.netif_carrier_on();
        } else {
            dev.netif_carrier_off();
        }
        Ok(())
    }

    fn link_kind(&self) -> Option<&'static str> {
        Some("dummy")
    }

    fn ethtool_info(&self) -> EthtoolInfo {
        EthtoolInfo {
            driver: Some(crate::net::ethtool::DriverName::new("dummy")),
            // Linux dummy_ethtool_ops
            has_link: false,
            ..EthtoolInfo::default()
        }
    }
}

/// Construct a new unregistered `dummy` device.
pub fn new_dummy(name: String, mac: [u8; 6]) -> Result<Arc<NetDevice>, KernelError> {
    let ops = try_arc(DummyOps::new(mac))?;
    try_arc(NetDevice::new(name, mac, LinkInfo::DUMMY, ops))
}

// ============================================================================
// veth (Linux drivers/net/veth.c)
// ============================================================================

/// Driver operations for one end of a `veth` pair.
pub struct VethOps {
    mac: [u8; 6],
    /// Peer device (weak to prevent reference cycles; cleared on teardown).
    peer: RwLock<Weak<NetDevice>>,
}

impl VethOps {
    pub fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            peer: RwLock::new(Weak::new()),
        }
    }

    /// Connect this end to `peer` (called during pair creation under RTNL).
    pub fn set_peer(&self, peer: &Arc<NetDevice>) {
        *self.peer.write() = Arc::downgrade(peer);
    }

    fn peer(&self) -> Option<Arc<NetDevice>> {
        let w = self.peer.read().clone();
        w.upgrade()
    }
}

/// `dev` takes `skb`, an Ethernet frame: it is up and the frame is no
/// longer than its MTU and headers, a VLAN's included (Linux
/// __is_skb_forwardable)
fn is_skb_forwardable(dev: &NetDevice, skb: &SkBuff) -> bool {
    const VLAN_HLEN: usize = 4;
    // "don't care for length since it could be forwarded without TSO
    // segmentation"
    dev.is_up() && (skb.gso.is_gso() || skb.len() <= dev.mtu() as usize + ETH_HLEN + VLAN_HLEN)
}

/// What a frame carried to another device forgets (Linux
/// ____dev_forward_skb, skb_scrub_packet): its priority, and its mark if
/// the device is in another namespace
fn scrub(skb: &mut SkBuff, to: &NetDevice) {
    skb.priority = 0;
    let here = skb.dev.as_ref().and_then(|d| d.net());
    if !here.is_some_and(|net| to.net_is(&net)) {
        skb.mark = 0;
    }
}

impl NetDeviceOps for VethOps {
    fn xmit(&self, mut skb: Box<SkBuff>) -> Result<(), KernelError> {
        let Some(peer) = self.peer() else {
            return Err(KernelError::NoBufferSpace);
        };
        if skb.len() < ETH_HLEN {
            return Err(KernelError::NoBufferSpace);
        }
        // Linux veth_xmit -> veth_forward_skb -> __dev_forward_skb
        if !is_skb_forwardable(&peer, &skb) {
            peer.stats.inc_rx_dropped();
            return Err(KernelError::NoBufferSpace);
        }
        // Queued on the softnet backlog so RX runs outside the TX path
        skb.orphan();
        scrub(&mut skb, &peer);
        let len = skb.len();
        let dev = skb.dev.replace(Arc::clone(&peer));
        // Linux veth_forward_skb: NET_RX_DROP is a frame not sent
        if !crate::net::dev::netif_rx(skb) {
            return Err(KernelError::NoBufferSpace);
        }
        peer.stats.rx_packet(len);
        if let Some(dev) = dev {
            dev.stats.tx_sent(1, len as u64);
        }
        Ok(())
    }

    fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    fn features(&self) -> u64 {
        // Linux VETH_FEATURES
        features::SG | features::HW_CSUM | features::RXCSUM | features::GSO_SOFTWARE
    }

    fn mtu(&self) -> u32 {
        1500
    }

    fn max_mtu(&self) -> u32 {
        ETH_MAX_MTU
    }

    fn open(&self, dev: &NetDevice) -> Result<(), KernelError> {
        let peer = self.peer().ok_or(KernelError::NotConnected)?;
        if peer.is_up() {
            dev.netif_carrier_on();
            peer.netif_carrier_on();
        }
        Ok(())
    }

    fn stop(&self, dev: &NetDevice) -> Result<(), KernelError> {
        dev.netif_carrier_off();
        if let Some(peer) = self.peer() {
            peer.netif_carrier_off();
        }
        Ok(())
    }

    fn set_mac(&self, mac: &[u8; 6]) -> Result<(), KernelError> {
        eth_mac_addr(mac)
    }

    fn link_kind(&self) -> Option<&'static str> {
        Some("veth")
    }

    fn iflink(&self) -> Option<u32> {
        self.peer().map(|p| p.ifindex())
    }

    fn detach_peer(&self) -> Option<Arc<NetDevice>> {
        let old = core::mem::take(&mut *self.peer.write());
        old.upgrade()
    }

    fn ethtool_info(&self) -> EthtoolInfo {
        EthtoolInfo {
            driver: Some(crate::net::ethtool::DriverName::new("veth")),
            has_stats: true,
            // Linux veth_get_link_ksettings
            has_link_settings: true,
            speed: 10000,
            duplex: DUPLEX_FULL,
            port: PORT_TP,
            // One queue each way (Linux: as many as there are CPUs may
            // be had)
            channels: Some(EthtoolChannels {
                max_rx: 1,
                max_tx: 1,
                rx_count: 1,
                tx_count: 1,
                ..EthtoolChannels::default()
            }),
            set: SetOps {
                channels: true,
                ..SetOps::default()
            },
            ..EthtoolInfo::default()
        }
    }

    /// Linux veth_set_channels
    fn ethtool_set(&self, set: &EthtoolSet) -> Result<(), KernelError> {
        match set {
            EthtoolSet::Channels(c) if c.rx_count == 1 && c.tx_count == 1 => Ok(()),
            EthtoolSet::Channels(_) => Err(KernelError::InvalidArgument),
            _ => Err(KernelError::OperationNotSupported),
        }
    }
}

/// Construct a connected, unregistered `veth` pair `(primary, peer)`.
/// Both ends start with carrier off (Linux `veth_newlink` -> `netif_carrier_off`).
pub fn new_veth_pair(
    name: String,
    mac: [u8; 6],
    peer_name: String,
    peer_mac: [u8; 6],
) -> Result<(Arc<NetDevice>, Arc<NetDevice>), KernelError> {
    let ops_a = try_arc(VethOps::new(mac))?;
    let ops_b = try_arc(VethOps::new(peer_mac))?;
    let dev_a = try_arc(NetDevice::new(
        name,
        mac,
        LinkInfo::ETHER,
        Arc::clone(&ops_a) as Arc<dyn NetDeviceOps>,
    ))?;
    let dev_b = try_arc(NetDevice::new(
        peer_name,
        peer_mac,
        LinkInfo::ETHER,
        Arc::clone(&ops_b) as Arc<dyn NetDeviceOps>,
    ))?;
    dev_a.init_carrier_off();
    dev_b.init_carrier_off();
    ops_a.set_peer(&dev_b);
    ops_b.set_peer(&dev_a);
    Ok((dev_a, dev_b))
}
