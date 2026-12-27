//! Changes to a device's link settings, rings and channels, by ioctl or
//! netlink (Linux net/ethtool/{ioctl,linkmodes,linkinfo,rings,channels}.c)

use super::{
    DUPLEX_FULL, DUPLEX_HALF, DUPLEX_UNKNOWN, EthtoolChannels, EthtoolRing, SPEED_UNKNOWN,
};
use crate::net::core::device::NetDevice;
use crate::net::core::rtnl::RtnlGuard;
use crate::util::error::KernelError;

/// What a driver can change (Linux: the ethtool_ops it has)
#[derive(Clone, Copy, Debug, Default)]
pub struct SetOps {
    pub link: bool,
    pub ring: bool,
    pub channels: bool,
}

/// A change for the driver, checked against what it told
#[derive(Clone, Copy, Debug)]
pub enum EthtoolSet {
    Link { speed: u32, duplex: u8 },
    Ring(EthtoolRing),
    Channels(EthtoolChannels),
}

/// Which count is wrong, of a ring or channel request
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    Rx,
    Tx,
    Other,
    Combined,
}

/// Set the speed and duplex a virtual device tells, which mean nothing
/// to it. `plain`: the request has nothing else in it (Linux
/// ethtool_virtdev_set_link_ksettings).
pub fn link(
    rtnl: &RtnlGuard,
    dev: &NetDevice,
    speed: u32,
    duplex: u8,
    plain: bool,
) -> Result<(), KernelError> {
    let speed_ok = speed <= i32::MAX as u32 || speed == SPEED_UNKNOWN;
    let duplex_ok = matches!(duplex, DUPLEX_HALF | DUPLEX_FULL | DUPLEX_UNKNOWN);
    if !(speed_ok && duplex_ok && plain) {
        return Err(KernelError::InvalidArgument);
    }
    dev.ethtool_set(rtnl, &EthtoolSet::Link { speed, duplex })
}

/// The ring size of `r` above its maximum
pub fn bad_ring(r: &EthtoolRing) -> Option<Bad> {
    if r.rx_pending > r.rx_max_pending {
        Some(Bad::Rx)
    } else if r.tx_pending > r.tx_max_pending {
        Some(Bad::Tx)
    } else {
        None
    }
}

/// The channel count of `c` above its maximum
pub fn too_many(c: &EthtoolChannels) -> Option<Bad> {
    if c.rx_count > c.max_rx {
        Some(Bad::Rx)
    } else if c.tx_count > c.max_tx {
        Some(Bad::Tx)
    } else if c.other_count > c.max_other {
        Some(Bad::Other)
    } else if c.combined_count > c.max_combined {
        Some(Bad::Combined)
    } else {
        None
    }
}

/// The direction `c` leaves without a channel
pub fn too_few(c: &EthtoolChannels) -> Option<Bad> {
    if c.combined_count != 0 {
        None
    } else if c.rx_count == 0 {
        Some(Bad::Rx)
    } else if c.tx_count == 0 {
        Some(Bad::Tx)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits() {
        let mut r = EthtoolRing {
            rx_max_pending: 256,
            tx_max_pending: 256,
            rx_pending: 256,
            tx_pending: 0,
        };
        assert_eq!(bad_ring(&r), None);
        r.tx_pending = 257;
        assert_eq!(bad_ring(&r), Some(Bad::Tx));

        let mut c = EthtoolChannels {
            max_combined: 1,
            combined_count: 1,
            ..EthtoolChannels::default()
        };
        assert_eq!((too_many(&c), too_few(&c)), (None, None));
        c.combined_count = 2;
        assert_eq!(too_many(&c), Some(Bad::Combined));
        c.combined_count = 0;
        assert_eq!(too_few(&c), Some(Bad::Rx));
        c.rx_count = 1;
        assert_eq!((too_many(&c), too_few(&c)), (Some(Bad::Rx), Some(Bad::Tx)));
    }
}
