//! The link-layer addresses a device takes frames for besides its own
//! (Linux net/core/dev_addr_lists.c): unicast ones and multicast groups,
//! each with a count of its users.

use alloc::vec::Vec;

use crate::util::error::KernelError;

/// An Ethernet address
pub type HwAddr = [u8; 6];

/// Which frames a device shall pass on besides those to its own address
/// and broadcasts (what Linux ndo_set_rx_mode reads from the device)
#[derive(Clone, Copy)]
pub struct RxMode<'a> {
    /// Every frame (IFF_PROMISC)
    pub promisc: bool,
    /// Every multicast frame (IFF_ALLMULTI)
    pub allmulti: bool,
    pub uc: &'a [HwAddr],
    pub mc: &'a [HwAddr],
}

/// A list of addresses (Linux netdev_hw_addr_list), sorted; `refs` has
/// the users of each
#[derive(Default)]
pub struct HwAddrList {
    addrs: Vec<HwAddr>,
    refs: Vec<u32>,
}

impl HwAddrList {
    pub fn addrs(&self) -> &[HwAddr] {
        &self.addrs
    }

    /// One more user of `a` (Linux __hw_addr_add)
    pub fn add(&mut self, a: HwAddr) -> Result<(), KernelError> {
        match self.addrs.binary_search(&a) {
            Ok(i) => {
                let n = self.refs[i].checked_add(1);
                self.refs[i] = n.ok_or(KernelError::NoBufferSpace)?;
            }
            Err(i) => {
                let oom = |_| KernelError::OutOfMemory;
                self.addrs.try_reserve(1).map_err(oom)?;
                self.refs.try_reserve(1).map_err(oom)?;
                self.addrs.insert(i, a);
                self.refs.insert(i, 1);
            }
        }
        Ok(())
    }

    /// One user of `a` less, the last one takes it off the list (Linux
    /// __hw_addr_del)
    pub fn del(&mut self, a: HwAddr) -> Result<(), KernelError> {
        let i = self
            .addrs
            .binary_search(&a)
            .map_err(|_| KernelError::NotFound)?;
        self.refs[i] -= 1;
        if self.refs[i] == 0 {
            self.addrs.remove(i);
            self.refs.remove(i);
        }
        Ok(())
    }
}

/// The lists of a device (Linux net_device uc, mc, uc_promisc)
#[derive(Default)]
pub struct HwAddrs {
    pub uc: HwAddrList,
    pub mc: HwAddrList,
    /// The device is promiscuous for `uc`, as it cannot filter by it
    pub uc_promisc: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An address stays as long as it has users
    #[test]
    fn list_counts_users() {
        let mut l = HwAddrList::default();
        let (a, b) = ([2, 0, 0, 0, 0, 1], [1, 0, 0x5e, 0, 0, 1]);
        l.add(a).unwrap();
        l.add(b).unwrap();
        l.add(a).unwrap();
        assert_eq!(l.addrs(), [b, a]);
        l.del(a).unwrap();
        assert_eq!(l.addrs(), [b, a]);
        l.del(a).unwrap();
        assert_eq!(l.addrs(), [b]);
        assert!(matches!(l.del(a), Err(KernelError::NotFound)));
    }
}
