//! net device tests

mod bridge_vxlan;
pub(crate) mod dev_gone;
mod ethtool;
pub(crate) mod link;
pub(crate) mod netdev;
mod netdev_ioctl;
pub(crate) mod vdev;

pub(super) fn run_tests() {
    dev_gone::run_tests();
    vdev::run_tests();
    bridge_vxlan::run_tests();
    link::run_tests();
    // Check the unconfigured interface before netdev and RX tests bring it up.
    netdev_ioctl::run_tests();
    ethtool::run_tests();
    netdev::run_tests();
    link::rx_mode::run_eth_tests();
}
