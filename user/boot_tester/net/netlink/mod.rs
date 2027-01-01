//! net netlink tests

pub(crate) mod genetlink;
pub(crate) mod messages;
mod netconf;
mod nftables;
mod nl_diag;
mod nl_dump;
mod nl_policy;
mod nl_sock;
mod nl_strict;
pub(crate) mod rtnl_ack;
pub(crate) mod rtnl_link;
pub(crate) mod rtnl_link_set;
mod wireguard;

pub(super) fn run_tests() {
    messages::run_tests();
    nl_sock::run_tests();
    nl_dump::run_tests();
    nl_strict::run_tests();
    nl_diag::run_tests();
    rtnl_ack::run_tests();
    rtnl_link::run_tests();
    rtnl_link_set::run_tests();
    genetlink::run_tests();
    nl_policy::run_tests();
    netconf::run_tests();
    nftables::run_tests();
    wireguard::run_tests();
}
