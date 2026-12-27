//! Networking tests

pub(crate) mod bench;
mod bpf;
pub(crate) mod device;
mod icmp6_err;
mod icmp6_pmtu;
mod icmp6_raw;
mod ip6_frag;
mod ip6_fwd;
pub(crate) mod ipv4;
mod ipv6;
mod ipv6_bind;
mod ipv6_opt;
mod ndisc_na;
mod ndisc_ns;
mod ndisc_ra;
pub(crate) mod net_stress;
pub(crate) mod netlink;
pub(crate) mod nl;
pub(crate) mod packet;
pub(crate) mod routing;
pub(crate) mod sk;
pub(crate) mod socket;
pub(crate) mod tcp;
mod udp;
pub(crate) mod unix;

pub fn run_tests() {
    socket::run_tests();
    unix::run_tests();
    udp::run_tests();
    // Netlink and FIB flush inspect an unconfigured eth0.
    netlink::run_tests();
    routing::run_tests();
    device::run_tests();
    routing::neighbors();
    ipv4::run_tests();
    ipv6::run_tests();
    ipv6_bind::run_tests();
    ipv6_opt::run_tests();
    icmp6_err::run_tests();
    icmp6_raw::run_tests();
    icmp6_pmtu::run_tests();
    ndisc_ns::run_tests();
    ndisc_ra::run_tests();
    ndisc_na::run_tests();
    ip6_fwd::run_tests();
    ip6_frag::run_tests();
    packet::run_tests();
    tcp::run_tests();
    net_stress::run_tests();
    bench::run_tests();
    bpf::run_tests();
}
