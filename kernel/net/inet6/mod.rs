//! IPv6 network layer and the AF_INET6 socket layer (Linux `net/ipv6/`).

pub mod af_inet6;
pub mod devconf;
pub mod fib;
pub mod fib_rules;
pub mod frag;
pub mod icmpv6;
pub mod ifaddr;
pub mod ipv6;
pub mod ndisc;
pub mod proc;
pub mod route;
pub mod rtnetlink;
pub mod sysctl;
