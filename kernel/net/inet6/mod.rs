//! IPv6 network and transport layer (Linux `net/ipv6/`).

pub mod af_inet6;
pub mod devconf;
pub mod fib;
pub mod fib_rules;
pub mod frag;
pub mod icmpv6;
pub mod ifaddr;
pub mod ipv6;
pub mod ndisc;
pub mod ping6;
pub mod proc;
pub mod raw6;
pub mod route;
pub mod rtnetlink;
pub mod tcp6;
pub mod udp6;
