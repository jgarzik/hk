//! IPv6 network-layer state, sibling to `net::inet` (Linux `net/ipv6/`).

pub mod devconf;
pub mod fib;
pub mod fib_rules;
pub mod frag;
pub mod ifaddr;
pub mod proc;
pub mod route;
pub mod rtnetlink;
