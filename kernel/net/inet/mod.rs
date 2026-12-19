//! IPv4 configuration: interface addresses, FIB and routing
//!
//! Family-specific; IPv6 gets a sibling `inet6` with the same shape
//! (per-device address list, per-namespace FIB, input/output routing).

pub mod devconf;
pub mod fib;
pub mod fib_rules;
pub mod forward;
pub mod frag;
pub mod ifaddr;
pub mod netconf;
pub mod nexthop;
pub mod options;
pub mod peer;
pub mod port;
pub mod route;
pub mod rt_input;
