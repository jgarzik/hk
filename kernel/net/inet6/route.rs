//! IPv6 route lookup, PMTU exceptions, and input/output routing decisions
//! (Linux `net/ipv6/route.c`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering::Relaxed;

use crate::net::NetNamespace;
use crate::net::device::{NetDevice, flags as dev_flags};
use crate::net::inet::fib::RouteType;
use crate::net::inet6::devconf;
use crate::net::inet6::ifaddr::{ipv6_chk_addr, ipv6_dev_get_saddr};
use crate::net::ipv6::{IPV6_MIN_MTU, Ipv6Addr};
use crate::sync::spin::Mutex;
use crate::util::error::KernelError;

/// Flow lookup key for IPv6 routing (Linux `struct flowi6`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Flowi6 {
    pub saddr: Ipv6Addr,
    pub daddr: Ipv6Addr,
    pub oif: u32,
    pub iif: u32,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    pub tclass: u8,
    pub flowlabel: u32,
    pub mark: u32,
    pub uid: u32,
}

/// Resolved IPv6 route (Linux `struct rt6_info`).
#[derive(Clone)]
pub struct Rt6Info {
    pub dev: Arc<NetDevice>,
    pub gateway: Option<Ipv6Addr>,
    pub saddr: Ipv6Addr,
    pub daddr: Ipv6Addr,
    pub rtype: RouteType,
    pub table: u32,
    pub mtu: u32,
    pub hoplimit: u8,
    pub flags: u32,
    pub prefixlen: u8,
}

impl Rt6Info {
    /// Next-hop IPv6 address for NDP resolution (gateway if via router, else destination).
    pub fn nexthop(&self) -> Ipv6Addr {
        self.gateway.unwrap_or(self.daddr)
    }
}

/// Learned IPv6 PMTU exception entry (Linux `rt6_exception`).
#[derive(Clone, Copy)]
struct Pmtu6Entry {
    daddr: Ipv6Addr,
    oif: u32,
    mtu: u32,
    genid: u32,
    expires_ms: u64,
}

/// Per-namespace IPv6 PMTU exception table (leaf spin `Mutex`).
pub struct Pmtu6Table {
    entries: Mutex<Vec<Pmtu6Entry>>,
}

const PMTU6_MAX: usize = 256;
/// Default PMTU expiry (Linux `ip6_rt_mtu_expires` = 10 minutes).
const PMTU6_EXPIRES_MS: u64 = 600_000;

fn now_ms() -> u64 {
    #[cfg(not(test))]
    {
        crate::time::monotonic_ns() / 1_000_000
    }
    #[cfg(test)]
    {
        0
    }
}

impl Default for Pmtu6Table {
    fn default() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
        }
    }
}

impl Pmtu6Table {
    pub fn lookup(&self, net: &NetNamespace, daddr: Ipv6Addr, oif: u32) -> Option<u32> {
        let now = now_ms();
        let genid = net.fnhe_genid.load(Relaxed);
        let l = self.entries.lock();
        l.iter()
            .find(|e| {
                e.daddr == daddr
                    && (e.oif == 0 || e.oif == oif)
                    && e.genid == genid
                    && e.expires_ms > now
            })
            .map(|e| e.mtu)
    }

    pub fn update(&self, net: &NetNamespace, daddr: Ipv6Addr, oif: u32, mtu: u32) {
        let mtu = mtu.max(IPV6_MIN_MTU);
        let now = now_ms();
        let expires_ms = now.saturating_add(PMTU6_EXPIRES_MS);
        let genid = net.fnhe_genid.load(Relaxed);
        let mut l = self.entries.lock();
        l.retain(|e| e.genid == genid && e.expires_ms > now);
        if let Some(e) = l.iter_mut().find(|e| e.daddr == daddr && e.oif == oif) {
            e.mtu = e.mtu.min(mtu).max(IPV6_MIN_MTU);
            e.expires_ms = expires_ms;
            return;
        }
        if l.len() >= PMTU6_MAX {
            l.remove(0);
        }
        crate::util::kalloc::with_gfp(crate::mm::page_alloc::Gfp::ATOMIC, || {
            if l.try_reserve(1).is_ok() {
                l.push(Pmtu6Entry {
                    daddr,
                    oif,
                    mtu,
                    genid,
                    expires_ms,
                });
            }
        });
    }
}

/// Resolve an outbound IPv6 route (Linux `ip6_route_output_flags`).
pub fn ip6_route_output(net: &NetNamespace, fl: &Flowi6) -> Result<Rt6Info, KernelError> {
    // Link-local or interface-local destinations with explicit oif route directly on oif.
    if fl.daddr.needs_scope_id()
        && fl.oif != 0
        && let Some(dev) = net.dev_get_by_index(fl.oif)
    {
        if !dev.is_up() {
            return Err(KernelError::NetworkUnreachable);
        }
        let rtype = if ipv6_chk_addr(net, fl.daddr, Some(&dev), false) {
            RouteType::Local
        } else if fl.daddr.is_multicast() {
            RouteType::Multicast
        } else {
            RouteType::Unicast
        };
        let out_dev = if rtype == RouteType::Local {
            net.loopback().unwrap_or(dev)
        } else {
            dev
        };
        let saddr = if !fl.saddr.is_unspecified() {
            fl.saddr
        } else {
            ipv6_dev_get_saddr(net, Some(&out_dev), fl.daddr).unwrap_or(Ipv6Addr::UNSPECIFIED)
        };
        let mtu = effective_mtu(net, &out_dev, fl.daddr, 0);
        let hoplimit = devconf::hop_limit(&out_dev);
        return Ok(Rt6Info {
            dev: out_dev,
            gateway: None,
            saddr,
            daddr: fl.daddr,
            rtype,
            table: if rtype == RouteType::Local {
                crate::net::inet::fib::RT_TABLE_LOCAL
            } else {
                crate::net::inet::fib::RT_TABLE_MAIN
            },
            mtu,
            hoplimit,
            flags: 0,
            prefixlen: if rtype == RouteType::Local { 128 } else { 64 },
        });
    }

    let entry = net.fib6.rules.lookup(fl, |rule, table_id| {
        let tbl = net.fib6.get_table(table_id)?;
        let e = tbl.lookup(fl.daddr, fl.saddr, fl.oif)?;
        if rule.suppresses(e.dst_len, e.dev.as_deref()) {
            return None;
        }
        Some(e)
    })?;

    let Some(e) = entry else {
        return Err(KernelError::NetworkUnreachable);
    };

    match e.rtype {
        RouteType::Blackhole => return Err(KernelError::InvalidArgument),
        RouteType::Unreachable => return Err(KernelError::HostUnreachable),
        RouteType::Prohibit => return Err(KernelError::PermissionDenied),
        _ => {}
    }

    let dev = e.dev.clone().ok_or(KernelError::NetworkUnreachable)?;
    if !dev.is_up() {
        return Err(KernelError::NetworkUnreachable);
    }

    let saddr = if !fl.saddr.is_unspecified() {
        fl.saddr
    } else if let Some(ps) = e.prefsrc {
        ps
    } else {
        ipv6_dev_get_saddr(net, Some(&dev), fl.daddr).unwrap_or(Ipv6Addr::UNSPECIFIED)
    };
    let mtu = effective_mtu(net, &dev, fl.daddr, e.mtu);
    let hoplimit = if e.hoplimit != 0 {
        e.hoplimit
    } else {
        devconf::hop_limit(&dev)
    };

    Ok(Rt6Info {
        dev,
        gateway: e.gateway,
        saddr,
        daddr: fl.daddr,
        rtype: e.rtype,
        table: e.table,
        mtu,
        hoplimit,
        flags: e.flags,
        prefixlen: e.dst_len,
    })
}

/// Input routing verdict (Linux `ip6_route_input`).
pub enum Input6 {
    Local,
    Forward(Rt6Info),
    Drop,
}

/// Classify a received IPv6 packet on `in_dev` as local delivery, forward, or drop.
pub fn ip6_route_input(
    net: &NetNamespace,
    in_dev: &NetDevice,
    saddr: Ipv6Addr,
    daddr: Ipv6Addr,
    tclass: u8,
    flowlabel: u32,
) -> Input6 {
    if daddr.is_multicast() {
        let scope = daddr.octets()[1] & 0x0f;
        if scope == 0 || (scope == 1 && !in_dev.is_loopback()) {
            return Input6::Drop;
        }
        if daddr == Ipv6Addr::ALL_NODES_LINK_LOCAL
            || (daddr == Ipv6Addr::ALL_NODES_IF_LOCAL && in_dev.is_loopback())
            || in_dev.in6_dev().mc_check(daddr)
        {
            return Input6::Local;
        }
        return Input6::Drop;
    }

    // Loopback address `::1` is only valid on loopback.
    if daddr.is_loopback() {
        return if in_dev.admin_flags() & dev_flags::IFF_LOOPBACK != 0 {
            Input6::Local
        } else {
            Input6::Drop
        };
    }

    // Local address on receiving device (or any device for non-link-local).
    let scope_dev = daddr.needs_scope_id().then_some(in_dev);
    if ipv6_chk_addr(net, daddr, scope_dev, false) {
        return Input6::Local;
    }

    // Never forward link-local destinations or packets when forwarding is off.
    if daddr.is_link_local() || saddr.is_link_local() || !devconf::forwarding(in_dev) {
        return Input6::Drop;
    }

    let fl = Flowi6 {
        saddr,
        daddr,
        iif: in_dev.ifindex(),
        tclass,
        flowlabel,
        ..Flowi6::default()
    };
    match ip6_route_output(net, &fl) {
        Ok(rt) if rt.rtype == RouteType::Local => Input6::Local,
        Ok(rt) if rt.rtype == RouteType::Unicast => Input6::Forward(rt),
        _ => Input6::Drop,
    }
}

fn effective_mtu(net: &NetNamespace, dev: &NetDevice, daddr: Ipv6Addr, route_mtu: u32) -> u32 {
    let mut mtu = devconf::mtu6(dev);
    if route_mtu >= IPV6_MIN_MTU {
        mtu = mtu.min(route_mtu);
    }
    if let Some(learned) = net.pmtu6.lookup(net, daddr, dev.ifindex()) {
        mtu = mtu.min(learned);
    }
    mtu.max(IPV6_MIN_MTU)
}
