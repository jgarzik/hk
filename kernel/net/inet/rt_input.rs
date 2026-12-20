//! IPv4 input routing (Linux net/ipv4/route.c ip_route_input_slow,
//! net/ipv4/fib_frontend.c fib_validate_source): what becomes of a
//! packet received on a device. There is no route cache, so every
//! packet takes the slow path, and no multicast routing.
//!
//! Locking: none of its own; the tables and addresses are read under
//! RCU, the device settings as plain ints.

use alloc::sync::Arc;

use crate::net::NetNamespace;
use crate::net::device::NetDevice;
use crate::net::inet::devconf::{self, ci};
use crate::net::inet::fib::{FibEntry, FlowKey, RouteType};
use crate::net::inet::ifaddr::{
    RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE, inet_addr_onlink, inet_select_addr,
    ip_dev_find,
};
use crate::net::inet::route::{self, LOOPBACK_IFINDEX, OutKey, Rtable};
use crate::net::ipv4::Ipv4Addr;
use crate::net::mib::LINUX_MIB_IPRPFILTER;
use crate::util::error::KernelError;

/// Why no route is made (Linux enum skb_drop_reason, the ones told
/// apart)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A source or destination no packet from outside has (Linux
    /// IP_INVALID_SOURCE, IP_LOCAL_SOURCE, IP_LOCALNET)
    Source,
    Dest,
    /// The way back to the source is another (Linux IP_RPFILTER)
    RpFilter,
    /// Nothing an ARP request is answered for
    NotIp,
}

/// An input route (Linux struct rtable with rt_is_input)
pub enum Input {
    /// For one of our addresses (input ip_local_deliver)
    Local(Arc<FibEntry>),
    /// A limited or a subnet's broadcast
    Broadcast(Option<Arc<FibEntry>>),
    /// Through us (input ip_forward); the sender has a better way
    /// (IPSKB_DOREDIRECT)
    Forward(Rtable, bool),
    /// Nowhere (input ip_error), and why
    Error(KernelError),
    Drop(Reason),
}

/// A packet to route: what the lookup sees of it
#[derive(Clone, Copy)]
pub struct InKey<'a> {
    pub dev: &'a Arc<NetDevice>,
    pub saddr: Ipv4Addr,
    pub daddr: Ipv4Addr,
    /// TOS without ECN, mark, protocol and ports
    pub k: OutKey,
    /// It is an IP packet, not an ARP request for `daddr`
    pub ip: bool,
}

impl InKey<'_> {
    fn flow(&self) -> FlowKey {
        FlowKey {
            daddr: self.daddr,
            saddr: self.saddr,
            iif: self.dev.ifindex(),
            tos: self.k.tos,
            mark: self.k.mark,
            uid: self.k.uid,
            proto: self.k.proto,
            sport: self.k.sport,
            dport: self.k.dport,
            ..Default::default()
        }
    }
}

/// What the addresses alone say (Linux ip_route_input_slow before the
/// lookup)
#[derive(Debug, PartialEq, Eq)]
enum Pre {
    Drop(Reason),
    /// A limited broadcast
    Broadcast,
    Lookup,
}

/// The addresses no lookup is needed for; `localnet`: 127/8 is routed
/// here (Linux IN_DEV_NET_ROUTE_LOCALNET)
fn weird(saddr: Ipv4Addr, daddr: Ipv4Addr, localnet: impl Fn() -> bool) -> Pre {
    if saddr.is_multicast() || saddr.is_broadcast() {
        return Pre::Drop(Reason::Source);
    }
    // 0.0.0.0 sends to everybody only (DHCP); to 0.0.0.0 is the oldest
    // form of that
    if daddr.is_broadcast() || (saddr.is_unspecified() && daddr.is_unspecified()) {
        return Pre::Broadcast;
    }
    if saddr.is_unspecified() {
        return Pre::Drop(Reason::Source);
    }
    if daddr.is_unspecified() {
        return Pre::Drop(Reason::Dest);
    }
    if daddr.is_loopback() && !localnet() {
        return Pre::Drop(Reason::Dest);
    }
    if saddr.is_loopback() && !daddr.is_loopback() && !localnet() {
        return Pre::Drop(Reason::Source);
    }
    Pre::Lookup
}

/// Route a packet received on a device other than lo (Linux
/// ip_route_input_noref: ip_route_input_slow); a dropped one is logged
/// and counted
pub fn input(net: &NetNamespace, p: &InKey<'_>) -> Input {
    let r = slow(net, p);
    if let Input::Drop(why) = r {
        dropped(net, p, why);
    }
    r
}

fn slow(net: &NetNamespace, p: &InKey<'_>) -> Input {
    if !p.dev.in_dev().is_on() {
        return Input::Drop(Reason::NotIp);
    }
    if p.daddr.is_multicast() {
        // No group is joined (Linux ip_route_input_rcu)
        return Input::Drop(Reason::NotIp);
    }
    let cnf = &p.dev.in_dev().cnf;
    match weird(p.saddr, p.daddr, || {
        devconf::orconf(net, cnf, ci::ROUTE_LOCALNET)
    }) {
        Pre::Drop(why) => return Input::Drop(why),
        Pre::Broadcast => return brd_input(net, p, None),
        Pre::Lookup => {}
    }
    let forward = devconf::forward(p.dev);
    let flow = p.flow();
    let res = match net.fib.lookup(&flow) {
        Ok(r) => r,
        Err(e) if forward => return Input::Error(e),
        Err(_) => return Input::Error(KernelError::HostUnreachable),
    };
    match res.rtype {
        RouteType::Broadcast if devconf::andconf(net, cnf, ci::BC_FORWARDING) => {
            mkroute(net, p, res, flow)
        }
        RouteType::Broadcast => brd_input(net, p, Some(res)),
        RouteType::Local => match validate_source(net, p, p.daddr, 0) {
            Ok(_) => Input::Local(res),
            Err(why) => Input::Drop(why),
        },
        _ if !forward => Input::Error(KernelError::HostUnreachable),
        RouteType::Unicast => mkroute(net, p, res, flow),
        _ => Input::Drop(Reason::Dest),
    }
}

/// A broadcast for us (Linux brd_input)
fn brd_input(net: &NetNamespace, p: &InKey<'_>, res: Option<Arc<FibEntry>>) -> Input {
    if !p.ip {
        return Input::Drop(Reason::NotIp);
    }
    if !p.saddr.is_unspecified()
        && let Err(why) = validate_source(net, p, Ipv4Addr(0), 0)
    {
        return Input::Drop(why);
    }
    Input::Broadcast(res)
}

/// The route of a packet passing through (Linux ip_mkroute_input,
/// __mkroute_input)
fn mkroute(net: &NetNamespace, p: &InKey<'_>, res: Arc<FibEntry>, flow: FlowKey) -> Input {
    let Ok(nh) = res.select_nh(&flow, net.hash_mix) else {
        return Input::Error(KernelError::NetworkUnreachable);
    };
    let near = match validate_source(net, p, p.daddr, nh.dev.ifindex()) {
        Ok(n) => n,
        Err(why) => return Input::Drop(why),
    };
    let same = Arc::ptr_eq(&nh.dev, p.dev);
    let cnf = &nh.dev.in_dev().cnf;
    let on = |i| devconf::orconf(net, cnf, i);
    // The sender is on the link the packet goes back to: it could have
    // sent it to the next hop itself
    let redirect = same
        && near
        && p.ip
        && on(ci::SEND_REDIRECTS)
        && (on(ci::SHARED_MEDIA)
            || inet_addr_onlink(&nh.dev, p.saddr, nh.gateway.unwrap_or_default()));
    // An ARP request is not answered for an address on its own link,
    // but for private VLANs
    if !p.ip && same && !on(ci::PROXY_ARP_PVLAN) {
        return Input::Drop(Reason::NotIp);
    }
    let mut rt = Rtable::through(res, nh, p.daddr);
    route::bind_exception(net, &mut rt);
    Input::Forward(rt, redirect)
}

/// May a packet from `p.saddr` to `dst` come in on `p.dev` (Linux
/// fib_validate_source; `oif`: the device it leaves by, 0 if none)? If
/// so, whether its source is on that very link.
fn validate_source(
    net: &NetNamespace,
    p: &InKey<'_>,
    dst: Ipv4Addr,
    oif: u32,
) -> Result<bool, Reason> {
    let cnf = &p.dev.in_dev().cnf;
    let rpf = devconf::maxconf(net, cnf, ci::RP_FILTER);
    let redirects = || devconf::orconf(net, cnf, ci::SEND_REDIRECTS);
    if rpf == 0 && (p.dev.ifindex() != oif || !redirects()) {
        if devconf::orconf(net, cnf, ci::ACCEPT_LOCAL) {
            return Ok(false);
        }
        // With custom local routes the addresses alone do not tell what
        // is ours, with custom rules they may tell too much
        if !net.fib.custom() {
            return match ip_dev_find(net, p.saddr) {
                Some(_) => Err(Reason::Source),
                None => Ok(false),
            };
        }
    }
    full_check(net, p, dst, oif, rpf)
}

/// Look the way back to the source up (Linux __fib_validate_source), as
/// for an answer that comes in by `oif`, or from here if 0
fn full_check(
    net: &NetNamespace,
    p: &InKey<'_>,
    dst: Ipv4Addr,
    oif: u32,
    rpf: i32,
) -> Result<bool, Reason> {
    let in_dev = p.dev.in_dev();
    let vmark = devconf::orconf(net, &in_dev.cnf, ci::SRC_VMARK);
    let mut key = FlowKey {
        daddr: p.saddr,
        saddr: dst,
        iif: if oif != 0 { oif } else { LOOPBACK_IFINDEX },
        tos: p.k.tos,
        mark: if vmark { p.k.mark } else { 0 },
        proto: p.k.proto,
        sport: p.k.dport,
        dport: p.k.sport,
        ..Default::default()
    };
    let last_resort = if rpf != 0 {
        Err(Reason::RpFilter)
    } else {
        Ok(false)
    };
    let Ok(res) = net.fib.lookup(&key) else {
        return last_resort;
    };
    match res.rtype {
        RouteType::Unicast => {}
        RouteType::Local if devconf::orconf(net, &in_dev.cnf, ci::ACCEPT_LOCAL) => {}
        _ => return Err(Reason::Source),
    }
    if res.uses_oif(p.dev.ifindex()) {
        return Ok(res.nhc_scope(&key) >= RT_SCOPE_HOST);
    }
    if !in_dev.has_addrs() {
        return last_resort;
    }
    if rpf == 1 {
        return Err(Reason::RpFilter);
    }
    key.oif = p.dev.ifindex();
    key.ignore_linkstate = true;
    Ok(net
        .fib
        .lookup(&key)
        .is_ok_and(|r| r.rtype == RouteType::Unicast && r.nhc_scope(&key) >= RT_SCOPE_HOST))
}

/// Log and count a packet no route is made for (Linux
/// ip_handle_martian_source, martian_destination, ip_rcv_finish_core's
/// drop_error)
#[cold]
fn dropped(net: &NetNamespace, p: &InKey<'_>, why: Reason) {
    if why == Reason::RpFilter && p.ip {
        net.mib.net.inc(LINUX_MIB_IPRPFILTER);
    }
    let what = match why {
        Reason::NotIp => return,
        Reason::Dest => "destination",
        Reason::Source | Reason::RpFilter => "source",
    };
    if devconf::orconf(net, &p.dev.in_dev().cnf, ci::LOG_MARTIANS) && crate::net::net_ratelimit() {
        crate::printkln!(
            "IPv4: martian {} (src={}, dst={}, dev={})",
            what,
            p.saddr,
            p.daddr,
            p.dev.name()
        );
    }
}

/// The route of a forwarded packet that went out lo and came back: it
/// keeps the one it had (Linux: its dst, input ip_forward), so it goes
/// around until its TTL is spent
pub fn forwarded_to_lo(net: &NetNamespace, p: &InKey<'_>) -> Input {
    let flow = p.flow();
    let Ok(res) = net.fib.lookup(&flow) else {
        return Input::Error(KernelError::HostUnreachable);
    };
    let Ok(nh) = res.select_nh(&flow, net.hash_mix) else {
        return Input::Error(KernelError::NetworkUnreachable);
    };
    Input::Forward(Rtable::through(res, nh, p.daddr), false)
}

/// The address of ours a received packet's options name (Linux
/// fib_compute_spec_dst): the one it was for if `local`, else the one
/// we would answer its sender from
pub fn spec_dst(net: &NetNamespace, p: &InKey<'_>, local: bool) -> Ipv4Addr {
    if local {
        return p.daddr;
    }
    if p.saddr.is_unspecified() {
        return inet_select_addr(net, p.dev, p.saddr, RT_SCOPE_LINK).unwrap_or_default();
    }
    let vmark = devconf::orconf(net, &p.dev.in_dev().cnf, ci::SRC_VMARK);
    let key = FlowKey {
        daddr: p.saddr,
        iif: LOOPBACK_IFINDEX,
        tos: p.k.tos,
        mark: if vmark { p.k.mark } else { 0 },
        ..Default::default()
    };
    route::prefsrc(net, &key)
        .or_else(|| inet_select_addr(net, p.dev, p.saddr, RT_SCOPE_UNIVERSE))
        .unwrap_or_default()
}

/// The answer of "ip route get ... iif": the input route as an
/// [`Rtable`], local ones out of lo (Linux inet_rtm_getroute's
/// ip_route_input_rcu, ip_rt_get_dev)
pub fn input_key(
    net: &NetNamespace,
    daddr: Ipv4Addr,
    saddr: Ipv4Addr,
    iif: u32,
    k: &OutKey,
) -> Result<Rtable, KernelError> {
    let dev = net.dev_get_by_index(iif).ok_or(KernelError::NoDevice)?;
    let p = InKey {
        dev: &dev,
        saddr,
        daddr,
        k: *k,
        ip: true,
    };
    let (rtype, fi) = match input(net, &p) {
        Input::Forward(rt, _) => return Ok(rt),
        Input::Error(e) => return Err(e),
        Input::Drop(_) => return Err(KernelError::InvalidArgument),
        Input::Local(fi) => (RouteType::Local, Some(fi)),
        Input::Broadcast(fi) => (RouteType::Broadcast, fi),
    };
    let lo = net.loopback().ok_or(KernelError::NetworkUnreachable)?;
    Ok(Rtable {
        mtu: route::dev_mtu(&lo),
        dev: lo,
        rtype,
        saddr: Ipv4Addr(0),
        daddr,
        gateway: None,
        table: fi.as_ref().map_or(0, |e| e.table),
        mtu_locked: false,
        fi,
        nh_exceptions: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    #[test]
    fn addresses_without_a_lookup() {
        let pre = |s, d| weird(s, d, || false);
        let (peer, me) = (ip(10, 0, 2, 3), ip(10, 0, 2, 15));
        let (zero, all) = (ip(0, 0, 0, 0), ip(255, 255, 255, 255));
        let (source, dest) = (Pre::Drop(Reason::Source), Pre::Drop(Reason::Dest));
        assert_eq!(pre(peer, me), Pre::Lookup);
        // DHCP, and the oldest form of a broadcast
        assert_eq!(pre(zero, all), Pre::Broadcast);
        assert_eq!(pre(zero, zero), Pre::Broadcast);
        assert_eq!(pre(peer, all), Pre::Broadcast);
        assert_eq!(pre(zero, me), source);
        assert_eq!(pre(peer, zero), dest);
        assert_eq!(pre(ip(224, 0, 0, 1), me), source);
        assert_eq!(pre(all, all), source);
        // The rest of 0.0.0.0/8 is unicast (Linux ipv4_is_zeronet)
        assert_eq!(pre(ip(0, 1, 2, 3), me), Pre::Lookup);
        assert_eq!(pre(peer, ip(0, 1, 2, 3)), Pre::Lookup);
    }

    #[test]
    fn loopback_addresses_need_route_localnet() {
        let (peer, lo) = (ip(10, 0, 2, 3), ip(127, 0, 0, 1));
        for (s, d, why) in [
            (lo, peer, Reason::Source),
            (peer, lo, Reason::Dest),
            (lo, lo, Reason::Dest),
        ] {
            assert_eq!(weird(s, d, || false), Pre::Drop(why));
            assert_eq!(weird(s, d, || true), Pre::Lookup);
        }
    }
}
