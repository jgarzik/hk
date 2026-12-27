//! `AF_INET6` `NETLINK_ROUTE` handlers (Linux `net/ipv6/addrconf.c`,
//! `net/ipv6/route.c`).
//!
//! Handles `RTM_{NEW,DEL,GET}ADDR`, `RTM_{NEW,DEL,GET}ROUTE`,
//! `RTM_GETNETCONF`, and `IFLA_AF_SPEC` (`AF_INET6`) for IPv6.
//! (`RTM_{NEW,DEL,GET}RULE` for both `AF_INET` and `AF_INET6` run through
//! `net::core::fib_rules`.)

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::device::NetDevice;
use crate::net::core::rtnl;
use crate::net::inet::fib;
use crate::net::inet::ifaddr::{IFA_F_NOPREFIXROUTE, IFA_F_PERMANENT};
use crate::net::inet6::devconf::{self, ci};
use crate::net::inet6::fib::{Fib6Config, Fib6Entry, IP6_RT_PRIO_USER};
use crate::net::inet6::ifaddr::{IFA_F_NODAD, Inet6Ifaddr, inet6_del_ifa, inet6_insert_ifa};
use crate::net::inet6::ipv6::Ipv6Addr;
use crate::net::inet6::route::{Flowi6, ip6_route_output};
use crate::net::netlink::attr::{Attrs, Hdr, NlBuf, attr_size, msg_size, nlmsg_new};
use crate::net::netlink::policy::{DEPRECATED_STRICT, Kind, Policy, table};
use crate::net::netlink::rtnetlink::{
    DumpCtx, DumpCursor, DumpStart, RTM_DELADDR, RTM_DELROUTE, RTM_GETADDR, RTM_GETROUTE,
    RTM_NEWADDR, RTM_NEWROUTE, RTNL_FLAG_NONE, RtnlAfOps, fill_netconf_dev, reply,
    rtnl_af_register, rtnl_handler, rtnl_register_many,
};
use crate::net::netlink::{
    ExtAck, NETLINK_ROUTE, NLM_F_DUMP_FILTERED, NlInfo, NlSock, kernel_skb, notify as nl_notify,
    sflags,
};
use crate::net::uapi::{
    IFA_ADDRESS, IFA_CACHEINFO, IFA_FLAGS, IFA_LOCAL, IFA_MAX, IFA_PROTO, IFA_RT_PRIORITY,
    IFA_TARGET_NETNSID, INFINITY_LIFE_TIME, NETCONFA_FORWARDING, NETCONFA_IFINDEX,
    NETCONFA_IFINDEX_ALL as NETCONFA_ALL, NETCONFA_IFINDEX_DEFAULT as NETCONFA_DEFAULT,
    NETCONFA_IGNORE_ROUTES_WITH_LINKDOWN, NETCONFA_MC_FORWARDING, NETCONFA_PROXY_NEIGH,
    NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, RT_TABLE_MAIN, RTA_CACHEINFO, RTA_DST, RTA_GATEWAY,
    RTA_IIF, RTA_MARK, RTA_MAX, RTA_METRICS, RTA_OIF, RTA_PREFSRC, RTA_PRIORITY, RTA_SRC,
    RTA_TABLE, RTM_DELNETCONF, RTM_GETNETCONF, RTM_NEWNETCONF, RTPROT_KERNEL, RouteType,
};
use crate::task::CAP_NET_ADMIN;
use crate::util::error::KernelError;

pub use crate::net::uapi::AF_INET6;
pub const RTNLGRP_IPV6_IFADDR: u32 = 9;
pub const RTNLGRP_IPV6_ROUTE: u32 = 11;
pub const RTNLGRP_IPV6_NETCONF: u32 = 25;

// RTAX_*
const RTAX_MTU: u16 = 2;
const RTAX_HOPLIMIT: u16 = 10;

// IFLA_INET6_*
const IFLA_INET6_FLAGS: u16 = 1;
const IFLA_INET6_CONF: u16 = 2;
const IFLA_INET6_ADDR_GEN_MODE: u16 = 8;

const RTM_F_CLONED: u32 = 0x200;
const RTM_F_PREFIX: u32 = 0x800;

static ADDR6_DUMP_POLICY: Policy = Policy::new(&table::<{ IFA_MAX as usize + 1 }>(&[(
    IFA_TARGET_NETNSID,
    Kind::S32,
)]));

static ROUTE6_DUMP_POLICY: Policy = Policy::new(&table::<{ RTA_MAX as usize + 1 }>(&[
    (RTA_OIF, Kind::U32),
    (RTA_TABLE, Kind::U32),
]));

/// Register `AF_INET6` rtnetlink handlers and `IFLA_AF_SPEC` callbacks.
pub fn init() {
    rtnl_af_register(
        AF_INET6,
        RtnlAfOps {
            validate_link_af: |b, _ext| validate_link_af6(b),
            set_link_af: |_r, _net, dev, b, _ext| set_link_af6(dev, b),
        },
    );
    rtnl_register_many(&[
        rtnl_handler(
            AF_INET6,
            RTM_NEWADDR,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(newaddr6),
            None,
        ),
        rtnl_handler(
            AF_INET6,
            RTM_DELADDR,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(do_deladdr6),
            None,
        ),
        rtnl_handler(
            AF_INET6,
            RTM_GETADDR,
            None,
            RTNL_FLAG_NONE,
            None,
            Some(dump_start_addr6),
        ),
        rtnl_handler(
            AF_INET6,
            RTM_NEWROUTE,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(newroute6),
            None,
        ),
        rtnl_handler(
            AF_INET6,
            RTM_DELROUTE,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(do_delroute6),
            None,
        ),
        rtnl_handler(
            AF_INET6,
            RTM_GETROUTE,
            None,
            RTNL_FLAG_NONE,
            Some(do_getroute6),
            Some(dump_start_route6),
        ),
        rtnl_handler(
            AF_INET6,
            RTM_GETNETCONF,
            None,
            RTNL_FLAG_NONE,
            Some(do_getnetconf6),
            Some(dump_start_netconf6),
        ),
    ]);
}

fn do_deladdr6(
    sk: &NlSock,
    _h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    deladdr6(sk, p, nl, ext)
}

fn do_delroute6(
    sk: &NlSock,
    _h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    delroute6(sk, p, nl, ext)
}

fn do_getroute6(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    _ext: &ExtAck,
) -> Result<(), KernelError> {
    reply(sk, getroute6(sk, h, p)?);
    Ok(())
}

fn do_getnetconf6(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    _ext: &ExtAck,
) -> Result<(), KernelError> {
    reply(sk, getnetconf6(sk.net(), p, h.seq, sk.portid())?);
    Ok(())
}

struct Addr6Cursor {
    only: u32,
}

impl DumpCursor for Addr6Cursor {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        let net = sk.net();
        let (f, seq, pid, only) = (ctx.flags, ctx.seq, ctx.pid, self.only);
        let g = crate::sync::rcu::read_lock();
        let addrs6 = net
            .devices_rcu(&g)
            .filter(|d| only == 0 || d.ifindex() == only)
            .flat_map(|d| d.in6_dev().addrs_rcu(&g).map(move |a| (d, a)))
            .map(|(d, a)| ([d.ifindex(), 0, 0, 0], (d, a)));
        ctx.take(nb, addrs6, |nb, (d, a)| {
            fill_addr6(nb, d, a, RTM_NEWADDR, f, seq, pid)
        })
    }
}

fn dump_start_addr6(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    use KernelError::InvalidArgument as E;
    if !sk.has_flag(sflags::STRICT_CHK) {
        return DumpStart::new(Addr6Cursor { only: 0 }, 0);
    }
    if p.len() < 8 {
        return DumpStart::bad(E, "ipv6: Invalid header for address dump request");
    }
    if p[1] != 0 || p[2] != 0 || p[3] != 0 {
        return DumpStart::bad(E, "ipv6: Invalid values in header for address dump request");
    }
    let ifindex = u32::from_ne_bytes([p[4], p[5], p[6], p[7]]);
    let extra = if ifindex != 0 { NLM_F_DUMP_FILTERED } else { 0 };
    let ext = ExtAck::default();
    match Attrs::checked(&p[8..], &ADDR6_DUMP_POLICY, DEPRECATED_STRICT, &ext) {
        Err(e) => return DumpStart::error(e, ext.get_msg()),
        Ok(a) if a.has(IFA_TARGET_NETNSID) => {
            return DumpStart::bad(E, "ipv6: Invalid target network namespace id");
        }
        Ok(a) if (1..=IFA_MAX).any(|t| a.has(t)) => {
            return DumpStart::bad(E, "ipv6: Unsupported attribute in dump request");
        }
        Ok(_) => {}
    }
    if ifindex != 0 && sk.net().dev_get_by_index(ifindex).is_none() {
        return DumpStart::error(KernelError::NoDevice, None);
    }
    DumpStart::new(Addr6Cursor { only: ifindex }, extra)
}

#[derive(Clone, Copy, Default)]
struct Route6Filter {
    table: u32,
    protocol: u8,
    rtype: u8,
    oif: u32,
}

impl Route6Filter {
    fn matches(&self, e: &Fib6Entry) -> bool {
        (self.protocol == 0 || e.proto == self.protocol)
            && (self.rtype == 0 || e.rtype as u8 == self.rtype)
            && (self.oif == 0 || e.dev.as_ref().is_some_and(|d| d.ifindex() == self.oif))
    }
}

fn route6_pos(table: u32, dst_len: u8) -> [u32; 4] {
    [
        fib::table_pos(table),
        128 - u32::from(dst_len.min(128)),
        0,
        0,
    ]
}

struct Route6Cursor {
    filter: Route6Filter,
}

impl DumpCursor for Route6Cursor {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        let net = sk.net();
        let (f, seq, pid, rf) = (ctx.flags, ctx.seq, ctx.pid, self.filter);
        let g = crate::sync::rcu::read_lock();
        let rts6 = net
            .fib6
            .tables(&g)
            .filter(|t| rf.table == 0 || t.id == rf.table)
            .flat_map(|t| {
                t.entries(&g)
                    .filter(|e| !e.is_dead())
                    .filter(move |e| rf.matches(e))
                    .map(move |e| (route6_pos(t.id, e.dst_len), e))
            });
        ctx.take(nb, rts6, |nb, e| {
            fill_route6(nb, e, RTM_NEWROUTE, f, seq, pid)
        })
    }
}

fn dump_start_route6(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    use KernelError::InvalidArgument as E;
    let rtm_flags = if p.len() >= 12 {
        u32::from_ne_bytes([p[8], p[9], p[10], p[11]])
    } else {
        0
    };
    if !sk.has_flag(sflags::STRICT_CHK) {
        return if rtm_flags & RTM_F_PREFIX != 0 {
            DumpStart::empty()
        } else {
            DumpStart::new(
                Route6Cursor {
                    filter: Route6Filter::default(),
                },
                0,
            )
        };
    }
    if p.len() < 12 {
        return DumpStart::bad(E, "Invalid header for FIB dump request");
    }
    if p[1] != 0 || p[2] != 0 || p[3] != 0 || p[6] != 0 {
        return DumpStart::bad(E, "Invalid values in header for FIB dump request");
    }
    if rtm_flags & !(RTM_F_CLONED | RTM_F_PREFIX) != 0 {
        return DumpStart::bad(E, "Invalid flags for FIB dump request");
    }
    let ext = ExtAck::default();
    let a = match Attrs::checked(&p[12..], &ROUTE6_DUMP_POLICY, DEPRECATED_STRICT, &ext) {
        Ok(a) => a,
        Err(e) => return DumpStart::error(e, ext.get_msg()),
    };
    let mut rf = Route6Filter {
        table: u32::from(p[4]),
        protocol: p[5],
        rtype: p[7],
        oif: 0,
    };
    for t in (1..=RTA_MAX).filter(|&t| a.has(t)) {
        match t {
            RTA_TABLE => match a.u32(t) {
                Ok(v) => rf.table = v.unwrap_or(0),
                Err(e) => return DumpStart::error(e, ext.get_msg()),
            },
            RTA_OIF => match a.u32(t) {
                Ok(v) => {
                    rf.oif = v.unwrap_or(0);
                    if sk.net().dev_get_by_index(rf.oif).is_none() {
                        return DumpStart::error(KernelError::NoDevice, None);
                    }
                }
                Err(e) => return DumpStart::error(e, ext.get_msg()),
            },
            _ => return DumpStart::bad(E, "Unsupported attribute in dump request"),
        }
    }
    if rtm_flags & (RTM_F_PREFIX | RTM_F_CLONED) != 0 {
        return DumpStart::empty();
    }
    DumpStart::new(Route6Cursor { filter: rf }, NLM_F_DUMP_FILTERED)
}

struct Netconf6Cursor;

impl DumpCursor for Netconf6Cursor {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        let net = sk.net();
        let (f, seq, pid) = (ctx.flags, ctx.seq, ctx.pid);
        fill_netconf_dev(
            net,
            nb,
            ctx,
            |d| &d.in6_dev().cnf,
            &net.devconf6_all,
            &net.devconf6_dflt,
            |nb, ifindex, c| fill_netconf6(nb, ifindex, c, f, seq, pid),
        )
    }
}

fn dump_start_netconf6(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    if sk.has_flag(sflags::STRICT_CHK) {
        if p.is_empty() {
            return DumpStart::bad(
                KernelError::InvalidArgument,
                "ipv6: Invalid header for netconf dump request",
            );
        }
        if p.len() > 4 {
            return DumpStart::bad(
                KernelError::InvalidArgument,
                "ipv6: Invalid data after header in netconf dump request",
            );
        }
    }
    DumpStart::new(Netconf6Cursor, 0)
}

/// Serialize one IPv6 address as an `RTM_NEWADDR`/`RTM_DELADDR` message.
pub fn fill_addr6(
    nb: &mut NlBuf<'_>,
    dev: &NetDevice,
    ifa: &Inet6Ifaddr,
    ty: u16,
    nlflags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let flags = ifa.flags();
    let mut h = [0u8; 8];
    h[0] = AF_INET6 as u8;
    h[1] = ifa.prefixlen;
    h[2] = (flags & 0xff) as u8;
    h[3] = ifa.scope;
    h[4..8].copy_from_slice(&dev.ifindex().to_ne_bytes());

    let m = nb.msg_put(ty, nlflags, seq, pid, &h)?;
    let r = (|| {
        nb.put(IFA_ADDRESS, &ifa.addr.octets())?;
        let (pref, valid, cstamp, tstamp) = ifa.cacheinfo();
        let mut ci = [0u8; 16];
        ci[0..4].copy_from_slice(&pref.to_ne_bytes());
        ci[4..8].copy_from_slice(&valid.to_ne_bytes());
        ci[8..12].copy_from_slice(&cstamp.to_ne_bytes());
        ci[12..16].copy_from_slice(&tstamp.to_ne_bytes());
        nb.put(IFA_CACHEINFO, &ci)?;
        nb.put_u32(IFA_FLAGS, flags)?;
        if ifa.rt_priority() != 0 {
            nb.put_u32(IFA_RT_PRIORITY, ifa.rt_priority())?;
        }
        if ifa.proto() != 0 {
            nb.put(IFA_PROTO, &[ifa.proto()])?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => {
            nb.msg_end(m);
            Ok(())
        }
        Err(e) => {
            nb.msg_cancel(m);
            Err(e)
        }
    }
}

/// Broadcast an `RTM_NEWADDR`/`RTM_DELADDR` IPv6 event to `RTNLGRP_IPV6_IFADDR`.
pub fn notify_addr6(net: &NetNamespace, dev: &NetDevice, ifa: &Inet6Ifaddr, ty: u16, nl: NlInfo) {
    let cap = msg_size(8) + 6 * attr_size(16);
    let Ok(mut buf) = nlmsg_new(cap) else {
        return;
    };
    let mut nb = NlBuf::new(&mut buf, cap);
    if fill_addr6(&mut nb, dev, ifa, ty, 0, nl.seq, nl.portid).is_ok() {
        let skb = kernel_skb(buf, RTNLGRP_IPV6_IFADDR);
        nl_notify(net, NETLINK_ROUTE, skb, nl.portid, nl.report, Gfp::KERNEL);
    }
}

/// `RTM_NEWADDR` (`AF_INET6`).
pub fn newaddr6(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    _ext: &ExtAck,
) -> Result<(), KernelError> {
    if p.len() < 8 {
        return Err(KernelError::InvalidArgument);
    }
    let prefixlen = p[1];
    let hdr_flags = u32::from(p[2]);
    let ifindex = u32::from_ne_bytes([p[4], p[5], p[6], p[7]]);
    if prefixlen > 128 {
        return Err(KernelError::InvalidArgument);
    }
    let a = Attrs::parse(&p[8..], IFA_MAX)?;
    let addr = a
        .in6_addr(IFA_LOCAL)?
        .or(a.in6_addr(IFA_ADDRESS)?)
        .ok_or(KernelError::InvalidArgument)?;
    // Linux addrconf.c:5052: mask out kernel-only state flags so userspace
    // cannot inject IFA_F_TENTATIVE / IFA_F_DADFAILED / IFA_F_OPTIMISTIC.
    const KERNEL_ONLY_IFA_FLAGS: u32 = crate::net::inet6::ifaddr::IFA_F_TENTATIVE
        | crate::net::inet6::ifaddr::IFA_F_DADFAILED
        | crate::net::inet6::ifaddr::IFA_F_OPTIMISTIC
        | crate::net::inet::ifaddr::IFA_F_DEPRECATED
        | crate::net::inet::ifaddr::IFA_F_PERMANENT;
    let flags = a.u32(IFA_FLAGS)?.unwrap_or(hdr_flags) & !KERNEL_ONLY_IFA_FLAGS;
    let rt_prio_opt = a.u32(IFA_RT_PRIORITY)?;
    let proto_opt = a.u8(IFA_PROTO)?;
    let (pref_lft, valid_lft) = if let Some(ci) = a.get(IFA_CACHEINFO)
        && ci.len() >= 8
    {
        (
            u32::from_ne_bytes([ci[0], ci[1], ci[2], ci[3]]),
            u32::from_ne_bytes([ci[4], ci[5], ci[6], ci[7]]),
        )
    } else {
        (INFINITY_LIFE_TIME, INFINITY_LIFE_TIME)
    };
    // Linux inet6_rtm_newaddr: an address valid for no time is none
    if valid_lft == 0 || pref_lft > valid_lft {
        return Err(KernelError::InvalidArgument);
    }

    let rtnl = rtnl::lock();
    let net = sk.net();
    let dev = net.dev_get_by_index(ifindex).ok_or(KernelError::NoDevice)?;

    if let Some(existing) = dev.in6_dev().find_addr(addr) {
        if h.flags & NLM_F_EXCL != 0 {
            return Err(KernelError::AlreadyExists);
        }
        if h.flags & NLM_F_REPLACE == 0 {
            return Err(KernelError::AlreadyExists);
        }
        // Linux inet6_addr_modify
        let old = existing.flags();
        let had = old & IFA_F_PERMANENT != 0 && old & IFA_F_NOPREFIXROUTE == 0;
        if flags & IFA_F_NOPREFIXROUTE != 0 {
            existing.set_flag(IFA_F_NOPREFIXROUTE);
        } else {
            existing.clear_flag(IFA_F_NOPREFIXROUTE);
        }
        existing.set_lifetime(pref_lft, valid_lft);
        if let Some(rp) = rt_prio_opt {
            existing.set_rt_priority(rp);
        }
        if let Some(pr) = proto_opt {
            existing.set_proto(pr);
        }
        net.fib6.mod_ifaddr(&rtnl, &dev, &existing, had);
        drop(rtnl);
        notify_addr6(net, &dev, &existing, RTM_NEWADDR, nl);
        return Ok(());
    }

    let ifa = Inet6Ifaddr::new(addr, prefixlen);
    ifa.set_flags(flags);
    ifa.set_lifetime(pref_lft, valid_lft);
    ifa.set_rt_priority(rt_prio_opt.unwrap_or(0));
    ifa.set_proto(proto_opt.unwrap_or(0));
    let added = inet6_insert_ifa(&rtnl, net, &dev, ifa)?;
    if flags & IFA_F_NODAD == 0 && dev.is_up() {
        crate::net::inet6::ndisc::start_dad(net, &dev, &added);
    }
    drop(rtnl);
    notify_addr6(net, &dev, &added, RTM_NEWADDR, nl);
    Ok(())
}

/// `RTM_DELADDR` (`AF_INET6`).
pub fn deladdr6(sk: &NlSock, p: &[u8], nl: NlInfo, _ext: &ExtAck) -> Result<(), KernelError> {
    if p.len() < 8 {
        return Err(KernelError::InvalidArgument);
    }
    let ifindex = u32::from_ne_bytes([p[4], p[5], p[6], p[7]]);
    let a = Attrs::parse(&p[8..], IFA_MAX)?;
    let addr = a
        .in6_addr(IFA_LOCAL)?
        .or(a.in6_addr(IFA_ADDRESS)?)
        .ok_or(KernelError::InvalidArgument)?;

    let rtnl = rtnl::lock();
    let net = sk.net();
    let dev = net.dev_get_by_index(ifindex).ok_or(KernelError::NoDevice)?;
    let removed = inet6_del_ifa(&rtnl, net, &dev, addr)?;
    drop(rtnl);
    notify_addr6(net, &dev, &removed, RTM_DELADDR, nl);
    Ok(())
}

/// A route's `struct rta_cacheinfo` (Linux rt6_fill_node,
/// rtnl_put_cacheinfo): of its eight words only the third, rta_expires,
/// is set, to the time a route that expires has left in clock ticks
/// (USER_HZ), negative once it is past
fn cacheinfo6(e: &Fib6Entry) -> [u8; 32] {
    let mut ci = [0u8; 32];
    let at = e.expires();
    if at != 0 {
        let now = crate::time::monotonic_ms();
        let ticks = i32::try_from(at.abs_diff(now) / 10).unwrap_or(i32::MAX);
        let left = if at >= now { ticks } else { -ticks };
        ci[8..12].copy_from_slice(&left.to_ne_bytes());
    }
    ci
}

/// Serialize one IPv6 FIB entry as `RTM_NEWROUTE`/`RTM_DELROUTE`.
pub fn fill_route6(
    nb: &mut NlBuf<'_>,
    e: &Fib6Entry,
    ty: u16,
    nlflags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let mut h = [0u8; 12];
    h[0] = AF_INET6 as u8;
    h[1] = e.dst_len;
    h[2] = e.src_len;
    h[4] = if e.table < 256 { e.table as u8 } else { 0 };
    h[5] = e.proto;
    h[6] = 0; // RT_SCOPE_UNIVERSE
    h[7] = e.rtype as u8;

    let m = nb.msg_put(ty, nlflags, seq, pid, &h)?;
    let r = (|| {
        nb.put_u32(RTA_TABLE, e.table)?;
        if e.dst_len != 0 {
            nb.put(RTA_DST, &e.dst.octets())?;
        }
        if e.src_len != 0 {
            nb.put(RTA_SRC, &e.src.octets())?;
        }
        if let Some(gw) = e.gateway {
            nb.put(RTA_GATEWAY, &gw.octets())?;
        }
        if let Some(ps) = e.prefsrc {
            nb.put(RTA_PREFSRC, &ps.octets())?;
        }
        if let Some(ref d) = e.dev {
            nb.put_u32(RTA_OIF, d.ifindex())?;
        }
        nb.put_u32(RTA_PRIORITY, e.metric)?;
        nb.put(RTA_CACHEINFO, &cacheinfo6(e))?;
        if e.mtu() != 0 || e.hoplimit != 0 {
            let nest = nb.nest_start(RTA_METRICS)?;
            if e.mtu() != 0 {
                nb.put_u32(RTAX_MTU, e.mtu())?;
            }
            if e.hoplimit != 0 {
                nb.put_u32(RTAX_HOPLIMIT, u32::from(e.hoplimit))?;
            }
            nb.nest_end(nest)?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => {
            nb.msg_end(m);
            Ok(())
        }
        Err(e) => {
            nb.msg_cancel(m);
            Err(e)
        }
    }
}

fn notify_route6(net: &NetNamespace, e: &Fib6Entry, ty: u16, nl: NlInfo) {
    let cap = msg_size(12) + 8 * attr_size(16) + attr_size(32);
    let Ok(mut buf) = nlmsg_new(cap) else {
        return;
    };
    let mut nb = NlBuf::new(&mut buf, cap);
    if fill_route6(&mut nb, e, ty, 0, nl.seq, nl.portid).is_ok() {
        let skb = kernel_skb(buf, RTNLGRP_IPV6_ROUTE);
        nl_notify(net, NETLINK_ROUTE, skb, nl.portid, nl.report, Gfp::KERNEL);
    }
}

fn parse_route6_cfg(net: &NetNamespace, p: &[u8]) -> Result<Fib6Config, KernelError> {
    if p.len() < 12 {
        return Err(KernelError::InvalidArgument);
    }
    let dst_len = p[1];
    let src_len = p[2];
    let hdr_table = u32::from(p[4]);
    let proto = p[5];
    let rtype = RouteType::from_u8(p[7]).unwrap_or(RouteType::Unicast);
    if dst_len > 128 || src_len > 128 {
        return Err(KernelError::InvalidArgument);
    }
    let a = Attrs::parse(&p[12..], RTA_MAX)?;
    let table = a.u32(RTA_TABLE)?.unwrap_or(if hdr_table != 0 {
        hdr_table
    } else {
        RT_TABLE_MAIN
    });
    let dst = a.in6_addr(RTA_DST)?.unwrap_or(Ipv6Addr::UNSPECIFIED);
    let src = a.in6_addr(RTA_SRC)?.unwrap_or(Ipv6Addr::UNSPECIFIED);
    let gateway = a.in6_addr(RTA_GATEWAY)?;
    let prefsrc = a.in6_addr(RTA_PREFSRC)?;
    let metric = a.u32(RTA_PRIORITY)?.unwrap_or(0);
    let dev = match a.u32(RTA_OIF)? {
        Some(idx) if idx != 0 => Some(net.dev_get_by_index(idx).ok_or(KernelError::NoDevice)?),
        _ => None,
    };
    let mut mtu = 0u32;
    let mut hoplimit = 0u8;
    if let Some(mb) = a.get(RTA_METRICS)
        && let Ok(ma) = Attrs::parse(mb, 18)
    {
        mtu = ma.u32(RTAX_MTU)?.unwrap_or(0);
        if let Some(hl) = ma.u32(RTAX_HOPLIMIT)? {
            hoplimit = hl.min(255) as u8;
        }
    }
    Ok(Fib6Config {
        table,
        dst,
        dst_len,
        src,
        src_len,
        gateway,
        dev,
        prefsrc,
        metric,
        rtype: if rtype == RouteType::Unspec {
            RouteType::Unicast
        } else {
            rtype
        },
        proto: if proto != 0 { proto } else { RTPROT_KERNEL },
        mtu,
        hoplimit,
        ..Fib6Config::default()
    })
}

/// `RTM_NEWROUTE` (`AF_INET6`).
pub fn newroute6(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    _ext: &ExtAck,
) -> Result<(), KernelError> {
    let rtnl = rtnl::lock();
    let net = sk.net();
    let mut cfg = parse_route6_cfg(net, p)?;
    // If gateway given without oif, resolve oif via route to gateway.
    if cfg.dev.is_none()
        && !matches!(
            cfg.rtype,
            RouteType::Blackhole | RouteType::Unreachable | RouteType::Prohibit
        )
    {
        if let Some(gw) = cfg.gateway {
            let rt = ip6_route_output(
                net,
                &Flowi6 {
                    daddr: gw,
                    ..Flowi6::default()
                },
            )?;
            cfg.dev = Some(rt.dev);
        } else if cfg.rtype == RouteType::Unicast {
            return Err(KernelError::NoDevice);
        }
    }
    if cfg.metric == 0 {
        cfg.metric = IP6_RT_PRIO_USER;
    }
    let flags = if h.flags & (NLM_F_CREATE | NLM_F_REPLACE | NLM_F_EXCL) == 0 {
        NLM_F_CREATE | NLM_F_EXCL
    } else {
        h.flags
    };
    let entry = net.fib6.insert(&rtnl, cfg, flags)?;
    drop(rtnl);
    notify_route6(net, &entry, RTM_NEWROUTE, nl);
    Ok(())
}

/// `RTM_DELROUTE` (`AF_INET6`).
pub fn delroute6(sk: &NlSock, p: &[u8], nl: NlInfo, _ext: &ExtAck) -> Result<(), KernelError> {
    let rtnl = rtnl::lock();
    let net = sk.net();
    let mut cfg = parse_route6_cfg(net, p)?;
    if p.len() >= 12 && p[5] == 0 {
        cfg.proto = 0;
    }
    let removed = net.fib6.delete(&rtnl, cfg)?;
    drop(rtnl);
    notify_route6(net, &removed, RTM_DELROUTE, nl);
    Ok(())
}

/// `RTM_GETROUTE` single-destination lookup (`ip -6 route get <dst>`).
pub fn getroute6(sk: &NlSock, h: &Hdr, p: &[u8]) -> Result<Vec<u8>, KernelError> {
    if p.len() < 12 {
        return Err(KernelError::InvalidArgument);
    }
    let a = Attrs::parse(&p[12..], RTA_MAX)?;
    let daddr = a.in6_addr(RTA_DST)?.ok_or(KernelError::InvalidArgument)?;
    let saddr = a.in6_addr(RTA_SRC)?.unwrap_or(Ipv6Addr::UNSPECIFIED);
    let oif = a.u32(RTA_OIF)?.unwrap_or(0);
    let iif = a.u32(RTA_IIF)?.unwrap_or(0);
    let mark = a.u32(RTA_MARK)?.unwrap_or(0);
    let net = sk.net();

    let rt = ip6_route_output(
        net,
        &Flowi6 {
            saddr,
            daddr,
            oif,
            iif,
            mark,
            ..Flowi6::default()
        },
    )?;

    let e = Fib6Entry::from_cfg(Fib6Config {
        table: rt.table,
        dst: daddr,
        dst_len: 128,
        gateway: rt.gateway,
        dev: Some(Arc::clone(&rt.dev)),
        prefsrc: Some(rt.saddr),
        metric: 0,
        rtype: rt.rtype,
        mtu: rt.mtu,
        hoplimit: rt.hoplimit,
        ..Fib6Config::default()
    });
    let cap = msg_size(12) + 8 * attr_size(16) + attr_size(32);
    let mut buf = nlmsg_new(cap)?;
    let mut nb = NlBuf::new(&mut buf, cap);
    fill_route6(&mut nb, &e, RTM_NEWROUTE, 0, h.seq, sk.portid())?;
    Ok(buf)
}

/// Serialize one `RTM_NEWNETCONF` (`AF_INET6`) message.
pub fn fill_netconf6(
    nb: &mut NlBuf<'_>,
    ifindex: i32,
    cnf: &devconf::DevConf6,
    nlflags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let h = [AF_INET6 as u8, 0, 0, 0];
    let m = nb.msg_put(RTM_NEWNETCONF, nlflags, seq, pid, &h)?;
    let r = (|| {
        nb.put_u32(NETCONFA_IFINDEX, ifindex as u32)?;
        nb.put_u32(NETCONFA_FORWARDING, cnf.get(ci::FORWARDING) as u32)?;
        nb.put_u32(NETCONFA_MC_FORWARDING, cnf.get(ci::MC_FORWARDING) as u32)?;
        nb.put_u32(NETCONFA_PROXY_NEIGH, cnf.get(ci::PROXY_NDP) as u32)?;
        nb.put_u32(
            NETCONFA_IGNORE_ROUTES_WITH_LINKDOWN,
            cnf.get(ci::IGNORE_ROUTES_WITH_LINKDOWN) as u32,
        )?;
        Ok(())
    })();
    match r {
        Ok(()) => {
            nb.msg_end(m);
            Ok(())
        }
        Err(e) => {
            nb.msg_cancel(m);
            Err(e)
        }
    }
}

/// Broadcast `RTM_NEWNETCONF` (`AF_INET6`) for `dev` to `RTNLGRP_IPV6_NETCONF`
/// (Linux `inet6_netconf_notify_devconf(..., RTM_NEWNETCONF, NETCONFA_ALL, ...)`).
pub fn notify_netconf6_new(net: &NetNamespace, dev: &NetDevice) {
    let cap = msg_size(4) + 6 * attr_size(4);
    let Ok(mut buf) = nlmsg_new(cap) else {
        return;
    };
    let mut nb = NlBuf::new(&mut buf, cap);
    if fill_netconf6(
        &mut nb,
        dev.ifindex().cast_signed(),
        &dev.in6_dev().cnf,
        0,
        0,
        0,
    )
    .is_ok()
    {
        crate::net::netlink::rtnetlink::rtnl_notify(
            net,
            buf,
            RTNLGRP_IPV6_NETCONF,
            NlInfo::default(),
        );
    }
}

/// Broadcast `RTM_DELNETCONF` (`AF_INET6`) for `dev` to `RTNLGRP_IPV6_NETCONF`
/// (Linux `inet6_netconf_notify_devconf(..., RTM_DELNETCONF, NETCONFA_ALL, ...)`).
pub fn notify_netconf6_del(net: &NetNamespace, dev: &NetDevice) {
    let cap = msg_size(4) + attr_size(4);
    let Ok(mut buf) = nlmsg_new(cap) else {
        return;
    };
    let mut nb = NlBuf::new(&mut buf, cap);
    let h = [AF_INET6 as u8, 0, 0, 0];
    let ok = nb
        .msg_put(RTM_DELNETCONF, 0, 0, 0, &h)
        .and_then(|m| {
            let r = nb.put_u32(NETCONFA_IFINDEX, dev.ifindex());
            nb.msg_close(m, r)
        })
        .is_ok();
    if ok {
        crate::net::netlink::rtnetlink::rtnl_notify(
            net,
            buf,
            RTNLGRP_IPV6_NETCONF,
            NlInfo::default(),
        );
    }
}

/// `RTM_GETNETCONF` single-entry get (`AF_INET6`).
pub fn getnetconf6(
    net: &NetNamespace,
    p: &[u8],
    seq: u32,
    pid: u32,
) -> Result<Vec<u8>, KernelError> {
    if p.len() < 4 {
        return Err(KernelError::InvalidArgument);
    }
    let a = Attrs::parse(&p[4..], 8)?;
    let ifindex = a
        .u32(NETCONFA_IFINDEX)?
        .ok_or(KernelError::InvalidArgument)? as i32;
    let cap = msg_size(4) + 6 * attr_size(4);
    let mut buf = nlmsg_new(cap)?;
    let mut nb = NlBuf::new(&mut buf, cap);
    match ifindex {
        NETCONFA_ALL => fill_netconf6(&mut nb, NETCONFA_ALL, &net.devconf6_all, 0, seq, pid)?,
        NETCONFA_DEFAULT => {
            fill_netconf6(&mut nb, NETCONFA_DEFAULT, &net.devconf6_dflt, 0, seq, pid)?
        }
        idx if idx > 0 => {
            let dev = net
                .dev_get_by_index(idx as u32)
                .ok_or(KernelError::NoDevice)?;
            fill_netconf6(&mut nb, idx, &dev.in6_dev().cnf, 0, seq, pid)?;
        }
        _ => return Err(KernelError::InvalidArgument),
    }
    Ok(buf)
}

/// Validate `IFLA_AF_SPEC` -> `AF_INET6` attributes in `RTM_NEWLINK`/`RTM_SETLINK`.
pub fn validate_link_af6(b: &[u8]) -> Result<(), KernelError> {
    let a = Attrs::parse(b, 12)?;
    if let Some(m) = a.u8(IFLA_INET6_ADDR_GEN_MODE)?
        && m > 3
    {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Apply `IFLA_AF_SPEC` -> `AF_INET6` attributes (`IFLA_INET6_ADDR_GEN_MODE`, `IFLA_INET6_CONF`).
pub fn set_link_af6(dev: &NetDevice, b: &[u8]) -> Result<(), KernelError> {
    let a = Attrs::parse(b, 12)?;
    if let Some(m) = a.u8(IFLA_INET6_ADDR_GEN_MODE)? {
        dev.in6_dev().cnf.set(ci::ADDR_GEN_MODE, i32::from(m));
    }
    if let Some(cb) = a.get(IFLA_INET6_CONF) {
        for (i, chunk) in cb.as_chunks::<4>().0.iter().take(ci::MAX).enumerate() {
            dev.in6_dev().cnf.set(i, i32::from_ne_bytes(*chunk));
        }
    }
    let _ = IFLA_INET6_FLAGS;
    Ok(())
}
