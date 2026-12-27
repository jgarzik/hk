//! `AF_INET` `NETLINK_ROUTE` handlers (Linux `net/ipv4/devinet.c`,
//! `net/ipv4/fib_frontend.c`, `net/ipv4/route.c`).
//!
//! Handles `RTM_{NEW,DEL,GET}ADDR`, `RTM_{NEW,DEL,GET}ROUTE`,
//! `RTM_GETNETCONF` (via `net::inet::netconf`), and `IFLA_AF_SPEC`
//! (`AF_INET`, via `net::inet::devconf`) for IPv4.

use alloc::vec::Vec;

use crate::net::NetNamespace;
use crate::net::core::device::NetDevice;
use crate::net::core::rtnl;
use crate::net::inet::devconf;
use crate::net::inet::fib::{self, FibConfig, FibEntry, FibNhCfg, FlowKey};
use crate::net::inet::ifaddr::{self, IfaLabel, InIfaddr};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet::netconf;
use crate::net::inet::nexthop::NhKind;
use crate::net::inet::route;
use crate::net::netlink::attr::{Attrs, Hdr, NlBuf, align, attr_size, msg_size, nlmsg_new};
use crate::net::netlink::policy::{DEPRECATED_STRICT, Kind, LIBERAL, Policy, table};
use crate::net::netlink::rtnetlink::{
    DumpCtx, DumpCursor, DumpStart, RTM_DELADDR, RTM_DELROUTE, RTM_GETADDR, RTM_GETROUTE,
    RTM_NEWADDR, RTM_NEWROUTE, RTNL_FLAG_NONE, RtnlAfOps, reply, rtnl_af_register, rtnl_announce,
    rtnl_handler, rtnl_register_many, sized_msg,
};
use crate::net::netlink::{ExtAck, NLM_F_DUMP_FILTERED, NlInfo, NlSock, sflags};
use crate::net::uapi::{
    AF_INET, IFA_ADDRESS, IFA_BROADCAST, IFA_CACHEINFO, IFA_FLAGS, IFA_LABEL, IFA_LOCAL, IFA_MAX,
    IFA_PROTO, IFA_RT_PRIORITY, IFA_TARGET_NETNSID, IFNAMSIZ, INFINITY_LIFE_TIME, IPPROTO_ICMP,
    IPPROTO_TCP, IPPROTO_UDP, NLM_F_EXCL, NLM_F_REPLACE, RT_TABLE_MAIN, RTA_CACHEINFO, RTA_DPORT,
    RTA_DST, RTA_ENCAP, RTA_ENCAP_TYPE, RTA_FLOW, RTA_GATEWAY, RTA_IIF, RTA_IP_PROTO, RTA_MARK,
    RTA_MAX, RTA_METRICS, RTA_MULTIPATH, RTA_NH_ID, RTA_OIF, RTA_PREFSRC, RTA_PRIORITY, RTA_SPORT,
    RTA_SRC, RTA_TABLE, RTA_UID, RTM_GETNETCONF, RTNH_F_DEAD, RouteType,
};
use crate::task::CAP_NET_ADMIN;
use crate::util::error::KernelError;

pub const RTNLGRP_IPV4_IFADDR: u32 = 5;
pub const RTNLGRP_IPV4_ROUTE: u32 = 7;

const IFADDRMSG_LEN: usize = 8;
const RTMSG_LEN: usize = 12;
/// `sizeof(struct rtnexthop)`
const RTNH_LEN: usize = 8;

const RTM_F_CLONED: u32 = 0x200;
const RTM_F_PREFIX: u32 = 0x800;
const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
const RTM_F_FIB_MATCH: u32 = 0x2000;
const RT_TABLE_COMPAT: u8 = 252;

/// Linux `INVALID_UID`: default UID for input route lookups (`RTA_IIF != 0`)
/// when `RTA_UID` is omitted (Linux `inet_rtm_getroute`).
const INVALID_UID: u32 = u32::MAX;

const IFNAME: Kind = Kind::Str(IFNAMSIZ as u16 - 1);

/// Linux `ifa_ipv4_policy`.
static ADDR_POLICY: Policy = Policy::new(&table::<{ IFA_MAX as usize + 1 }>(&[
    (IFA_LOCAL, Kind::U32),
    (IFA_ADDRESS, Kind::U32),
    (IFA_BROADCAST, Kind::U32),
    (IFA_LABEL, IFNAME),
    // sizeof(struct ifa_cacheinfo)
    (IFA_CACHEINFO, Kind::Unspec(16)),
    (IFA_FLAGS, Kind::U32),
    (IFA_RT_PRIORITY, Kind::U32),
    (IFA_TARGET_NETNSID, Kind::S32),
    (IFA_PROTO, Kind::U8),
]));

/// Linux `rtm_ipv4_policy`.
static ROUTE_POLICY: Policy = Policy {
    strict_from: RTA_DPORT + 1,
    attrs: &table::<{ RTA_MAX as usize + 1 }>(&[
        (RTA_DST, Kind::U32),
        (RTA_SRC, Kind::U32),
        (RTA_IIF, Kind::U32),
        (RTA_OIF, Kind::U32),
        (RTA_GATEWAY, Kind::U32),
        (RTA_PRIORITY, Kind::U32),
        (RTA_PREFSRC, Kind::U32),
        (RTA_METRICS, Kind::Nested(None)),
        (RTA_MULTIPATH, Kind::Unspec(RTNH_LEN as u16)),
        (RTA_FLOW, Kind::U32),
        (RTA_ENCAP_TYPE, Kind::U16),
        (RTA_ENCAP, Kind::Nested(None)),
        (RTA_UID, Kind::U32),
        (RTA_MARK, Kind::U32),
        (RTA_TABLE, Kind::U32),
        (RTA_IP_PROTO, Kind::U8),
        (RTA_SPORT, Kind::U16),
        (RTA_DPORT, Kind::U16),
        (RTA_NH_ID, Kind::U32),
    ]),
};

/// Register `AF_INET` rtnetlink handlers and `IFLA_AF_SPEC` callbacks.
pub fn init() {
    rtnl_af_register(
        AF_INET,
        RtnlAfOps {
            validate_link_af: devconf::validate_link_af,
            set_link_af: devconf::set_link_af,
        },
    );
    rtnl_register_many(&[
        rtnl_handler(
            AF_INET,
            RTM_NEWADDR,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(newaddr),
            None,
        ),
        rtnl_handler(
            AF_INET,
            RTM_DELADDR,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(deladdr),
            None,
        ),
        rtnl_handler(
            AF_INET,
            RTM_GETADDR,
            None,
            RTNL_FLAG_NONE,
            None,
            Some(dump_start_addr4),
        ),
        rtnl_handler(
            AF_INET,
            RTM_NEWROUTE,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(newroute),
            None,
        ),
        rtnl_handler(
            AF_INET,
            RTM_DELROUTE,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(delroute),
            None,
        ),
        rtnl_handler(
            AF_INET,
            RTM_GETROUTE,
            None,
            RTNL_FLAG_NONE,
            Some(getroute),
            Some(dump_start_route4),
        ),
        rtnl_handler(
            AF_INET,
            RTM_GETNETCONF,
            None,
            RTNL_FLAG_NONE,
            Some(netconf::getnetconf4),
            Some(netconf::dump_start_v4),
        ),
    ]);
}

// =========================================================================
// Addresses (RTM_{NEW,DEL,GET}ADDR)
// =========================================================================

/// `struct ifaddrmsg` fields
struct IfAddrMsg {
    prefixlen: u8,
    flags: u8,
    scope: u8,
    index: u32,
}

fn ifaddrmsg(p: &[u8]) -> Result<IfAddrMsg, KernelError> {
    if p.len() < IFADDRMSG_LEN {
        return Err(KernelError::InvalidArgument);
    }
    Ok(IfAddrMsg {
        prefixlen: p[1],
        flags: p[2],
        scope: p[3],
        index: u32::from_ne_bytes([p[4], p[5], p[6], p[7]]),
    })
}

/// IPv4 address dump request parser (Linux `inet_valid_dump_ifaddr_req` when strict).
fn parse_addr_dump(
    net: &NetNamespace,
    p: &[u8],
    strict: bool,
) -> Result<(u32, u16), (KernelError, Option<&'static str>)> {
    use KernelError::InvalidArgument as E;
    if !strict {
        return Ok((0, 0));
    }
    let Ok(ifm) = ifaddrmsg(p) else {
        return Err((E, Some("ipv4: Invalid header for address dump request")));
    };
    if ifm.prefixlen != 0 || ifm.flags != 0 || ifm.scope != 0 {
        return Err((
            E,
            Some("ipv4: Invalid values in header for address dump request"),
        ));
    }
    let extra = if ifm.index != 0 {
        NLM_F_DUMP_FILTERED
    } else {
        0
    };
    let ext = ExtAck::default();
    match Attrs::checked(&p[IFADDRMSG_LEN..], &ADDR_POLICY, DEPRECATED_STRICT, &ext) {
        Err(e) => return Err((e, ext.get_msg())),
        Ok(a) if a.has(IFA_TARGET_NETNSID) => {
            return Err((E, Some("ipv4: Invalid target network namespace id")));
        }
        Ok(a) if (1..=IFA_MAX).any(|t| a.has(t)) => {
            return Err((E, Some("ipv4: Unsupported attribute in dump request")));
        }
        Ok(_) => {}
    }
    if ifm.index != 0 && net.dev_get_by_index(ifm.index).is_none() {
        return Err((KernelError::NoDevice, None));
    }
    Ok((ifm.index, extra))
}

struct Addr4Cursor {
    only: u32,
}

impl DumpCursor for Addr4Cursor {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        let net = sk.net();
        let (f, seq, pid, only) = (ctx.flags, ctx.seq, ctx.pid, self.only);
        let g = crate::sync::rcu::read_lock();
        if only == 0 {
            ctx.base_seq = ifaddr::inet_base_seq(net);
        }
        let addrs = net
            .devices_rcu(&g)
            .filter(|d| only == 0 || d.ifindex() == only)
            .flat_map(|d| d.in_dev().addrs(&g).map(move |a| (d, a)))
            .map(|(d, a)| ([d.ifindex(), 0, 0, 0], (d, a)));
        ctx.take(nb, addrs, |nb, (d, a)| {
            fill_addr(nb, d, a, RTM_NEWADDR, f, seq, pid)
        })
    }
}

fn dump_start_addr4(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    match parse_addr_dump(sk.net(), p, sk.has_flag(sflags::STRICT_CHK)) {
        Ok((only, extra)) => DumpStart::new(Addr4Cursor { only }, extra),
        Err((e, m)) => DumpStart::error(e, m),
    }
}

/// Largest address message (Linux `inet_nlmsg_size`): `IFA_ADDRESS`,
/// `IFA_LOCAL`, `IFA_BROADCAST`, `IFA_LABEL`, `IFA_PROTO`, `IFA_FLAGS`,
/// `IFA_RT_PRIORITY`, and `IFA_CACHEINFO`.
const ADDR_NLMSG_SIZE: usize = msg_size(IFADDRMSG_LEN)
    + attr_size(4) * 3
    + attr_size(IFNAMSIZ)
    + attr_size(1)
    + attr_size(4)
    + attr_size(4)
    + attr_size(16);

/// An `RTM_NEWADDR`/`DELADDR` message in `nb` (Linux `inet_fill_ifaddr`):
/// `EMSGSIZE`, nothing left behind, if it does not fit.
fn fill_addr(
    nb: &mut NlBuf<'_>,
    dev: &NetDevice,
    ifa: &InIfaddr,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let ifa_flags = ifa.flags();
    let mut h = [0u8; IFADDRMSG_LEN];
    h[0] = AF_INET as u8;
    h[1] = ifa.prefixlen;
    h[2] = ifa_flags as u8;
    h[3] = ifa.scope;
    h[4..8].copy_from_slice(&dev.ifindex().to_ne_bytes());
    let m = nb.msg_put(ty, flags, seq, pid, &h)?;
    match addr_attrs(nb, ifa, ifa_flags) {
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

/// An address's attributes (`inet_fill_ifaddr`'s `nla_puts`).
fn addr_attrs(nb: &mut NlBuf<'_>, ifa: &InIfaddr, flags: u32) -> Result<(), KernelError> {
    nb.put(IFA_ADDRESS, &ifa.address.to_be_bytes())?;
    nb.put(IFA_LOCAL, &ifa.local.to_be_bytes())?;
    if !ifa.broadcast.is_unspecified() {
        nb.put(IFA_BROADCAST, &ifa.broadcast.to_be_bytes())?;
    }
    let label_val = ifa.label();
    let label = label_val.as_str().as_bytes();
    let mut l = [0u8; IFNAMSIZ];
    l[..label.len()].copy_from_slice(label);
    nb.put(IFA_LABEL, &l[..=label.len()])?;
    let proto = ifa.proto();
    if proto != 0 {
        nb.put(IFA_PROTO, &[proto])?;
    }
    nb.put_u32(IFA_FLAGS, flags)?;
    let prio = ifa.rt_priority();
    if prio != 0 {
        nb.put_u32(IFA_RT_PRIORITY, prio)?;
    }
    let (pref, valid, cstamp, tstamp) = ifa.cacheinfo();
    let mut ci = [0u8; 16];
    ci[0..4].copy_from_slice(&pref.to_ne_bytes());
    ci[4..8].copy_from_slice(&valid.to_ne_bytes());
    ci[8..12].copy_from_slice(&cstamp.to_ne_bytes());
    ci[12..16].copy_from_slice(&tstamp.to_ne_bytes());
    nb.put(IFA_CACHEINFO, &ci)
}

/// Announce an IPv4 address change to `RTNLGRP_IPV4_IFADDR` (Linux `rtmsg_ifa`).
pub fn notify_addr(net: &NetNamespace, dev: &NetDevice, ifa: &InIfaddr, ty: u16, nl: NlInfo) {
    let m = sized_msg(ADDR_NLMSG_SIZE, |nb| {
        fill_addr(nb, dev, ifa, ty, 0, nl.seq, nl.portid)
    });
    rtnl_announce(net, m, RTNLGRP_IPV4_IFADDR, nl);
}

struct IfaAttrs<'a> {
    local: Option<Ipv4Addr>,
    address: Option<Ipv4Addr>,
    broadcast: Option<Ipv4Addr>,
    label: Option<&'a str>,
    flags: Option<u32>,
    cacheinfo: Option<(u32, u32)>,
    rt_priority: Option<u32>,
    proto: Option<u8>,
}

fn ifa_attrs<'a>(a: &Attrs<'a>) -> Result<IfaAttrs<'a>, KernelError> {
    let cacheinfo = a.min(IFA_CACHEINFO, 16)?.map(|ci| {
        let w = |o: usize| u32::from_ne_bytes([ci[o], ci[o + 1], ci[o + 2], ci[o + 3]]);
        (w(0), w(4))
    });
    Ok(IfaAttrs {
        address: a.in_addr(IFA_ADDRESS)?,
        local: a.in_addr(IFA_LOCAL)?,
        label: a.str(IFA_LABEL, IFNAMSIZ)?,
        broadcast: a.in_addr(IFA_BROADCAST)?,
        cacheinfo,
        flags: a.u32(IFA_FLAGS)?,
        rt_priority: a.u32(IFA_RT_PRIORITY)?,
        proto: a.u8(IFA_PROTO)?,
    })
}

/// `RTM_NEWADDR` (`AF_INET`, Linux `inet_rtm_newaddr`).
fn newaddr(sk: &NlSock, h: &Hdr, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<(), KernelError> {
    let ifm = ifaddrmsg(p)?;
    let a = Attrs::checked(&p[IFADDRMSG_LEN..], &ADDR_POLICY, LIBERAL, ext)?;
    let at = ifa_attrs(&a)?;
    if ifm.prefixlen > 32 {
        ext.msg("ipv4: Invalid prefix length");
        return Err(KernelError::InvalidArgument);
    }
    let Some(local) = at.local else {
        ext.msg("ipv4: Local address is not supplied");
        return Err(KernelError::InvalidArgument);
    };
    if let Some((prefered, valid)) = at.cacheinfo
        && (valid == 0 || prefered > valid)
    {
        ext.msg("ipv4: address lifetime invalid");
        return Err(KernelError::InvalidArgument);
    }
    if local.is_unspecified() {
        return Ok(());
    }
    let net = sk.net();
    let r = rtnl::lock();
    let Some(dev) = net.dev_get_by_index(ifm.index) else {
        ext.msg("ipv4: Device not found");
        return Err(KernelError::NoDevice);
    };
    ifaddr::devconf_setall(&dev);
    let mut ifa = InIfaddr::new(local, ifm.prefixlen, &dev.name());
    ifa.address = at.address.unwrap_or(local);
    ifa.set_flags(at.flags.unwrap_or(u32::from(ifm.flags)));
    let (pref, valid) = at
        .cacheinfo
        .unwrap_or((INFINITY_LIFE_TIME, INFINITY_LIFE_TIME));
    ifa.set_lifetime(pref, valid);
    ifa.scope = ifm.scope;
    if let Some(b) = at.broadcast {
        ifa.broadcast = b;
    }
    if let Some(l) = at.label {
        ifa.init_label(IfaLabel::new(l));
    }
    ifa.set_rt_priority(at.rt_priority.unwrap_or(0));
    ifa.set_proto(at.proto.unwrap_or(0));
    if ifaddr::find_matching_ifa(&dev, &ifa).is_none() {
        ifaddr::inet_insert_ifa(&r, net, &dev, ifa, nl, Some(ext))?;
    } else if h.flags & NLM_F_EXCL != 0 || h.flags & NLM_F_REPLACE == 0 {
        ext.msg("ipv4: Address already assigned");
        return Err(KernelError::AlreadyExists);
    } else {
        ifaddr::inet_replace_ifa(&r, net, &dev, &ifa, nl);
    }
    Ok(())
}

/// `RTM_DELADDR` (`AF_INET`, Linux `inet_rtm_deladdr`).
fn deladdr(sk: &NlSock, _h: &Hdr, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<(), KernelError> {
    let ifm = ifaddrmsg(p)?;
    let a = Attrs::checked(&p[IFADDRMSG_LEN..], &ADDR_POLICY, LIBERAL, ext)?;
    let at = ifa_attrs(&a)?;
    let (local, label, address) = (at.local, at.label, at.address);
    let net = sk.net();
    let r = rtnl::lock();
    let Some(dev) = net.dev_get_by_index(ifm.index) else {
        ext.msg("ipv4: Device not found");
        return Err(KernelError::NoDevice);
    };
    let victim = dev.in_dev().ifa_list.find(|x| {
        local.is_none_or(|l| l == x.local)
            && label.is_none_or(|l| l == x.label().as_str())
            && address.is_none_or(|ad| ifm.prefixlen == x.prefixlen && x.matches(ad))
    });
    let Some(ifa) = victim else {
        ext.msg("ipv4: Address not found");
        return Err(KernelError::AddressNotAvailable);
    };
    ifaddr::inet_del_ifa(&r, net, &dev, &ifa, nl);
    Ok(())
}

// =========================================================================
// Routes (RTM_{NEW,DEL,GET}ROUTE)
// =========================================================================

/// `struct rtmsg` fields
struct RtMsg {
    dst_len: u8,
    tos: u8,
    table: u8,
    protocol: u8,
    scope: u8,
    rtype: u8,
    flags: u32,
}

fn rtmsg(p: &[u8]) -> Result<RtMsg, KernelError> {
    if p.len() < RTMSG_LEN {
        return Err(KernelError::InvalidArgument);
    }
    Ok(RtMsg {
        dst_len: p[1],
        tos: p[3],
        table: p[4],
        protocol: p[5],
        scope: p[6],
        rtype: p[7],
        flags: u32::from_ne_bytes([p[8], p[9], p[10], p[11]]),
    })
}

/// The walk order of IPv4 route `e` of table `table` (`FibTable.entries`):
/// tables by `fib::table_pos`, prefixes longest first, then by address.
fn route_pos(table: u32, e: &FibEntry) -> [u32; 4] {
    [
        fib::table_pos(table),
        32 - u32::from(e.dst_len.min(32)),
        e.dst.to_u32(),
        0,
    ]
}

/// What a route dump lists (Linux `struct fib_dump_filter`); 0 is any.
#[derive(Clone, Copy, Default)]
struct RouteFilter {
    table: u32,
    protocol: u8,
    rtype: u8,
    /// `RTA_OIF`
    oif: u32,
}

impl RouteFilter {
    /// Linux `fn_trie_dump_leaf`'s tests
    fn matches(&self, e: &FibEntry) -> bool {
        (self.protocol == 0 || e.protocol == self.protocol)
            && (self.rtype == 0 || e.rtype as u8 == self.rtype)
            && (self.oif == 0 || e.uses_oif(self.oif))
    }
}

struct Route4Cursor {
    filter: RouteFilter,
}

impl DumpCursor for Route4Cursor {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        let net = sk.net();
        let (f, seq, pid, rf) = (ctx.flags, ctx.seq, ctx.pid, self.filter);
        let g = crate::sync::rcu::read_lock();
        let rts = net
            .fib
            .tables(&g)
            .filter(|t| rf.table == 0 || t.id == rf.table)
            .flat_map(|t| t.entries(&g).map(move |e| (route_pos(t.id, e), e)))
            .filter(|(_, e)| rf.matches(e));
        ctx.take(nb, rts, |nb, e| {
            fill_route(nb, e, RTM_NEWROUTE, f, seq, pid)
        })
    }
}

/// Outcome of parsing a route dump request.
enum ParsedRouteDump {
    Empty,
    Filter(RouteFilter, u16),
    Bad(KernelError, Option<&'static str>),
}

/// Parse a route dump request (Linux `inet_dump_fib` / `ip_valid_fib_dump_req`).
fn parse_route_dump(net: &NetNamespace, family: u8, p: &[u8], strict: bool) -> ParsedRouteDump {
    let rtm_flags = rtmsg(p).map_or(0, |r| r.flags);
    if !strict {
        return if rtm_flags & RTM_F_PREFIX != 0 {
            ParsedRouteDump::Empty
        } else {
            ParsedRouteDump::Filter(RouteFilter::default(), 0)
        };
    }
    let ext = ExtAck::default();
    let rf = match fib_dump_req(net, p, &ext) {
        Ok(rf) => rf,
        Err(e) => return ParsedRouteDump::Bad(e, ext.get_msg()),
    };
    if rtm_flags & RTM_F_PREFIX != 0 {
        return ParsedRouteDump::Empty;
    }
    if rf.table != 0 && u16::from(family) == AF_INET && !net.fib.has_table(rf.table) {
        return ParsedRouteDump::Bad(
            KernelError::NotFound,
            Some("ipv4: FIB table does not exist"),
        );
    }
    if rtm_flags & RTM_F_CLONED != 0 {
        return ParsedRouteDump::Empty;
    }
    ParsedRouteDump::Filter(rf, NLM_F_DUMP_FILTERED)
}

/// Strict route dump request (Linux `ip_valid_fib_dump_req`).
fn fib_dump_req(net: &NetNamespace, p: &[u8], ext: &ExtAck) -> Result<RouteFilter, KernelError> {
    use KernelError::InvalidArgument as E;
    let Ok(rtm) = rtmsg(p) else {
        ext.msg("Invalid header for FIB dump request");
        return Err(E);
    };
    // p[2]: rtm_src_len
    if rtm.dst_len != 0 || p[2] != 0 || rtm.tos != 0 || rtm.scope != 0 {
        ext.msg("Invalid values in header for FIB dump request");
        return Err(E);
    }
    if rtm.flags & !(RTM_F_CLONED | RTM_F_PREFIX) != 0 {
        ext.msg("Invalid flags for FIB dump request");
        return Err(E);
    }
    let a = Attrs::checked(&p[RTMSG_LEN..], &ROUTE_POLICY, DEPRECATED_STRICT, ext)?;
    let mut rf = RouteFilter {
        table: u32::from(rtm.table),
        protocol: rtm.protocol,
        rtype: rtm.rtype,
        oif: 0,
    };
    for t in (1..=RTA_MAX).filter(|&t| a.has(t)) {
        match t {
            RTA_TABLE => rf.table = a.u32(t)?.unwrap_or(0),
            RTA_OIF => {
                rf.oif = a.u32(t)?.unwrap_or(0);
                net.dev_get_by_index(rf.oif).ok_or(KernelError::NoDevice)?;
            }
            _ => {
                ext.msg("Unsupported attribute in dump request");
                return Err(E);
            }
        }
    }
    Ok(rf)
}

fn dump_start_route4(
    sk: &NlSock,
    _h: &Hdr,
    family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    match parse_route_dump(sk.net(), family, p, sk.has_flag(sflags::STRICT_CHK)) {
        ParsedRouteDump::Empty => DumpStart::empty(),
        ParsedRouteDump::Bad(e, m) => DumpStart::error(e, m),
        ParsedRouteDump::Filter(filter, extra) => DumpStart::new(Route4Cursor { filter }, extra),
    }
}

/// Parse an `RTA_MULTIPATH` attribute payload into hop configs (Linux
/// `fib_get_nhs` / `fib_count_nexthops`).
fn parse_multipath(mut mp: &[u8], ext: &ExtAck) -> Result<Vec<FibNhCfg>, KernelError> {
    if mp.len() < RTNH_LEN {
        ext.msg("Invalid multipath nexthop configuration");
        return Err(KernelError::InvalidArgument);
    }
    let mut hops = Vec::new();
    while mp.len() >= RTNH_LEN {
        let rtnh_len = u16::from_ne_bytes([mp[0], mp[1]]) as usize;
        if rtnh_len < RTNH_LEN || rtnh_len > mp.len() {
            ext.msg("Invalid nexthop length in RTA_MULTIPATH");
            return Err(KernelError::InvalidArgument);
        }
        let flags = u32::from(mp[2]);
        let weight = u16::from(mp[3]) + 1;
        let ifindex = i32::from_ne_bytes([mp[4], mp[5], mp[6], mp[7]]);
        if ifindex < 0 {
            ext.msg("Invalid device index in RTA_MULTIPATH");
            return Err(KernelError::InvalidArgument);
        }
        let na = Attrs::parse(&mp[RTNH_LEN..rtnh_len], RTA_MAX)?.ext(ext);
        if na.has(RTA_MULTIPATH) || na.has(RTA_NH_ID) {
            ext.msg("Unsupported nested attribute in RTA_MULTIPATH");
            return Err(KernelError::InvalidArgument);
        }
        let gateway = na.in_addr(RTA_GATEWAY)?.filter(|g| !g.is_unspecified());
        hops.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
        hops.push(FibNhCfg {
            oif: ifindex as u32,
            gateway,
            weight,
            flags,
        });
        let step = align(rtnh_len);
        if step <= mp.len() {
            mp = &mp[step..];
        } else if rtnh_len == mp.len() {
            mp = &[];
        } else {
            ext.msg("Invalid nexthop alignment in RTA_MULTIPATH");
            return Err(KernelError::InvalidArgument);
        }
    }
    if !mp.is_empty() || hops.is_empty() {
        ext.msg("Invalid nexthop configuration - extra data after nexthops");
        return Err(KernelError::InvalidArgument);
    }
    Ok(hops)
}

/// Request -> fib config (Linux `rtm_to_fib_config`).
fn fib_config(h: &Hdr, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<FibConfig, KernelError> {
    let rtm = rtmsg(p)?;
    let a = Attrs::checked(&p[RTMSG_LEN..], &ROUTE_POLICY, LIBERAL, ext)?;
    let nh_id = a.u32(RTA_NH_ID)?.unwrap_or(0);
    let multipath = match a.get(RTA_MULTIPATH) {
        Some(mp) => parse_multipath(mp, ext)?,
        None => Vec::new(),
    };
    let cfg = FibConfig {
        table: a.u32(RTA_TABLE)?.unwrap_or(u32::from(rtm.table)),
        dst: a.in_addr(RTA_DST)?.unwrap_or_default(),
        dst_len: rtm.dst_len,
        tos: rtm.tos,
        rtype: rtm.rtype,
        scope: rtm.scope,
        protocol: rtm.protocol,
        priority: a.u32(RTA_PRIORITY)?.unwrap_or(0),
        prefsrc: a.in_addr(RTA_PREFSRC)?,
        gateway: a.in_addr(RTA_GATEWAY)?.filter(|g| !g.is_unspecified()),
        oif: a.u32(RTA_OIF)?.unwrap_or(0),
        nh_id,
        multipath,
        flags: rtm.flags & 0xff,
        nlflags: h.flags,
        nl,
    };
    if rtm.rtype > crate::net::uapi::RTN_MAX {
        ext.msg("Invalid route type");
        return Err(KernelError::InvalidArgument);
    }
    if cfg.dst_len > 32 {
        ext.msg("Invalid prefix length");
        return Err(KernelError::InvalidArgument);
    }
    if cfg.dst.0 & !ifaddr::inet_make_mask(cfg.dst_len).0 != 0 {
        ext.msg("Invalid prefix for given prefix length");
        return Err(KernelError::InvalidArgument);
    }
    Ok(cfg)
}

fn newroute(sk: &NlSock, h: &Hdr, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<(), KernelError> {
    let cfg = fib_config(h, p, nl, ext)?;
    let r = rtnl::lock();
    fib::fib_table_insert(&r, sk.net(), &cfg)?;
    sk.net().fib.user_route(cfg.rtype);
    Ok(())
}

fn delroute(sk: &NlSock, h: &Hdr, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<(), KernelError> {
    let cfg = fib_config(h, p, nl, ext)?;
    let r = rtnl::lock();
    fib::fib_table_delete(&r, sk.net(), &cfg)
}

/// Compute buffer size for one route message (Linux `fib_nlmsg_size`).
fn route_nlmsg_size(e: &FibEntry) -> usize {
    let base = msg_size(RTMSG_LEN) + attr_size(4) * 7;
    let nh_count = if let Some(ref nh) = e.nh_obj {
        match nh.kind().as_ref() {
            NhKind::Single(_) => 1,
            NhKind::Group(g) => g.members.len(),
        }
    } else {
        e.nexthops.len()
    };
    if nh_count > 1 {
        let per_hop = RTNH_LEN + attr_size(4);
        base.saturating_add(attr_size(nh_count.saturating_mul(per_hop)))
    } else {
        base
    }
}

/// An `RTM_NEWROUTE`/`DELROUTE` message for a FIB entry in `nb` (Linux
/// `fib_dump_info`): `EMSGSIZE`, nothing left behind, if it does not fit.
fn fill_route(
    nb: &mut NlBuf<'_>,
    e: &FibEntry,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    fill_route_tb(nb, e, e.table, ty, flags, seq, pid)
}

/// [`fill_route`] reporting table `tb` (Linux `fib_rt_info` `tb_id`).
fn fill_route_tb(
    nb: &mut NlBuf<'_>,
    e: &FibEntry,
    tb: u32,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let mut rflags = e.flags;
    if e.dead() {
        rflags |= RTNH_F_DEAD;
    }
    let mut rtype = e.rtype as u8;
    if let Some(ref nh) = e.nh_obj {
        if nh.is_blackhole() {
            rtype = RouteType::Blackhole as u8;
        }
        if let NhKind::Single(ref s) = *nh.kind() {
            rflags |= nh.flags();
            rflags |= s.dev.as_ref().map_or(0, |d| carrier_flags(d));
        }
    } else if e.nexthops.len() == 1 {
        rflags |= e.nexthops[0].shown_flags();
    }
    let table8 = u8::try_from(tb).unwrap_or(RT_TABLE_COMPAT);
    let mut h = [0u8; RTMSG_LEN];
    h[0] = AF_INET as u8;
    h[1] = e.dst_len;
    h[3] = e.tos;
    h[4] = table8;
    h[5] = e.protocol;
    h[6] = e.scope;
    h[7] = rtype;
    h[8..12].copy_from_slice(&rflags.to_ne_bytes());
    let m = nb.msg_put(ty, flags, seq, pid, &h)?;
    match route_attrs(nb, e, tb) {
        Ok(()) => {
            nb.msg_end(m);
            Ok(())
        }
        Err(err) => {
            nb.msg_cancel(m);
            Err(err)
        }
    }
}

fn carrier_flags(dev: &NetDevice) -> u32 {
    fib::linkdown_flags(dev, !dev.carrier_ok())
}

/// Append one `struct rtnexthop` (plus optional nested `RTA_GATEWAY`) to `nb`.
fn put_rtnh(
    nb: &mut NlBuf<'_>,
    oif: u32,
    gw: Option<Ipv4Addr>,
    weight: u32,
    flags: u32,
) -> Result<(), KernelError> {
    let rtnh_len = (RTNH_LEN + if gw.is_some() { attr_size(4) } else { 0 }) as u16;
    let hops = weight.saturating_sub(1).min(255) as u8;
    let mut hd = [0u8; RTNH_LEN];
    hd[0..2].copy_from_slice(&rtnh_len.to_ne_bytes());
    hd[2] = flags as u8;
    hd[3] = hops;
    hd[4..8].copy_from_slice(&(oif as i32).to_ne_bytes());
    nb.put_raw(&hd)?;
    if let Some(g) = gw {
        nb.put(RTA_GATEWAY, &g.to_be_bytes())?;
    }
    Ok(())
}

/// A route's attributes (`fib_dump_info`'s `nla_puts`).
fn route_attrs(nb: &mut NlBuf<'_>, e: &FibEntry, tb: u32) -> Result<(), KernelError> {
    nb.put_u32(RTA_TABLE, tb)?;
    if e.dst_len != 0 {
        nb.put(RTA_DST, &e.dst.to_be_bytes())?;
    }
    if e.priority != 0 {
        nb.put_u32(RTA_PRIORITY, e.priority)?;
    }
    if let Some(s) = e.prefsrc {
        nb.put(RTA_PREFSRC, &s.to_be_bytes())?;
    }
    if let Some(ref nh) = e.nh_obj {
        nb.put_u32(RTA_NH_ID, nh.id)?;
        let kind = nh.kind();
        match kind.as_ref() {
            NhKind::Single(s) => {
                if !s.blackhole {
                    if let Some(g) = s.gateway {
                        nb.put(RTA_GATEWAY, &g.to_be_bytes())?;
                    }
                    if let Some(ref dev) = s.dev {
                        nb.put_u32(RTA_OIF, dev.ifindex())?;
                    }
                }
            }
            NhKind::Group(grp) => {
                if grp.members.len() == 1 {
                    let m = &grp.members[0];
                    if let NhKind::Single(ref s) = *m.nh.kind()
                        && !s.blackhole
                    {
                        if let Some(g) = s.gateway {
                            nb.put(RTA_GATEWAY, &g.to_be_bytes())?;
                        }
                        if let Some(ref dev) = s.dev {
                            nb.put_u32(RTA_OIF, dev.ifindex())?;
                        }
                    }
                } else if grp.members.len() > 1 {
                    let nest = nb.nest_start(RTA_MULTIPATH)?;
                    for m in &grp.members {
                        if let NhKind::Single(ref s) = *m.nh.kind()
                            && let Some(ref dev) = s.dev
                        {
                            let mut mf = m.nh.flags();
                            if m.nh.is_dead() {
                                mf |= RTNH_F_DEAD;
                            }
                            mf |= carrier_flags(dev);
                            put_rtnh(nb, dev.ifindex(), s.gateway, m.weight, mf)?;
                        }
                    }
                    nb.nest_end(nest)?;
                }
            }
        }
        return Ok(());
    }
    if e.nexthops.len() > 1 {
        let nest = nb.nest_start(RTA_MULTIPATH)?;
        for nh in &e.nexthops {
            let nf = nh.shown_flags();
            put_rtnh(nb, nh.oif(), nh.gateway, u32::from(nh.weight), nf)?;
        }
        nb.nest_end(nest)?;
    } else if let Some(nh) = e.nexthops.first() {
        if let Some(g) = nh.gateway {
            nb.put(RTA_GATEWAY, &g.to_be_bytes())?;
        }
        nb.put_u32(RTA_OIF, nh.oif())?;
    }
    Ok(())
}

fn route_msg(e: &FibEntry, ty: u16, seq: u32, pid: u32) -> Result<Vec<u8>, KernelError> {
    let sz = route_nlmsg_size(e);
    sized_msg(sz, |nb| fill_route(nb, e, ty, 0, seq, pid))
}

/// Announce an IPv4 route change to `RTNLGRP_IPV4_ROUTE` (Linux `rtmsg_fib`).
pub fn notify_route(net: &NetNamespace, e: &FibEntry, ty: u16, nl: NlInfo) {
    let m = route_msg(e, ty, nl.seq, nl.portid);
    rtnl_announce(net, m, RTNLGRP_IPV4_ROUTE, nl);
}

fn getroute_key(
    rtm: &RtMsg,
    a: &Attrs<'_>,
    iif: u32,
    ext: &ExtAck,
) -> Result<route::OutKey, KernelError> {
    const INET_DSCP_MASK: u8 = 0xfc;
    let proto = a.u8(RTA_IP_PROTO)?.unwrap_or(IPPROTO_UDP);
    if !matches!(proto, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_ICMP) {
        ext.msg("Unsupported ip proto");
        return Err(KernelError::OperationNotSupported);
    }
    let port = |t| -> Result<u16, KernelError> {
        Ok(a.min(t, 2)?.map_or(0, |p| u16::from_be_bytes([p[0], p[1]])))
    };
    Ok(route::OutKey {
        tos: rtm.tos & INET_DSCP_MASK,
        mark: a.u32(RTA_MARK)?.unwrap_or(0),
        uid: match a.u32(RTA_UID)? {
            Some(u) => u,
            None if iif != 0 => INVALID_UID,
            None => crate::task::current_uid().raw(),
        },
        proto,
        sport: port(RTA_SPORT)?,
        dport: port(RTA_DPORT)?,
        anysrc: false,
    })
}

fn lookup_table(flags: u32, hit: u32) -> u32 {
    if flags & RTM_F_LOOKUP_TABLE != 0 {
        hit
    } else {
        RT_TABLE_MAIN
    }
}

/// `RTM_GETROUTE` for one IPv4 destination (`ip route get`; Linux
/// `inet_rtm_getroute`, supporting both output routes and `RTA_IIF` input
/// route simulation).
fn getroute(sk: &NlSock, h: &Hdr, p: &[u8], _nl: NlInfo, ext: &ExtAck) -> Result<(), KernelError> {
    let rtm = rtmsg(p)?;
    let a = Attrs::checked(&p[RTMSG_LEN..], &ROUTE_POLICY, LIBERAL, ext)?;
    let iif = a.u32(RTA_IIF)?.unwrap_or(0);
    let dst = a.in_addr(RTA_DST)?.unwrap_or_default();
    let src = a.in_addr(RTA_SRC)?.unwrap_or_default();
    let oif = a.u32(RTA_OIF)?.unwrap_or(0);
    let k = getroute_key(&rtm, &a, iif, ext)?;
    let net = sk.net();
    if iif != 0 {
        let rt = crate::net::inet::rt_input::input_key(net, dst, src, iif, &k)?;
        let tb = lookup_table(rtm.flags, rt.table);
        if rtm.flags & RTM_F_FIB_MATCH != 0 {
            let e = rt.fi.ok_or(KernelError::HostUnreachable)?;
            let sz = route_nlmsg_size(&e);
            let mut v = nlmsg_new(sz)?;
            let mut nb = NlBuf::new(&mut v, sz);
            fill_route_tb(&mut nb, &e, tb, RTM_NEWROUTE, 0, h.seq, sk.portid())?;
            reply(sk, v);
            return Ok(());
        }
        reply(sk, build_rt(&rt, tb, src, &k, iif, h.seq, sk.portid())?);
        return Ok(());
    }
    if rtm.flags & RTM_F_FIB_MATCH != 0 {
        let key = FlowKey {
            daddr: dst,
            saddr: src,
            oif,
            iif: route::LOOPBACK_IFINDEX,
            tos: k.tos,
            mark: k.mark,
            uid: k.uid,
            proto: k.proto,
            sport: k.sport,
            dport: k.dport,
            ..Default::default()
        };
        let e = net.fib.lookup(&key)?;
        let tb = lookup_table(rtm.flags, e.table);
        let sz = route_nlmsg_size(&e);
        let mut v = nlmsg_new(sz)?;
        let mut nb = NlBuf::new(&mut v, sz);
        fill_route_tb(&mut nb, &e, tb, RTM_NEWROUTE, 0, h.seq, sk.portid())?;
        reply(sk, v);
        return Ok(());
    }
    let rt = route::output_key(net, dst, src, oif, &k)?;
    let table = lookup_table(rtm.flags, rt.table);
    reply(sk, build_rt(&rt, table, src, &k, 0, h.seq, sk.portid())?);
    Ok(())
}

/// Worst-case size of one `RTM_NEWROUTE` answer from [`fill_rt`].
const RT_FILL_SIZE: usize = msg_size(RTMSG_LEN) + 9 * attr_size(4) + attr_size(32);

/// Build a standalone `RTM_NEWROUTE` answer into a preallocated `NlBuf`.
fn build_rt(
    rt: &route::Rtable,
    table: u32,
    src: Ipv4Addr,
    k: &route::OutKey,
    iif: u32,
    seq: u32,
    pid: u32,
) -> Result<Vec<u8>, KernelError> {
    let mut v = nlmsg_new(RT_FILL_SIZE)?;
    let mut nb = NlBuf::new(&mut v, RT_FILL_SIZE);
    fill_rt(&mut nb, rt, table, src, k, iif, seq, pid)?;
    Ok(v)
}

/// `RTM_NEWROUTE` answer for a route lookup with the flow `k`, its
/// mark and uid echoed (Linux `rt_fill_info` and its `fl4`).
#[expect(clippy::too_many_arguments, reason = "mirrors Linux rt_fill_info")]
fn fill_rt(
    nb: &mut NlBuf<'_>,
    rt: &route::Rtable,
    table: u32,
    src: Ipv4Addr,
    k: &route::OutKey,
    iif: u32,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let (mark, uid) = (k.mark, k.uid);
    let tos = rt.fi.as_ref().map_or(0, |e| e.tos);
    let mut hd = [0u8; RTMSG_LEN];
    hd[0] = AF_INET as u8;
    hd[1] = 32;
    hd[2] = if src.is_unspecified() { 0 } else { 32 };
    hd[3] = tos;
    hd[4] = u8::try_from(table).unwrap_or(RT_TABLE_COMPAT);
    hd[7] = rt.rtype as u8;
    hd[8..12].copy_from_slice(&RTM_F_CLONED.to_ne_bytes());
    let m = nb.msg_put(RTM_NEWROUTE, 0, seq, pid, &hd)?;
    let r = (|| -> Result<(), KernelError> {
        nb.put_u32(RTA_TABLE, table)?;
        nb.put(RTA_DST, &rt.daddr.to_be_bytes())?;
        if !src.is_unspecified() {
            nb.put(RTA_SRC, &src.to_be_bytes())?;
        }
        nb.put_u32(RTA_OIF, rt.dev.ifindex())?;
        if iif == 0 && !rt.saddr.is_unspecified() && rt.saddr != src {
            nb.put(RTA_PREFSRC, &rt.saddr.to_be_bytes())?;
        }
        if let Some(g) = rt.gateway {
            nb.put(RTA_GATEWAY, &g.to_be_bytes())?;
        }
        if mark != 0 {
            nb.put_u32(RTA_MARK, mark)?;
        }
        if uid != INVALID_UID {
            nb.put_u32(RTA_UID, uid)?;
        }
        if iif != 0 {
            nb.put_u32(RTA_IIF, iif)?;
        }
        nb.put(RTA_CACHEINFO, &[0u8; 32])?;
        Ok(())
    })();
    nb.msg_close(m, r)
}
