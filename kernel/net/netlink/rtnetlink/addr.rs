//! `RTM_{NEW,DEL,GET}ADDR` handlers, IPv4/IPv6 address dump cursors, and
//! IPv4 address serialization/notification (Linux `net/ipv4/devinet.c`,
//! delegating IPv6 specifics to `net::inet6::rtnetlink`).

use super::policy;
use super::{
    ChainCursor, DumpCtx, DumpCursor, DumpStart, RTM_NEWADDR, RTNLGRP_IPV4_IFADDR, rtnl_announce,
    sized_msg,
};
use crate::net::NetNamespace;
use crate::net::device::NetDevice;
use crate::net::inet::ifaddr::{self, IfaLabel, InIfaddr};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet6::rtnetlink as inet6_rtnl;
use crate::net::netlink::attr::{Attrs, Hdr, NlBuf, attr_size, msg_size};
use crate::net::netlink::policy::{DEPRECATED_STRICT, LIBERAL};
use crate::net::netlink::{ExtAck, NLM_F_DUMP_FILTERED, NlInfo, NlSock, sflags};
use crate::net::rtnl;
use crate::net::uapi::{
    AF_INET, AF_UNSPEC, IFNAMSIZ, INFINITY_LIFE_TIME, NLM_F_EXCL, NLM_F_REPLACE,
};
use crate::util::error::KernelError;

// IFA_*
pub(super) const IFA_ADDRESS: u16 = 1;
pub(super) const IFA_LOCAL: u16 = 2;
pub(super) const IFA_LABEL: u16 = 3;
pub(super) const IFA_BROADCAST: u16 = 4;
pub(super) const IFA_CACHEINFO: u16 = 6;
pub(super) const IFA_FLAGS: u16 = 8;
pub(super) const IFA_RT_PRIORITY: u16 = 9;
pub(super) const IFA_TARGET_NETNSID: u16 = 10;
pub(super) const IFA_PROTO: u16 = 11;
pub(super) const IFA_MAX: u16 = 11;

const IFADDRMSG_LEN: usize = 8;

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

/// Shared IPv4/IPv6 address dump request parser (Linux
/// `inet_valid_dump_ifaddr_req` when strict).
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
    match Attrs::checked(&p[IFADDRMSG_LEN..], &policy::ADDR, DEPRECATED_STRICT, &ext) {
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
            inet6_rtnl::fill_addr6(nb, d, a, RTM_NEWADDR, f, seq, pid)
        })
    }
}

pub(super) fn dump_start_v4(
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

pub(super) fn dump_start_v6(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    match parse_addr_dump(sk.net(), p, sk.has_flag(sflags::STRICT_CHK)) {
        Ok((only, extra)) => DumpStart::new(Addr6Cursor { only }, extra),
        Err((e, m)) => DumpStart::error(e, m),
    }
}

pub(super) fn dump_start_unspec(
    sk: &NlSock,
    _h: &Hdr,
    family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    if family != AF_UNSPEC {
        return DumpStart::empty();
    }
    match parse_addr_dump(sk.net(), p, sk.has_flag(sflags::STRICT_CHK)) {
        Ok((only, extra)) => DumpStart::new(
            ChainCursor::new(Addr4Cursor { only }, Addr6Cursor { only }),
            extra,
        ),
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
    h[0] = AF_INET;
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
pub(super) fn newaddr(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let ifm = ifaddrmsg(p)?;
    let a = Attrs::checked(&p[IFADDRMSG_LEN..], &policy::ADDR, LIBERAL, ext)?;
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
pub(super) fn deladdr(
    sk: &NlSock,
    _h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let ifm = ifaddrmsg(p)?;
    let a = Attrs::checked(&p[IFADDRMSG_LEN..], &policy::ADDR, LIBERAL, ext)?;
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

/// `RTM_NEWADDR` (`AF_INET6`).
pub(super) fn newaddr6(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    inet6_rtnl::newaddr6(sk, h, p, nl, ext)
}

/// `RTM_DELADDR` (`AF_INET6`).
pub(super) fn deladdr6(
    sk: &NlSock,
    _h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    inet6_rtnl::deladdr6(sk, p, nl, ext)
}
