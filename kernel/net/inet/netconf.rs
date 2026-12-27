//! Messages about IPv4 device configuration (Linux net/ipv4/devinet.c:
//! inet_netconf_*): RTM_GETNETCONF and its dump, and the RTM_NEWNETCONF
//! and RTM_DELNETCONF that tell of a change to RTNLGRP_IPV4_NETCONF
//!
//! Values are read without a lock, as everywhere (`devconf`).

use super::devconf::{DevConf, ci};
use crate::net::NetNamespace;
use crate::net::core::device::NetDevice;
use crate::net::netlink::attr::{Attrs, Hdr, NlBuf, nlmsg_new};
use crate::net::netlink::policy::{Attr, DEPRECATED_STRICT, Kind, LIBERAL, Policy, table};
use crate::net::netlink::rtnetlink::{
    self, DumpCtx, DumpCursor, DumpStart, fill_netconf_dev, reply,
};
use crate::net::netlink::{ExtAck, NlInfo, NlSock, sflags};
use crate::util::error::KernelError;

use crate::net::uapi::{
    AF_INET, NETCONFA_BC_FORWARDING as BC_FORWARDING, NETCONFA_FORWARDING as FORWARDING,
    NETCONFA_IFINDEX as IFINDEX,
    NETCONFA_IGNORE_ROUTES_WITH_LINKDOWN as IGNORE_ROUTES_WITH_LINKDOWN, NETCONFA_MAX as MAX,
    NETCONFA_MC_FORWARDING as MC_FORWARDING, NETCONFA_PROXY_NEIGH as PROXY_NEIGH,
    NETCONFA_RP_FILTER as RP_FILTER,
};
pub use crate::net::uapi::{
    NETCONFA_IFINDEX_ALL as IFINDEX_ALL, NETCONFA_IFINDEX_DEFAULT as IFINDEX_DEFAULT,
    RTM_DELNETCONF, RTM_NEWNETCONF,
};
pub const RTNLGRP_IPV4_NETCONF: u32 = 24;

/// The attributes told, in Linux's order, and their settings
const TOLD: [(u16, usize); 6] = [
    (FORWARDING, ci::FORWARDING),
    (RP_FILTER, ci::RP_FILTER),
    (MC_FORWARDING, ci::MC_FORWARDING),
    (BC_FORWARDING, ci::BC_FORWARDING),
    (PROXY_NEIGH, ci::PROXY_ARP),
    (IGNORE_ROUTES_WITH_LINKDOWN, ci::IGNORE_ROUTES_WITH_LINKDOWN),
];

/// struct netconfmsg, padded
const HDRLEN: usize = 4;
/// Header, ifindex and every attribute of `TOLD`
const MSG_SIZE: usize = 16 + HDRLEN + 8 * (1 + TOLD.len());

/// Linux devconf_ipv4_policy
static POLICY: Policy = {
    static T: [Attr; MAX + 1] = table(&[
        (IFINDEX, Kind::Unspec(4)),
        (FORWARDING, Kind::Unspec(4)),
        (RP_FILTER, Kind::Unspec(4)),
        (PROXY_NEIGH, Kind::Unspec(4)),
        (IGNORE_ROUTES_WITH_LINKDOWN, Kind::Unspec(4)),
    ]);
    Policy::new(&T)
};

/// Which settings a message carries
#[derive(Clone, Copy)]
pub enum Which {
    All,
    /// One of `ci`
    One(usize),
}

/// What a message is about: the settings (none if they are gone), by the
/// index they go by
#[derive(Clone, Copy)]
pub struct About<'a> {
    pub ifindex: i32,
    pub cnf: Option<&'a DevConf>,
    pub which: Which,
}

/// A message about `c` in `nb` (Linux inet_netconf_fill_devconf);
/// EMSGSIZE, nothing left behind, if it does not fit
pub fn fill(
    nb: &mut NlBuf<'_>,
    c: About<'_>,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let m = nb.msg_put(ty, flags, seq, pid, &[AF_INET as u8])?;
    let r = attrs(nb, c);
    nb.msg_close(m, r)
}

fn attrs(nb: &mut NlBuf<'_>, c: About<'_>) -> Result<(), KernelError> {
    nb.put_u32(IFINDEX, c.ifindex.cast_unsigned())?;
    let Some(cnf) = c.cnf else {
        return Ok(());
    };
    for (t, i) in TOLD {
        if matches!(c.which, Which::One(x) if x != i) {
            continue;
        }
        nb.put_u32(t, cnf.get(i).cast_unsigned())?;
    }
    Ok(())
}

fn send(net: &NetNamespace, ty: u16, c: About<'_>) {
    let Ok(mut v) = nlmsg_new(MSG_SIZE) else {
        return;
    };
    let mut nb = NlBuf::new(&mut v, MSG_SIZE);
    if fill(&mut nb, c, ty, 0, 0, 0).is_ok() {
        rtnetlink::rtnl_notify(net, v, RTNLGRP_IPV4_NETCONF, NlInfo::default());
    }
}

/// Tell that `which` of `cnf` changed (Linux inet_netconf_notify_devconf)
pub fn notify(net: &NetNamespace, ifindex: i32, cnf: &DevConf, which: Which) {
    let c = About {
        ifindex,
        cnf: Some(cnf),
        which,
    };
    send(net, RTM_NEWNETCONF, c);
}

/// `dev` has settings of its own from now on (Linux
/// __devinet_sysctl_register)
pub fn notify_new(net: &NetNamespace, dev: &NetDevice) {
    let i = dev.ifindex().cast_signed();
    notify(net, i, &dev.in_dev().cnf, Which::All);
}

/// `dev`'s settings are gone (Linux __devinet_sysctl_unregister)
pub fn notify_del(net: &NetNamespace, dev: &NetDevice) {
    let c = About {
        ifindex: dev.ifindex().cast_signed(),
        cnf: None,
        which: Which::All,
    };
    send(net, RTM_DELNETCONF, c);
}

/// The answer to a single RTM_GETNETCONF (Linux inet_netconf_get_devconf)
pub fn get(
    net: &NetNamespace,
    p: &[u8],
    strict: bool,
    seq: u32,
    pid: u32,
    ext: &ExtAck,
) -> Result<alloc::vec::Vec<u8>, KernelError> {
    let a = get_req(p, strict, ext)?;
    let b = a.get(IFINDEX).and_then(|b| b.first_chunk());
    let i = i32::from_ne_bytes(*b.ok_or(KernelError::InvalidArgument)?);
    let mut v = nlmsg_new(MSG_SIZE)?;
    let mut nb = NlBuf::new(&mut v, MSG_SIZE);
    let mut put = |c: &DevConf| {
        let c = About {
            ifindex: i,
            cnf: Some(c),
            which: Which::All,
        };
        fill(&mut nb, c, RTM_NEWNETCONF, 0, seq, pid)
    };
    match i {
        IFINDEX_ALL => put(&net.devconf_all),
        IFINDEX_DEFAULT => put(&net.devconf_dflt),
        _ => {
            let dev = net.dev_get_by_index(i.cast_unsigned());
            put(&dev.ok_or(KernelError::NoDevice)?.in_dev().cnf)
        }
    }?;
    Ok(v)
}

/// Linux inet_netconf_valid_get_req
fn get_req<'a>(p: &'a [u8], strict: bool, ext: &'a ExtAck) -> Result<Attrs<'a>, KernelError> {
    let Some(b) = p.get(1..).map(|_| p.get(HDRLEN..).unwrap_or_default()) else {
        ext.msg("ipv4: Invalid header for netconf get request");
        return Err(KernelError::InvalidArgument);
    };
    if !strict {
        return Attrs::checked(b, &POLICY, LIBERAL, ext);
    }
    let a = Attrs::checked(b, &POLICY, DEPRECATED_STRICT, ext)?;
    if (IFINDEX + 1..=POLICY.max()).any(|t| a.has(t)) {
        ext.msg("ipv4: Unsupported attribute in netconf get request");
        return Err(KernelError::InvalidArgument);
    }
    Ok(a)
}

/// Strict check of a dump request (Linux inet_netconf_dump_devconf)
pub fn dump_req(p: &[u8]) -> Result<(), &'static str> {
    if p.is_empty() {
        return Err("ipv4: Invalid header for netconf dump request");
    }
    if p.len() > HDRLEN {
        return Err("ipv4: Invalid data after header in netconf dump request");
    }
    Ok(())
}

/// `RTM_GETNETCONF` single-entry get (`AF_INET`).
pub(super) fn getnetconf4(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let strict = sk.has_flag(sflags::STRICT_CHK);
    reply(sk, get(sk.net(), p, strict, h.seq, sk.portid(), ext)?);
    Ok(())
}

struct Netconf4Cursor;

impl DumpCursor for Netconf4Cursor {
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
            |d| &d.in_dev().cnf,
            &net.devconf_all,
            &net.devconf_dflt,
            |nb, ifindex, c| {
                let about = About {
                    ifindex,
                    cnf: Some(c),
                    which: Which::All,
                };
                fill(nb, about, RTM_NEWNETCONF, f, seq, pid)
            },
        )
    }
}

/// Start an `RTM_GETNETCONF` dump (`AF_INET`).
pub(super) fn dump_start_v4(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    if sk.has_flag(sflags::STRICT_CHK)
        && let Err(m) = dump_req(p)
    {
        return DumpStart::bad(KernelError::InvalidArgument, m);
    }
    DumpStart::new(Netconf4Cursor, 0)
}
