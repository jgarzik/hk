//! `RTM_{NEW,DEL,GET}NEXTHOP` handlers, nexthop dump cursor, and
//! serialization/notification (Linux `net/ipv4/nexthop.c`).

use alloc::vec::Vec;

use super::policy;
use super::{
    DumpCtx, DumpCursor, DumpStart, RTM_NEWNEXTHOP, RTNLGRP_NEXTHOP, reply, rtnl_announce,
    sized_msg,
};
use crate::net::NetNamespace;
use crate::net::core::rtnl;
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet::nexthop::{self, NEXTHOP_GRP_TYPE_MPATH, Nexthop, NhConfig, NhKind};
use crate::net::netlink::attr::{Attrs, Hdr, NlBuf, attr_size, msg_size, nlmsg_new};
use crate::net::netlink::policy::{Policy, STRICT};
use crate::net::netlink::{ExtAck, NLM_F_DUMP_FILTERED, NlInfo, NlSock};
use crate::net::uapi::{AF_INET, AF_INET6, AF_UNSPEC, RTNH_F_ONLINK};
use crate::util::error::KernelError;

// NHA_* (Linux include/uapi/linux/nexthop.h)
pub(super) const NHA_ID: u16 = 1;
pub(super) const NHA_GROUP: u16 = 2;
pub(super) const NHA_GROUP_TYPE: u16 = 3;
pub(super) const NHA_BLACKHOLE: u16 = 4;
pub(super) const NHA_OIF: u16 = 5;
pub(super) const NHA_GATEWAY: u16 = 6;
pub(super) const NHA_GROUPS: u16 = 9;
pub(super) const NHA_MASTER: u16 = 10;
pub(super) const NHA_FDB: u16 = 11;
pub(super) const NHA_OP_FLAGS: u16 = 14;
const NHA_OP_FLAG_RESP_GRP_RESVD_0: u32 = 1 << 1;

const NHMSG_LEN: usize = 8;
/// `sizeof(struct nexthop_grp)`
const NH_GRP_LEN: usize = 8;

/// Dump filter for `RTM_GETNEXTHOP` (`NLM_F_DUMP`).
#[derive(Clone, Copy, Default)]
struct NhFilter {
    family: u8,
    oif: u32,
    groups_only: bool,
}

impl NhFilter {
    fn matches(&self, nh: &Nexthop) -> bool {
        let kind = nh.kind();
        if self.groups_only && !kind.is_group() {
            return false;
        }
        match kind.as_ref() {
            NhKind::Group(_) => u16::from(self.family) == AF_UNSPEC && self.oif == 0,
            NhKind::Single(e) => {
                if u16::from(self.family) != AF_UNSPEC && e.family != self.family {
                    return false;
                }
                if self.oif != 0 && e.dev.as_ref().is_none_or(|d| d.ifindex() != self.oif) {
                    return false;
                }
                true
            }
        }
    }
}

struct NexthopCursor {
    filter: NhFilter,
}

impl DumpCursor for NexthopCursor {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        let net = sk.net();
        let (f, seq, pid, nf) = (ctx.flags, ctx.seq, ctx.pid, self.filter);
        let g = crate::sync::rcu::read_lock();
        ctx.base_seq = net.nexthops.base_seq();
        let nhs = net.nexthops.iter(&g).filter(|n| nf.matches(n));
        let nhs = nhs.map(|n| ([n.id, 0, 0, 0], n));
        ctx.take(nb, nhs, |nb, n| {
            fill_nexthop(nb, n, RTM_NEWNEXTHOP, f, seq, pid)
        })
    }
}

/// Decoded `struct nhmsg`.
struct NhMsg {
    family: u8,
    scope: u8,
    protocol: u8,
    resvd: u8,
    flags: u32,
}

fn nhmsg(p: &[u8]) -> Result<NhMsg, KernelError> {
    if p.len() < NHMSG_LEN {
        return Err(KernelError::InvalidArgument);
    }
    Ok(NhMsg {
        family: p[0],
        scope: p[1],
        protocol: p[2],
        resvd: p[3],
        flags: u32::from_ne_bytes([p[4], p[5], p[6], p[7]]),
    })
}

/// The members and weights of `NHA_GROUP`, an array of `struct nexthop_grp`
/// (Linux `nh_check_attr_group`).
fn parse_nh_group(data: &[u8], ext: &ExtAck) -> Result<Vec<(u32, u32)>, KernelError> {
    let bad = |m| {
        ext.msg(m);
        Err(KernelError::InvalidArgument)
    };
    if data.is_empty() || !data.len().is_multiple_of(NH_GRP_LEN) {
        return bad("Invalid length for nexthop group attribute");
    }
    let mut out = Vec::new();
    out.try_reserve_exact(data.len() / NH_GRP_LEN)
        .map_err(|_| KernelError::OutOfMemory)?;
    for chunk in data.as_chunks::<NH_GRP_LEN>().0 {
        let id = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let w_lo = u32::from(chunk[4]);
        let w_hi = u32::from(chunk[5]);
        let resvd2 = u16::from_ne_bytes([chunk[6], chunk[7]]);
        if resvd2 != 0 {
            return bad("Reserved field in nexthop_grp must be 0");
        }
        let weight = ((w_hi << 8) | w_lo) + 1;
        if weight > u32::from(u16::MAX) {
            return bad("Invalid value for weight");
        }
        if id == 0 {
            return bad("Invalid nexthop id");
        }
        out.push((id, weight));
    }
    Ok(out)
}

/// `RTM_NEWNEXTHOP` (Linux `rtm_new_nexthop`).
pub(super) fn newnexthop(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let nhm = nhmsg(p)?;
    if nhm.resvd != 0 || nhm.scope != 0 {
        ext.msg("Invalid values in ancillary header");
        return Err(KernelError::InvalidArgument);
    }
    if nhm.flags & !RTNH_F_ONLINK != 0 {
        ext.msg("Invalid nexthop flags in ancillary header");
        return Err(KernelError::InvalidArgument);
    }
    let a = Attrs::checked(&p[NHMSG_LEN..], &policy::NH_NEW, STRICT, ext)?;
    let id = a.u32(NHA_ID)?.unwrap_or(0);

    if a.has(NHA_FDB) {
        ext.msg("FDB nexthops are not supported");
        return Err(KernelError::OperationNotSupported);
    }

    let cfg = if let Some(grp_data) = a.get(NHA_GROUP) {
        if u16::from(nhm.family) != AF_UNSPEC {
            ext.msg("Invalid family for group");
            return Err(KernelError::InvalidArgument);
        }
        if a.has(NHA_BLACKHOLE) || a.has(NHA_OIF) || a.has(NHA_GATEWAY) || nhm.flags != 0 {
            ext.msg("Invalid attributes for nexthop group");
            return Err(KernelError::InvalidArgument);
        }
        let grp_type = a.u16(NHA_GROUP_TYPE)?.unwrap_or(NEXTHOP_GRP_TYPE_MPATH);
        if grp_type != NEXTHOP_GRP_TYPE_MPATH {
            ext.msg("Unsupported nexthop group type");
            return Err(KernelError::OperationNotSupported);
        }
        let members = parse_nh_group(grp_data, ext)?;
        NhConfig {
            id,
            family: AF_UNSPEC as u8,
            protocol: nhm.protocol,
            flags: 0,
            nlflags: h.flags,
            oif: None,
            gateway: None,
            blackhole: false,
            group: Some(members),
            nl,
        }
    } else if a.has(NHA_BLACKHOLE) {
        match u16::from(nhm.family) {
            AF_INET => {}
            AF_INET6 => return Err(KernelError::AddressFamilyNotSupported),
            _ => {
                ext.msg("Invalid address family");
                return Err(KernelError::InvalidArgument);
            }
        }
        if a.has(NHA_OIF) || a.has(NHA_GATEWAY) || a.has(NHA_GROUP_TYPE) {
            ext.msg("Blackhole attribute can not be used with gateway or oif");
            return Err(KernelError::InvalidArgument);
        }
        NhConfig {
            id,
            family: nhm.family,
            protocol: nhm.protocol,
            flags: nhm.flags,
            nlflags: h.flags,
            oif: None,
            gateway: None,
            blackhole: true,
            group: None,
            nl,
        }
    } else {
        match u16::from(nhm.family) {
            AF_INET => {}
            AF_INET6 => return Err(KernelError::AddressFamilyNotSupported),
            _ => {
                ext.msg("Invalid address family");
                return Err(KernelError::InvalidArgument);
            }
        }
        if a.has(NHA_GROUP_TYPE) {
            return Err(KernelError::InvalidArgument);
        }
        let Some(oif) = a.u32(NHA_OIF)? else {
            ext.msg("Device attribute required for non-blackhole nexthops");
            return Err(KernelError::InvalidArgument);
        };
        let gateway = match a.get(NHA_GATEWAY) {
            Some(b) => {
                if b.len() != 4 {
                    ext.msg("Invalid gateway");
                    return Err(KernelError::InvalidArgument);
                }
                Some(Ipv4Addr::from_be_bytes([b[0], b[1], b[2], b[3]]))
            }
            None => None,
        };
        if gateway.is_none() && nhm.flags & RTNH_F_ONLINK != 0 {
            ext.msg("ONLINK flag can not be set for nexthop without a gateway");
            return Err(KernelError::InvalidArgument);
        }
        NhConfig {
            id,
            family: AF_INET as u8,
            protocol: nhm.protocol,
            flags: nhm.flags,
            nlflags: h.flags,
            oif: Some(oif),
            gateway,
            blackhole: false,
            group: None,
            nl,
        }
    };

    let r = rtnl::lock();
    nexthop::nexthop_add(&r, sk.net(), &cfg)?;
    Ok(())
}

/// Validate `RTM_DELNEXTHOP` / single `RTM_GETNEXTHOP` header and `NHA_ID`.
fn nh_valid_get_del(p: &[u8], pol: &'static Policy, ext: &ExtAck) -> Result<u32, KernelError> {
    let nhm = nhmsg(p)?;
    if nhm.protocol != 0 || nhm.resvd != 0 || nhm.scope != 0 || nhm.flags != 0 {
        ext.msg("Invalid values in header");
        return Err(KernelError::InvalidArgument);
    }
    let a = Attrs::checked(&p[NHMSG_LEN..], pol, STRICT, ext)?;
    let id = match a.u32(NHA_ID)? {
        Some(id) if id != 0 => id,
        _ => {
            ext.msg("Invalid nexthop id");
            return Err(KernelError::InvalidArgument);
        }
    };
    Ok(id)
}

/// `RTM_DELNEXTHOP` (Linux `rtm_del_nexthop`).
pub(super) fn delnexthop(
    sk: &NlSock,
    _h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let id = nh_valid_get_del(p, &policy::NH_DEL, ext)?;
    let r = rtnl::lock();
    nexthop::nexthop_del(&r, sk.net(), id, nl)
}

/// Single `RTM_GETNEXTHOP` (Linux `rtm_get_nexthop`).
pub(super) fn getnexthop(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let id = nh_valid_get_del(p, &policy::NH_GET, ext)?;
    let nh = sk.net().nexthops.find(id).ok_or(KernelError::NotFound)?;
    let sz = nexthop_nlmsg_size(&nh);
    let mut v = nlmsg_new(sz)?;
    let mut nb = NlBuf::new(&mut v, sz);
    fill_nexthop(&mut nb, &nh, RTM_NEWNEXTHOP, 0, h.seq, sk.portid())?;
    reply(sk, v);
    Ok(())
}

/// Start an `RTM_GETNEXTHOP` dump (Linux `rtm_dump_nexthop`).
pub(super) fn dump_start(
    _sk: &NlSock,
    _h: &Hdr,
    family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    if p.len() < NHMSG_LEN {
        return DumpStart::new(
            NexthopCursor {
                filter: NhFilter {
                    family,
                    oif: 0,
                    groups_only: false,
                },
            },
            0,
        );
    }
    let ext = ExtAck::default();
    let parse = || -> Result<NhFilter, KernelError> {
        let nhm = nhmsg(p)?;
        if nhm.protocol != 0 || nhm.resvd != 0 || nhm.scope != 0 || nhm.flags != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let a = Attrs::checked(&p[NHMSG_LEN..], &policy::NH_DUMP, STRICT, &ext)?;
        if a.has(NHA_MASTER) {
            return Ok(NhFilter {
                family: 255,
                oif: 0,
                groups_only: false,
            });
        }
        Ok(NhFilter {
            family: nhm.family,
            oif: a.u32(NHA_OIF)?.unwrap_or(0),
            groups_only: a.has(NHA_GROUPS),
        })
    };
    match parse() {
        Ok(filter) => {
            let extra =
                if filter.oif != 0 || filter.groups_only || u16::from(filter.family) != AF_UNSPEC {
                    NLM_F_DUMP_FILTERED
                } else {
                    0
                };
            DumpStart::new(NexthopCursor { filter }, extra)
        }
        Err(e) => DumpStart::error(e, ext.get_msg()),
    }
}

/// Size of one `RTM_NEWNEXTHOP` / `RTM_DELNEXTHOP` message.
fn nexthop_nlmsg_size(nh: &Nexthop) -> usize {
    let base = msg_size(NHMSG_LEN) + attr_size(4) * 4;
    match nh.kind().as_ref() {
        NhKind::Single(_) => base,
        NhKind::Group(g) => base
            .saturating_add(attr_size(2))
            .saturating_add(attr_size(g.members.len().saturating_mul(NH_GRP_LEN))),
    }
}

/// Serialize one nexthop object into `nb` (Linux `nh_fill_node`).
fn fill_nexthop(
    nb: &mut NlBuf<'_>,
    nh: &Nexthop,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let kind = nh.kind();
    let (family, scope) = match kind.as_ref() {
        NhKind::Group(_) => (AF_UNSPEC as u8, 0),
        NhKind::Single(e) => (e.family, if e.blackhole { 0 } else { e.scope }),
    };
    let mut h = [0u8; NHMSG_LEN];
    h[0] = family;
    h[1] = scope;
    h[2] = nh.protocol();
    h[3] = 0;
    h[4..8].copy_from_slice(&nh.flags().to_ne_bytes());
    let m = nb.msg_put(ty, flags, seq, pid, &h)?;
    let res = (|| -> Result<(), KernelError> {
        nb.put_u32(NHA_ID, nh.id)?;
        match kind.as_ref() {
            NhKind::Group(g) => {
                nb.put_u16(NHA_GROUP_TYPE, NEXTHOP_GRP_TYPE_MPATH)?;
                let nest = nb.nest_start(NHA_GROUP)?;
                for mem in &g.members {
                    let w = mem.weight.saturating_sub(1);
                    let mut rec = [0u8; NH_GRP_LEN];
                    rec[0..4].copy_from_slice(&mem.nh.id.to_ne_bytes());
                    rec[4] = (w & 0xff) as u8;
                    rec[5] = ((w >> 8) & 0xff) as u8;
                    nb.put_raw(&rec)?;
                }
                nb.nest_end(nest)?;
                nb.put_u32(NHA_OP_FLAGS, NHA_OP_FLAG_RESP_GRP_RESVD_0)?;
            }
            NhKind::Single(e) => {
                if e.blackhole {
                    nb.put(NHA_BLACKHOLE, &[])?;
                } else {
                    if let Some(ref dev) = e.dev {
                        nb.put_u32(NHA_OIF, dev.ifindex())?;
                    }
                    if let Some(gw) = e.gateway {
                        nb.put(NHA_GATEWAY, &gw.to_be_bytes())?;
                    }
                }
            }
        }
        Ok(())
    })();
    match res {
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

/// Announce a nexthop change to `RTNLGRP_NEXTHOP` (Linux `nexthop_notify`).
pub fn notify_nexthop(net: &NetNamespace, nh: &Nexthop, ty: u16, nl: NlInfo) {
    let m = sized_msg(nexthop_nlmsg_size(nh), |nb| {
        fill_nexthop(nb, nh, ty, 0, nl.seq, nl.portid)
    });
    rtnl_announce(net, m, RTNLGRP_NEXTHOP, nl);
}
