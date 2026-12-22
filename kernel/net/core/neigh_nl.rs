//! Neighbour tables over NETLINK_ROUTE (Linux net/core/neighbour.c:
//! neigh_add, neigh_delete, neigh_get, neigh_dump_info,
//! __neigh_fill_info, pneigh_fill_info, __neigh_notify)
//!
//! RTM_NEWNEIGH / RTM_DELNEIGH / RTM_GETNEIGH for the ARP table and its
//! proxy entries (NTF_PROXY), the dumps' filters, and the RTNLGRP_NEIGH
//! notifications the table sends after dropping its locks (GFP_ATOMIC for
//! timer/softnet callers).

use alloc::sync::Arc;

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::neigh::{Key, NeighInfo, NeighTable, Neighbour, ntf, nud, upd};
use crate::net::core::pneigh::PneighEntry;
use crate::net::device::NetDevice;
use crate::net::inet::arp::arp_tbl;
use crate::net::inet6::ndisc::nd_tbl;
use crate::net::netlink::attr::{Attrs, NlBuf, align, attr_size, msg_size, nlmsg_new};
use crate::net::netlink::policy::{Attr, DEPRECATED_STRICT, Kind, LIBERAL, Policy, table, with};
use crate::net::netlink::{
    ExtAck, NETLINK_ROUTE, NLM_F_DUMP_FILTERED, NlSock, kernel_skb, notify as nl_notify,
};
use crate::net::uapi::{NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, RouteType};
use crate::util::error::KernelError;
use crate::util::kalloc::with_gfp;

pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_DELNEIGH: u16 = 29;
/// Multicast group (Linux RTNLGRP_NEIGH)
pub const RTNLGRP_NEIGH: u32 = 3;

use crate::net::uapi::{AF_INET, AF_INET6};

// NDA_*
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NDA_CACHEINFO: u16 = 3;
const NDA_PROBES: u16 = 4;
const NDA_IFINDEX: u16 = 8;
const NDA_MASTER: u16 = 9;
const NDA_PROTOCOL: u16 = 12;
const NDA_VLAN: u16 = 5;
const NDA_PORT: u16 = 6;
const NDA_VNI: u16 = 7;
const NDA_NH_ID: u16 = 13;
const NDA_FDB_EXT_ATTRS: u16 = 14;
const NDA_FLAGS_EXT: u16 = 15;
pub const NDA_MAX: u16 = 16;

// NTF_* (ndm_flags) and NTF_EXT_* (NDA_FLAGS_EXT, above bit 8)
pub const NTF_USE: u32 = 0x01;
pub const NTF_PROXY: u32 = 0x08;
const NTF_EXT_SHIFT: u32 = 8;
/// What ndm_flags holds
const NTF_OLD_MASK: u32 = 0xff;

/// NTF_EXT_MASK: managed, locked, externally validated
const NTF_EXT_MASK: u64 = 7;

/// Linux nda_policy
static NDA_POLICY: Policy = Policy {
    strict_from: NDA_NH_ID,
    attrs: &with::<{ NDA_MAX as usize + 1 }>(
        table(&[
            (NDA_DST, Kind::Binary(MAX_ADDR_LEN as u16)),
            (NDA_LLADDR, Kind::Binary(MAX_ADDR_LEN as u16)),
            // sizeof(struct nda_cacheinfo)
            (NDA_CACHEINFO, Kind::Unspec(16)),
            (NDA_PROBES, Kind::U32),
            (NDA_VLAN, Kind::U16),
            (NDA_PORT, Kind::U16),
            (NDA_VNI, Kind::U32),
            (NDA_IFINDEX, Kind::U32),
            (NDA_MASTER, Kind::U32),
            (NDA_PROTOCOL, Kind::U8),
            (NDA_NH_ID, Kind::U32),
            (NDA_FDB_EXT_ATTRS, Kind::Nested(None)),
        ]),
        &[(NDA_FLAGS_EXT, Attr::mask(Kind::U32, NTF_EXT_MASK))],
    ),
};

/// struct ndmsg
pub const NDMSG_LEN: usize = 12;
/// Longest hardware or protocol address (Linux MAX_ADDR_LEN)
const MAX_ADDR_LEN: usize = 32;
/// Ethernet address length (hk neighbours are on Ethernet-like links)
const ETH_ALEN: usize = 6;
/// The ARP / NDP table key length for `family`.
fn key_len_for(family: u8) -> usize {
    if family == AF_INET6 { 16 } else { 4 }
}

/// An RTM_*NEIGH message (Linux neigh_nlmsg_size: DST, LLADDR,
/// CACHEINFO, PROBES, FLAGS_EXT, PROTOCOL)
const NEIGH_NLMSG_SIZE: usize = msg_size(
    align(NDMSG_LEN)
        + 2 * attr_size(MAX_ADDR_LEN)
        + attr_size(16)
        + attr_size(4)
        + attr_size(4)
        + attr_size(1),
);

/// Neighbour table for `family` (Linux `neigh_find_table`).
fn tbl_for(family: u8) -> Result<&'static NeighTable, KernelError> {
    match family {
        AF_INET => Ok(arp_tbl()),
        AF_INET6 => Ok(nd_tbl()),
        _ => Err(KernelError::AddressFamilyNotSupported),
    }
}

/// struct ndmsg bytes
fn ndmsg_hdr(family: u8, ifindex: u32, state: u16, flags: u8, ty: u8) -> [u8; NDMSG_LEN] {
    let mut h = [0u8; NDMSG_LEN];
    h[0] = family;
    h[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    h[8..10].copy_from_slice(&state.to_ne_bytes());
    h[10] = flags;
    h[11] = ty;
    h
}

/// One neighbour as a message in `nb` (Linux __neigh_fill_info):
/// EMSGSIZE, nothing left behind, if it does not fit
pub fn fill_neigh(
    nb: &mut NlBuf<'_>,
    e: &NeighInfo,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let h = ndmsg_hdr(
        e.family,
        e.ifindex,
        u16::from(e.state),
        (e.flags & NTF_OLD_MASK) as u8,
        e.ty,
    );
    let m = nb.msg_put(ty, flags, seq, pid, &h)?;
    match neigh_attrs(nb, e) {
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

/// A neighbour's attributes (__neigh_fill_info's nla_puts)
fn neigh_attrs(nb: &mut NlBuf<'_>, e: &NeighInfo) -> Result<(), KernelError> {
    nb.put(NDA_DST, &e.key[..key_len_for(e.family)])?;
    if e.state & nud::VALID != 0 {
        nb.put(NDA_LLADDR, &e.ha)?;
    }
    // struct nda_cacheinfo: ages in clock_t
    let ck = |ms: u64| (crate::time::ms_to_clock_t(ms) as u32).to_ne_bytes();
    let mut ci = [0u8; 16];
    ci[0..4].copy_from_slice(&ck(e.confirmed));
    ci[4..8].copy_from_slice(&ck(e.used));
    ci[8..12].copy_from_slice(&ck(e.updated));
    nb.put_u32(NDA_PROBES, e.probes)?;
    nb.put(NDA_CACHEINFO, &ci)?;
    if e.protocol != 0 {
        nb.put(NDA_PROTOCOL, &[e.protocol])?;
    }
    let ext = e.flags >> NTF_EXT_SHIFT;
    if ext != 0 {
        nb.put_u32(NDA_FLAGS_EXT, ext)?;
    }
    Ok(())
}

/// One proxy entry as a message in `nb` (Linux pneigh_fill_info):
/// NTF_PROXY, NUD_NONE
pub fn fill_pneigh(
    nb: &mut NlBuf<'_>,
    family: u8,
    pn: &PneighEntry,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let f = pn.flags();
    let h = ndmsg_hdr(
        family,
        pn.ifindex(),
        0,
        (f & NTF_OLD_MASK) as u8 | NTF_PROXY as u8,
        RouteType::Unicast as u8,
    );
    let m = nb.msg_put(ty, flags, seq, pid, &h)?;
    let r = (|| {
        nb.put(NDA_DST, &pn.key[..key_len_for(family)])?;
        if pn.protocol() != 0 {
            nb.put(NDA_PROTOCOL, &[pn.protocol()])?;
        }
        let ext = f >> NTF_EXT_SHIFT;
        if ext != 0 {
            nb.put_u32(NDA_FLAGS_EXT, ext)?;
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

/// Announce `e` to RTNLGRP_NEIGH (Linux __neigh_notify), with the port id
/// of the request that caused it (0: none). Callers hold no neighbour locks,
/// but may run in timer or softnet contexts, so allocation uses GFP_ATOMIC;
/// without memory the group's listeners get ENOBUFS (rtnl_set_sk_err).
pub fn notify(net: &NetNamespace, e: &NeighInfo, ty: u16, pid: u32) {
    let built = with_gfp(Gfp::ATOMIC, || {
        let mut v = nlmsg_new(NEIGH_NLMSG_SIZE)?;
        fill_neigh(&mut NlBuf::new(&mut v, NEIGH_NLMSG_SIZE), e, ty, 0, 0, pid)?;
        Ok::<_, KernelError>(v)
    });
    match built {
        Ok(v) => {
            let skb = kernel_skb(v, RTNLGRP_NEIGH);
            nl_notify(net, NETLINK_ROUTE, skb, 0, false, Gfp::ATOMIC);
        }
        Err(_) => crate::net::netlink::set_err(
            net,
            NETLINK_ROUTE,
            RTNLGRP_NEIGH,
            KernelError::NoBufferSpace,
        ),
    }
}

/// struct ndmsg fields and the request's attributes
struct NdReq<'a> {
    family: u8,
    ifindex: u32,
    state: u16,
    flags: u8,
    pad: bool,
    ty: u8,
    attrs: Attrs<'a>,
}

/// `level`: how strictly the attributes are checked
fn ndmsg<'a>(p: &'a [u8], level: u8, ext: &'a ExtAck) -> Result<NdReq<'a>, KernelError> {
    let b = p.get(NDMSG_LEN..).ok_or(KernelError::InvalidArgument)?;
    Ok(nd_req(p, Attrs::checked(b, &NDA_POLICY, level, ext)?))
}

/// The header `p` starts with, whole, and its attributes
fn nd_req<'a>(p: &'a [u8], attrs: Attrs<'a>) -> NdReq<'a> {
    NdReq {
        family: p[0],
        ifindex: u32::from_ne_bytes([p[4], p[5], p[6], p[7]]),
        state: u16::from_ne_bytes([p[8], p[9]]),
        flags: p[10],
        pad: p[1..4].iter().any(|&b| b != 0),
        ty: p[11],
        attrs,
    }
}

/// The key of NDA_DST `dst`, after the family check (Linux
/// neigh_find_table: ARP and NDP)
fn key_of(family: u8, dst: &[u8], ext: &ExtAck, msg: &'static str) -> Result<Key, KernelError> {
    let _ = tbl_for(family)?;
    let klen = key_len_for(family);
    if dst.len() < klen {
        ext.msg(msg);
        return Err(KernelError::InvalidArgument);
    }
    let mut k = [0u8; 16];
    k[..klen].copy_from_slice(&dst[..klen]);
    Ok(k)
}

/// The Ethernet address at the start of NDA_LLADDR `l`, if long enough
fn lladdr_of(l: &[u8]) -> Option<[u8; ETH_ALEN]> {
    l.get(..ETH_ALEN)?.try_into().ok()
}

/// The device of ifindex `i` (None for 0); ENODEV if unknown
fn nd_dev(net: &NetNamespace, i: u32) -> Result<Option<Arc<NetDevice>>, KernelError> {
    match i {
        0 => Ok(None),
        i => net
            .dev_get_by_index(i)
            .map(Some)
            .ok_or(KernelError::NoDevice),
    }
}

/// NTF_EXT_VALIDATED, if among `f`, finds a valid state: the one asked
/// for, or the one USE and MANAGED leave the entry in, `left`
fn can_validate(f: u32, asked: u8, left: u8) -> bool {
    let state = if f & (NTF_USE | ntf::MANAGED) != 0 {
        left
    } else {
        asked
    };
    f & ntf::EXT_VALIDATED == 0 || state & nud::VALID != 0
}

/// RTM_NEWNEIGH (Linux neigh_add; RTNL held by the caller)
pub fn newneigh(sk: &NlSock, nlflags: u16, p: &[u8], ext: &ExtAck) -> Result<(), KernelError> {
    let r = ndmsg(p, LIBERAL, ext)?;
    let a = &r.attrs;
    let dst = a.max(NDA_DST, MAX_ADDR_LEN)?;
    let lladdr = a.max(NDA_LLADDR, MAX_ADDR_LEN)?;
    let protocol = a.u8(NDA_PROTOCOL)?.unwrap_or(0);
    let flags_ext = a.u32(NDA_FLAGS_EXT)?;
    let Some(dst) = dst else {
        ext.msg("Network address not specified");
        return Err(KernelError::InvalidArgument);
    };
    let ndm_flags = u32::from(r.flags) | (flags_ext.unwrap_or(0) << NTF_EXT_SHIFT);
    let net = sk.net();
    let dev = nd_dev(net, r.ifindex)?;
    if dev.is_some() && lladdr.is_some_and(|l| l.len() < ETH_ALEN) {
        ext.msg("Invalid link address");
        return Err(KernelError::InvalidArgument);
    }
    let key = key_of(r.family, dst, ext, "Invalid network address")?;
    let tbl = tbl_for(r.family)?;
    // ndm_state is a u16 on the wire holding a u8 NUD_* state bitmask.
    let state = r.state as u8;
    if ndm_flags & NTF_PROXY != 0 {
        if ndm_flags & (ntf::MANAGED | ntf::EXT_VALIDATED) != 0 {
            ext.msg("Invalid NTF_* flag combination");
            return Err(KernelError::InvalidArgument);
        }
        let perm = state & nud::PERMANENT != 0;
        return tbl
            .phash
            .create(net, &key, dev.as_ref(), ndm_flags, protocol, perm);
    }
    let Some(dev) = dev else {
        ext.msg("Device not specified");
        return Err(KernelError::InvalidArgument);
    };
    // Its length was checked against the device above; read only now,
    // never for a proxy entry (Linux neigh_add)
    let ll = match lladdr {
        None => None,
        Some(l) => Some(lladdr_of(l).ok_or(KernelError::InvalidArgument)?),
    };
    let mut flags = upd::ADMIN | upd::OVERRIDE | upd::OVERRIDE_ISROUTER;
    let n = match tbl.lookup(&dev, &key) {
        None if nlflags & NLM_F_CREATE == 0 => return Err(KernelError::NotFound),
        None => {
            let perm = state & nud::PERMANENT != 0;
            if perm && ndm_flags & ntf::MANAGED != 0 {
                ext.msg("Invalid NTF_* flag for permanent entry");
                return Err(KernelError::InvalidArgument);
            }
            // USE and MANAGED would leave it without a valid state
            if !can_validate(ndm_flags, state, nud::NONE) {
                ext.msg("Cannot create externally validated neighbor with an invalid state");
                return Err(KernelError::InvalidArgument);
            }
            let keep = ndm_flags & (ntf::NO_GC | ntf::MANAGED);
            tbl.create_with(&dev, &key, keep, perm || keep & ntf::NO_GC != 0)?
        }
        Some(_) if nlflags & NLM_F_EXCL != 0 => return Err(KernelError::AlreadyExists),
        Some(n) => {
            if !can_validate(ndm_flags, state, n.state() & !nud::PERMANENT) {
                ext.msg("Cannot mark neighbor as externally validated with an invalid state");
                return Err(KernelError::InvalidArgument);
            }
            if nlflags & NLM_F_REPLACE == 0 {
                flags &= !(upd::OVERRIDE | upd::OVERRIDE_ISROUTER);
            }
            n
        }
    };
    if protocol != 0 {
        n.set_protocol(protocol);
    }
    for (n, u) in [
        (ntf::EXT_LEARNED, upd::EXT_LEARNED),
        (ntf::ROUTER, upd::ISROUTER),
        (ntf::MANAGED, upd::MANAGED),
        (NTF_USE, upd::USE),
        (ntf::EXT_VALIDATED, upd::EXT_VALIDATED),
    ] {
        if ndm_flags & n != 0 {
            flags |= u;
        }
    }
    let r = tbl.update(&n, ll, state, flags, sk.portid());
    if let Err(e) = r {
        ext.msg(match e {
            KernelError::InvalidArgument => "No link layer address given",
            _ => "Neighbor entry is now dead",
        });
        // A non-administrative refusal cannot happen here (ADMIN)
        return Err(e);
    }
    if ndm_flags & (NTF_USE | ntf::MANAGED) != 0 {
        tbl.event_send(&n);
    }
    Ok(())
}

/// RTM_DELNEIGH (Linux neigh_delete; RTNL held by the caller): ENOENT
/// if absent; the entry fails, then leaves the table unless someone
/// still uses it (then GC frees it later)
pub fn delneigh(sk: &NlSock, p: &[u8], ext: &ExtAck) -> Result<(), KernelError> {
    let b = p.get(NDMSG_LEN..).ok_or(KernelError::InvalidArgument)?;
    // The address alone is looked for, no policy (Linux
    // nlmsg_find_attr)
    let r = nd_req(p, Attrs::parse_lenient(b, NDA_DST));
    let Some(dst) = r.attrs.get(NDA_DST) else {
        ext.msg("Network address not specified");
        return Err(KernelError::InvalidArgument);
    };
    let net = sk.net();
    let dev = nd_dev(net, r.ifindex)?;
    let key = key_of(r.family, dst, ext, "Invalid network address")?;
    let tbl = tbl_for(r.family)?;
    if u32::from(r.flags) & NTF_PROXY != 0 {
        return tbl.phash.delete(net, &key, dev.as_deref());
    }
    let dev = dev.ok_or(KernelError::InvalidArgument)?;
    let n = tbl.lookup(&dev, &key).ok_or(KernelError::NotFound)?;
    let r = tbl.update(
        &n,
        None,
        nud::FAILED,
        upd::ADMIN | upd::OVERRIDE,
        sk.portid(),
    );
    if r.is_err() {
        ext.msg("Neighbor entry is now dead");
    }
    tbl.remove_one(&n);
    r
}

/// Linux neigh_valid_get_req: a clean header, NDA_DST and nothing else
fn valid_get_req(r: &NdReq<'_>, ext: &ExtAck) -> Result<(), KernelError> {
    use KernelError::InvalidArgument as E;
    if r.pad || r.state != 0 || r.ty != 0 {
        ext.msg("Invalid values in header for neighbor get request");
        return Err(E);
    }
    if u32::from(r.flags) & !NTF_PROXY != 0 {
        ext.msg("Invalid flags in header for neighbor get request");
        return Err(E);
    }
    if u32::from(r.flags) & NTF_PROXY == 0 && r.ifindex == 0 {
        ext.msg("No device specified");
        return Err(E);
    }
    // Linux NL_SET_ERR_ATTR_MISS (no message)
    if !r.attrs.has(NDA_DST) {
        return Err(E);
    }
    if (1..=NDA_MAX).any(|t| t != NDA_DST && r.attrs.has(t)) {
        ext.msg("Unsupported attribute in neighbor get request");
        return Err(E);
    }
    Ok(())
}

/// RTM_GETNEIGH for one entry (Linux neigh_get): the reply, allocated
/// first
pub fn getneigh(
    sk: &NlSock,
    seq: u32,
    p: &[u8],
    ext: &ExtAck,
) -> Result<alloc::vec::Vec<u8>, KernelError> {
    if p.len() < NDMSG_LEN {
        ext.msg("Invalid header for neighbor get request");
        return Err(KernelError::InvalidArgument);
    }
    let r = ndmsg(p, DEPRECATED_STRICT, ext)?;
    valid_get_req(&r, ext)?;
    let mut v = nlmsg_new(NEIGH_NLMSG_SIZE)?;
    let tbl = match tbl_for(r.family) {
        Ok(t) => t,
        Err(e) => {
            ext.msg("Unsupported family in header for neighbor get request");
            return Err(e);
        }
    };
    let dst = r.attrs.get(NDA_DST).unwrap_or_default();
    if dst.len() != key_len_for(r.family) {
        ext.msg("Invalid network address in neighbor get request");
        return Err(KernelError::InvalidArgument);
    }
    let key = key_of(r.family, dst, ext, "")?;
    let net = sk.net();
    let dev = nd_dev(net, r.ifindex).inspect_err(|_| ext.msg("Unknown device ifindex"))?;
    // Under RCU from the lookup to the fill (Linux neigh_get)
    let mut nb = NlBuf::new(&mut v, NEIGH_NLMSG_SIZE);
    let pid = sk.portid();
    if u32::from(r.flags) & NTF_PROXY != 0 {
        let g = crate::sync::rcu::read_lock();
        let Some(pn) = tbl.phash.get(&g, net, &key, dev.as_deref()) else {
            ext.msg("Proxy neighbour entry not found");
            return Err(KernelError::NotFound);
        };
        fill_pneigh(&mut nb, r.family, pn, RTM_NEWNEIGH, 0, seq, pid)?;
    } else {
        // valid_get_req required a device
        let dev = dev.ok_or(KernelError::InvalidArgument)?;
        let Some(e) = tbl.info(&dev, &key) else {
            ext.msg("Neighbour entry not found");
            return Err(KernelError::NotFound);
        };
        fill_neigh(&mut nb, &e, RTM_NEWNEIGH, 0, seq, pid)?;
    }
    Ok(v)
}

/// What a neighbour dump lists (Linux struct neigh_dump_filter and the
/// proxy choice)
#[derive(Clone, Copy)]
pub struct NeighFilter {
    /// Proxy entries instead of neighbours (ndm_flags == NTF_PROXY)
    pub proxy: bool,
    /// NDA_IFINDEX (0: any)
    dev_idx: u32,
    /// NDA_MASTER (0: any; u32::MAX, Linux -1: devices without a master)
    master_idx: u32,
}

impl NeighFilter {
    /// The dump's NLM_F_DUMP_FILTERED
    pub fn nlflags(&self) -> u16 {
        if self.dev_idx != 0 || self.master_idx != 0 {
            NLM_F_DUMP_FILTERED
        } else {
            0
        }
    }

    /// Linux neigh_ifindex_filtered + neigh_master_filtered: hk devices
    /// have no master
    pub fn filtered(&self, dev: Option<&NetDevice>) -> bool {
        if self.dev_idx != 0 && dev.is_none_or(|d| d.ifindex() != self.dev_idx) {
            return true;
        }
        self.master_idx != 0 && self.master_idx != u32::MAX
    }
}

/// A neighbour dump request (Linux neigh_dump_info's proxy test and
/// neigh_valid_dump_req): the filter, or the error (and message) that
/// ends it, only when strict
pub fn dump_req(p: &[u8], strict: bool, ext: &ExtAck) -> Result<NeighFilter, KernelError> {
    use KernelError::InvalidArgument as E;
    let proxy = p.len() >= NDMSG_LEN && u32::from(p[10]) == NTF_PROXY;
    let mut f = NeighFilter {
        proxy,
        dev_idx: 0,
        master_idx: 0,
    };
    if strict {
        let Some(b) = p.get(NDMSG_LEN..) else {
            ext.msg("Invalid header for neighbor dump request");
            return Err(E);
        };
        let r = nd_req(p, Attrs::parse_lenient(b, 0));
        if r.pad || r.ifindex != 0 || r.state != 0 || r.ty != 0 {
            ext.msg("Invalid values in header for neighbor dump request");
            return Err(E);
        }
        if u32::from(r.flags) & !NTF_PROXY != 0 {
            ext.msg("Invalid flags in header for neighbor dump request");
            return Err(E);
        }
    }
    let level = if strict { DEPRECATED_STRICT } else { LIBERAL };
    let b = p.get(NDMSG_LEN..).unwrap_or_default();
    let a = match Attrs::checked(b, &NDA_POLICY, level, ext) {
        Ok(a) => a,
        // Linux: a parse error ends only a strict dump
        Err(e) => return if strict { Err(e) } else { Ok(f) },
    };
    for t in 1..=NDA_MAX {
        match t {
            _ if !a.has(t) => {}
            NDA_IFINDEX => f.dev_idx = a.u32(t).unwrap_or(None).unwrap_or(0),
            NDA_MASTER => f.master_idx = a.u32(t).unwrap_or(None).unwrap_or(0),
            _ if strict => {
                ext.msg("Unsupported attribute in neighbor dump request");
                return Err(E);
            }
            _ => {}
        }
    }
    Ok(f)
}

/// `net`'s IPv4 ARP neighbours a dump with `f` lists, under `g`.
pub fn dump_neighs<'a>(
    g: &'a crate::sync::rcu::RcuReadGuard,
    net: &'a NetNamespace,
    f: NeighFilter,
) -> impl Iterator<Item = (u32, &'a Neighbour)> + 'a {
    arp_tbl()
        .iter_buckets(g)
        .filter(move |(_, n)| n.dev.net_is(net) && !f.filtered(Some(&n.dev)))
}

/// `net`'s IPv6 NDP neighbours a dump with `f` lists, under `g`.
pub fn dump_neighs6<'a>(
    g: &'a crate::sync::rcu::RcuReadGuard,
    net: &'a NetNamespace,
    f: NeighFilter,
) -> impl Iterator<Item = (u32, &'a Neighbour)> + 'a {
    nd_tbl()
        .iter_buckets(g)
        .filter(move |(_, n)| n.dev.net_is(net) && !f.filtered(Some(&n.dev)))
}

/// `net`'s IPv4 proxy entries a dump with `f` lists, under `g`.
pub fn dump_pneighs<'a>(
    g: &'a crate::sync::rcu::RcuReadGuard,
    net: &'a NetNamespace,
    f: NeighFilter,
) -> impl Iterator<Item = (u32, &'a PneighEntry)> + 'a {
    arp_tbl()
        .phash
        .iter(g, net)
        .filter(move |(_, n)| !f.filtered(n.dev.as_deref()))
}

/// `net`'s IPv6 proxy entries a dump with `f` lists, under `g`.
pub fn dump_pneighs6<'a>(
    g: &'a crate::sync::rcu::RcuReadGuard,
    net: &'a NetNamespace,
    f: NeighFilter,
) -> impl Iterator<Item = (u32, &'a PneighEntry)> + 'a {
    nd_tbl()
        .phash
        .iter(g, net)
        .filter(move |(_, n)| !f.filtered(n.dev.as_deref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lladdr_short() {
        assert_eq!(lladdr_of(&[1]), None);
        assert_eq!(lladdr_of(&[1, 2, 3, 4, 5]), None);
        assert_eq!(lladdr_of(&[1, 2, 3, 4, 5, 6, 7]), Some([1, 2, 3, 4, 5, 6]));
    }
}
