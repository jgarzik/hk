//! `RTM_{NEW,DEL,GET,SET}LINK` handlers, link dump cursor, and link
//! serialization/notification (Linux `net/core/rtnetlink.c`).

use crate::util::string::until_nul;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::policy;
use super::{
    DumpCtx, DumpCursor, DumpStart, RTM_DELLINK, RTM_NEWLINK, RTNLGRP_LINK, reply, rtnl_notify,
};
use crate::net::NetNamespace;
use crate::net::NetRef;
use crate::net::core::device::{NetDevice, addr_assign};
use crate::net::core::rtnl::{self, RtnlGuard};
use crate::net::netlink::attr::{
    Attrs, Hdr, NLA_F_NESTED, NLA_HDRLEN, NlBuf, align, attr_size, header, msg_size, nlmsg_new,
};
use crate::net::netlink::policy::{DEPRECATED_STRICT, LIBERAL};
use crate::net::netlink::{ExtAck, NLM_F_DUMP_FILTERED, NlInfo, NlSock, sflags};
use crate::net::uapi::{AF_UNSPEC, IFNAMSIZ, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE};
use crate::util::error::KernelError;

// IFLA_*
pub(super) const IFLA_ADDRESS: u16 = 1;
pub(super) const IFLA_BROADCAST: u16 = 2;
pub(super) const IFLA_IFNAME: u16 = 3;
pub(super) const IFLA_MTU: u16 = 4;
pub(super) const IFLA_LINK: u16 = 5;
const IFLA_QDISC: u16 = 6;
const IFLA_STATS: u16 = 7;
pub(super) const IFLA_MASTER: u16 = 10;
pub(super) const IFLA_TXQLEN: u16 = 13;
pub(super) const IFLA_MAP: u16 = 14;
pub(super) const IFLA_OPERSTATE: u16 = 16;
pub(super) const IFLA_LINKMODE: u16 = 17;
pub(super) const IFLA_LINKINFO: u16 = 18;
pub(super) const IFLA_NET_NS_PID: u16 = 19;
pub(super) const IFLA_IFALIAS: u16 = 20;
pub(super) const IFLA_VFINFO_LIST: u16 = 22;
const IFLA_STATS64: u16 = 23;
pub(super) const IFLA_VF_PORTS: u16 = 24;
pub(super) const IFLA_PORT_SELF: u16 = 25;
pub(super) const IFLA_AF_SPEC: u16 = 26;
pub(super) const IFLA_GROUP: u16 = 27;
pub(super) const IFLA_NET_NS_FD: u16 = 28;
pub(super) const IFLA_EXT_MASK: u16 = 29;
pub(super) const IFLA_PROMISCUITY: u16 = 30;
pub(super) const IFLA_NUM_TX_QUEUES: u16 = 31;
pub(super) const IFLA_NUM_RX_QUEUES: u16 = 32;
pub(super) const IFLA_CARRIER: u16 = 33;
pub(super) const IFLA_CARRIER_CHANGES: u16 = 35;
pub(super) const IFLA_LINK_NETNSID: u16 = 37;
pub(super) const IFLA_PROTO_DOWN: u16 = 39;
pub(super) const IFLA_GSO_MAX_SEGS: u16 = 40;
pub(super) const IFLA_GSO_MAX_SIZE: u16 = 41;
pub(super) const IFLA_XDP: u16 = 43;
pub(super) const IFLA_TARGET_NETNSID: u16 = 46;
pub(super) const IFLA_MIN_MTU: u16 = 50;
pub(super) const IFLA_MAX_MTU: u16 = 51;
pub(super) const IFLA_ALT_IFNAME: u16 = 53;
pub(super) const IFLA_PERM_ADDRESS: u16 = 54;
pub(super) const IFLA_PROTO_DOWN_REASON: u16 = 55;
pub(super) const IFLA_GRO_MAX_SIZE: u16 = 58;
pub(super) const IFLA_TSO_MAX_SIZE: u16 = 59;
pub(super) const IFLA_TSO_MAX_SEGS: u16 = 60;
pub(super) const IFLA_ALLMULTI: u16 = 61;
pub(super) const IFLA_GSO_IPV4_MAX_SIZE: u16 = 63;
pub(super) const IFLA_GRO_IPV4_MAX_SIZE: u16 = 64;
pub(super) const IFLA_NETNS_IMMUTABLE: u16 = 67;
pub(super) const IFLA_HEADROOM: u16 = 68;
pub(super) const IFLA_TAILROOM: u16 = 69;
pub(super) const IFLA_MAX: u16 = 70;

// IFLA_INFO_* (nested in IFLA_LINKINFO)
pub(super) const IFLA_INFO_KIND: u16 = 1;
pub(super) const IFLA_INFO_DATA: u16 = 2;
pub(super) const IFLA_INFO_SLAVE_DATA: u16 = 5;
pub(super) const IFLA_INFO_MAX: u16 = 5;

// VETH_INFO_* (nested in IFLA_INFO_DATA for kind "veth")
pub(super) const VETH_INFO_PEER: u16 = 1;
pub(super) const VETH_INFO_MAX: u16 = 1;

// IFLA_VF_INFO (nested in IFLA_VFINFO_LIST)
const IFLA_VF_INFO: u16 = 1;

// IFLA_XDP_* (nested in IFLA_XDP) and XDP_FLAGS_*
pub(super) const IFLA_XDP_FD: u16 = 1;
pub(super) const IFLA_XDP_ATTACHED: u16 = 2;
pub(super) const IFLA_XDP_FLAGS: u16 = 3;
pub(super) const IFLA_XDP_PROG_ID: u16 = 4;
pub(super) const IFLA_XDP_EXPECTED_FD: u16 = 8;
pub(super) const IFLA_XDP_MAX: u16 = 8;
const XDP_FLAGS_MODES: u32 = 0xe;
const XDP_FLAGS_REPLACE: u32 = 0x10;
const XDP_FLAGS_MASK: u32 = 0x1f;

/// Linux `IFALIASZ`, `ETH_ALEN`, `sizeof(struct ifinfomsg)`
pub(super) const IFALIASZ: usize = 256;
const ETH_ALEN: usize = 6;
pub(super) const IFINFOMSG_LEN: usize = 16;

/// What a link dump lists (Linux `link_dump_filtered`)
#[derive(Clone, Default)]
struct LinkFilter {
    /// IFLA_MASTER: an ifindex (0: any; u32::MAX, Linux -1: no master)
    master: u32,
    /// IFLA_INFO_KIND
    kind: Option<alloc::string::String>,
}

/// Built-in link kinds (`dummy`, `veth`).
const LINK_KINDS: [&str; 2] = ["dummy", "veth"];

/// Dynamic `rtnl_link_ops` registered by loadable `.ko` modules (`bridge`,
/// `vxlan`, `wireguard`, etc.).
#[derive(Clone)]
pub struct DynLinkOps {
    pub kind: alloc::string::String,
    pub ops: hk_abi::drv::HkRtnlLinkOps,
}

// SAFETY: module link ops pointers stay valid until `unregister_link_ops`.
unsafe impl Send for DynLinkOps {}
// SAFETY: callbacks synchronize internally under RTNL.
unsafe impl Sync for DynLinkOps {}

static RTNL_LINK_OPS: crate::sync::RwSem<Vec<DynLinkOps>> = crate::sync::RwSem::new(Vec::new());

/// Register dynamic RTNL link operations for `kind` (e.g. `"bridge"`, `"vxlan"`, `"wireguard"`).
pub fn register_link_ops(
    kind: alloc::string::String,
    ops: hk_abi::drv::HkRtnlLinkOps,
) -> Result<(), KernelError> {
    if LINK_KINDS.contains(&kind.as_str()) {
        return Err(KernelError::AlreadyExists);
    }
    let mut tbl = RTNL_LINK_OPS.write();
    if tbl.iter().any(|e| e.kind == kind) {
        return Err(KernelError::AlreadyExists);
    }
    tbl.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
    tbl.push(DynLinkOps { kind, ops });
    Ok(())
}

/// Unregister dynamic RTNL link operations for `kind`.
pub fn unregister_link_ops(kind: &str) {
    let mut tbl = RTNL_LINK_OPS.write();
    if let Some(pos) = tbl.iter().position(|e| e.kind == kind) {
        tbl.remove(pos);
    }
}

fn find_link_ops(kind: &str) -> Option<DynLinkOps> {
    RTNL_LINK_OPS
        .read()
        .iter()
        .find(|e| e.kind == kind)
        .cloned()
}

fn is_known_kind(kind: &str) -> bool {
    LINK_KINDS.contains(&kind) || RTNL_LINK_OPS.read().iter().any(|e| e.kind == kind)
}

impl LinkFilter {
    fn matches(&self, d: &NetDevice) -> bool {
        let m_ok = match self.master {
            0 => true,
            u32::MAX => d.master_ifindex() == 0,
            m => d.master_ifindex() == m,
        };
        let k_ok = match self.kind.as_deref() {
            None => true,
            Some(k) => d.link_kind() == Some(k),
        };
        m_ok && k_ok
    }

    /// IFLA_LINKINFO `b`'s kind; one nobody knows does not filter
    /// (Linux `linkinfo_to_kind_ops`)
    fn set_kind(&mut self, b: &[u8]) {
        let Ok(li) = Attrs::parse(b, IFLA_INFO_MAX) else {
            return;
        };
        if let Some(name) = li.str(IFLA_INFO_KIND, 32).unwrap_or(None)
            && is_known_kind(name)
        {
            self.kind = Some(alloc::string::String::from(name));
        }
    }
}

struct LinkCursor {
    filter: LinkFilter,
}

impl DumpCursor for LinkCursor {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        let net = sk.net();
        let (f, seq, pid) = (ctx.flags, ctx.seq, ctx.pid);
        // Linux rtnl_dump_ifinfo: each part filled under RTNL
        let _r = rtnl::lock();
        ctx.base_seq = net.dev_base_seq();
        let devs = net.devices();
        let devs = devs.iter().filter(|d| self.filter.matches(d));
        let devs = devs.map(|d| ([d.ifindex(), 0, 0, 0], d));
        ctx.take(nb, devs, |nb, d| {
            fill_link(nb, d, RTM_NEWLINK, f, seq, pid, 0)
        })
    }
}

/// Strict link dump header (Linux `rtnl_valid_dump_ifinfo_req`)
fn link_hdr_check(p: &[u8]) -> Result<(), &'static str> {
    let h = p
        .get(..IFINFOMSG_LEN)
        .ok_or("Invalid header for link dump")?;
    // __ifi_pad, ifi_type, ifi_flags, ifi_change
    if h[1..4].iter().chain(&h[8..16]).any(|&b| b != 0) {
        return Err("Invalid values in header for link dump request");
    }
    if h[4..8].iter().any(|&b| b != 0) {
        return Err("Filter by device index not supported for link dumps");
    }
    Ok(())
}

/// Start an `RTM_GETLINK` dump (Linux `rtnl_dump_ifinfo`).
pub(super) fn dump_start(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    use KernelError::InvalidArgument as E;
    let strict = sk.has_flag(sflags::STRICT_CHK);
    if strict && let Err(m) = link_hdr_check(p) {
        return DumpStart::bad(E, m);
    }
    let hdr = if p.len() < IFINFOMSG_LEN {
        align(1)
    } else {
        IFINFOMSG_LEN
    };
    let mut lf = LinkFilter::default();
    let ext = ExtAck::default();
    let level = if strict { DEPRECATED_STRICT } else { LIBERAL };
    let b = p.get(hdr..).unwrap_or_default();
    let a = match Attrs::checked(b, &policy::LINK, level, &ext) {
        Ok(a) => a,
        Err(e) if strict => return DumpStart::error(e, ext.get_msg()),
        Err(_) => return DumpStart::new(LinkCursor { filter: lf }, 0),
    };
    for t in 1..=IFLA_MAX {
        let Some(b) = a.get(t) else { continue };
        match t {
            // No namespace ids (Linux rtnl_get_net_ns_capable failing)
            IFLA_TARGET_NETNSID => return DumpStart::bad(E, "Invalid target network namespace id"),
            IFLA_EXT_MASK => {}
            IFLA_MASTER => lf.master = a.u32(t).unwrap_or(None).unwrap_or(0),
            IFLA_LINKINFO => lf.set_kind(b),
            _ if strict => return DumpStart::bad(E, "Unsupported attribute in link dump request"),
            _ => {}
        }
    }
    let extra = if lf.master != 0 || lf.kind.is_some() {
        NLM_F_DUMP_FILTERED
    } else {
        0
    };
    DumpStart::new(LinkCursor { filter: lf }, extra)
}

/// `struct ifinfomsg` fields
struct IfInfo {
    index: u32,
    flags: u32,
    change: u32,
}

fn ifinfo(p: &[u8]) -> Result<IfInfo, KernelError> {
    if p.len() < IFINFOMSG_LEN {
        return Err(KernelError::InvalidArgument);
    }
    let h: [u8; IFINFOMSG_LEN] = header(p);
    let w = |o: usize| u32::from_ne_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
    Ok(IfInfo {
        index: w(4),
        flags: w(8),
        change: w(12),
    })
}

/// Device named by `ifi_index` or `IFLA_IFNAME`/`IFLA_ALT_IFNAME`
fn link_dev(
    net: &NetNamespace,
    ifm: &IfInfo,
    a: &Attrs<'_>,
) -> Result<Option<Arc<NetDevice>>, KernelError> {
    if ifm.index.cast_signed() > 0 {
        return Ok(net.dev_get_by_index(ifm.index));
    }
    let name = match a.str(IFLA_IFNAME, IFNAMSIZ)? {
        Some(n) => Some(n),
        None => a.str(IFLA_ALT_IFNAME, 128)?,
    };
    match name {
        Some(n) => Ok(net.get_device(n)),
        None => Err(KernelError::InvalidArgument),
    }
}

/// The attributes of a single `RTM_GETLINK` (Linux `rtnl_valid_getlink_req`)
fn getlink_attrs<'a>(p: &'a [u8], strict: bool, ext: &'a ExtAck) -> Result<Attrs<'a>, KernelError> {
    use KernelError::InvalidArgument as E;
    let b = &p[IFINFOMSG_LEN..];
    if !strict {
        return Attrs::checked(b, &policy::LINK, LIBERAL, ext);
    }
    // __ifi_pad, ifi_type, ifi_flags, ifi_change
    if p[1..4].iter().chain(&p[8..16]).any(|&b| b != 0) {
        ext.msg("Invalid values in header for get link request");
        return Err(E);
    }
    let a = Attrs::checked(b, &policy::LINK, DEPRECATED_STRICT, ext)?;
    let known = [
        IFLA_IFNAME,
        IFLA_ALT_IFNAME,
        IFLA_EXT_MASK,
        IFLA_TARGET_NETNSID,
    ];
    if (1..=IFLA_MAX).any(|t| a.has(t) && !known.contains(&t)) {
        ext.msg("Unsupported attribute in get link request");
        return Err(E);
    }
    Ok(a)
}

/// `RTM_GETLINK` for one device (Linux `rtnl_getlink`): looked up, filled
/// and queued in one RTNL hold, so that the reply cannot come after the
/// notification of a later change and leave a listener with the older
/// state.
pub(super) fn getlink(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let ifm = ifinfo(p).inspect_err(|_| ext.msg("Invalid header for get link"))?;
    let a = getlink_attrs(p, sk.has_flag(sflags::STRICT_CHK), ext)?;
    if a.has(IFLA_TARGET_NETNSID) {
        // No namespace ids (Linux rtnl_get_net_ns_capable failing)
        return Err(KernelError::InvalidArgument);
    }
    let r = rtnl::lock();
    let dev = link_dev(sk.net(), &ifm, &a)?.ok_or(KernelError::NoDevice)?;
    // A carrier reported is one that frames are sent on
    crate::net::core::link_watch::sync_dev(&r, &dev);
    reply(
        sk,
        build_link_msg(&dev, RTM_NEWLINK, h.seq, sk.portid(), 0)?,
    );
    Ok(())
}

/// At most one of the attributes naming a namespace (Linux
/// `rtnl_ensure_unique_netns`)
fn ensure_unique_netns(a: &Attrs<'_>, ext: &ExtAck) -> Result<(), KernelError> {
    let n = [IFLA_NET_NS_PID, IFLA_NET_NS_FD, IFLA_TARGET_NETNSID]
        .iter()
        .filter(|&&t| a.has(t))
        .count();
    if n > 1 {
        ext.msg("multiple netns identifying attributes specified");
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// The namespace a link request names, None for the socket's own
/// (Linux `rtnl_link_get_net_capable`).
fn link_get_net(a: &Attrs<'_>) -> Result<Option<NetRef>, KernelError> {
    if let Some(pid) = a.u32(IFLA_NET_NS_PID)? {
        return Ok(Some(crate::net::core::netns::get_net_ns_by_pid(pid)?));
    }
    if let Some(fd) = a.u32(IFLA_NET_NS_FD)? {
        return Ok(Some(crate::net::core::netns::get_net_ns_by_fd(fd)?));
    }
    if a.has(IFLA_TARGET_NETNSID) {
        return Err(KernelError::InvalidArgument);
    }
    Ok(None)
}

/// `RTM_SETLINK` (Linux `rtnl_setlink`)
pub(super) fn setlink(
    sk: &NlSock,
    _h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let ifm = ifinfo(p)?;
    let a = Attrs::checked(&p[IFINFOMSG_LEN..], &policy::LINK, LIBERAL, ext)?;
    ensure_unique_netns(&a, ext)?;
    let tgt = link_get_net(&a)?;
    let net = sk.net();
    // The lookup under RTNL too: an unregistered device is never found
    let r = rtnl::lock();
    let dev = link_dev(net, &ifm, &a)?.ok_or(KernelError::NoDevice)?;
    do_setlink(
        &r,
        net,
        &dev,
        tgt.as_ref().map(NetRef::passive),
        &ifm,
        &a,
        ext,
    )
}

/// `RTM_NEWLINK` (Linux `rtnl_newlink`): change an existing device
/// (`rtnl_changelink`) or group, or create a `dummy` / `veth` link.
pub(super) fn newlink(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let ifm = ifinfo(p)?;
    let a = Attrs::checked(&p[IFINFOMSG_LEN..], &policy::LINK, LIBERAL, ext)?;
    ensure_unique_netns(&a, ext)?;
    let linkinfo = match a.get(IFLA_LINKINFO) {
        Some(b) => Some(Attrs::checked(b, &policy::LINKINFO, LIBERAL, ext)?),
        None => None,
    };
    let tgt = link_get_net(&a)?;
    // Resolve veth peer target namespace before acquiring RTNL so fd/pid
    // lookups never run under the global RTNL mutex.
    let veth_peer_tgt = if let Some(li) = &linkinfo
        && li.str(IFLA_INFO_KIND, 32)? == Some("veth")
        && let Some(data) = li.get(IFLA_INFO_DATA)
    {
        let vd = Attrs::checked(data, &policy::VETH, LIBERAL, ext)?;
        if let Some(pb) = vd.get(VETH_INFO_PEER) {
            let _ = ifinfo(pb)?;
            let pa = Attrs::checked(&pb[IFINFOMSG_LEN..], &policy::LINK, LIBERAL, ext)?;
            ensure_unique_netns(&pa, ext)?;
            link_get_net(&pa)?
        } else {
            None
        }
    } else {
        None
    };
    if a.has(IFLA_LINK_NETNSID) {
        // No namespace ids (Linux get_net_ns_by_id failing)
        ext.msg("Unknown network namespace id");
        return Err(KernelError::InvalidArgument);
    }
    let net = sk.net();
    let mut r = rtnl::lock();
    // When creating, the device is looked up in the target namespace
    let create = h.flags & NLM_F_CREATE != 0;
    let dnet = match &tgt {
        Some(t) if create && h.flags & NLM_F_EXCL != 0 => t,
        _ => net,
    };
    if ifm.index.cast_signed() < 0 {
        ext.msg("ifindex can't be negative");
        return Err(KernelError::InvalidArgument);
    }
    let specified = ifm.index != 0 || a.has(IFLA_IFNAME) || a.has(IFLA_ALT_IFNAME);
    let dev = if specified {
        link_dev(dnet, &ifm, &a)?
    } else {
        None
    };
    if let Some(dev) = dev {
        // Linux rtnl_changelink
        if h.flags & NLM_F_EXCL != 0 {
            return Err(KernelError::AlreadyExists);
        }
        if h.flags & NLM_F_REPLACE != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        if let Some(li) = &linkinfo {
            if li.has(IFLA_INFO_SLAVE_DATA) {
                return Err(KernelError::OperationNotSupported);
            }
            if let Some(data) = li.get(IFLA_INFO_DATA) {
                let kind = dev.link_kind().ok_or(KernelError::OperationNotSupported)?;
                let dyn_ops = find_link_ops(kind).ok_or(KernelError::OperationNotSupported)?;
                let change_fn = dyn_ops
                    .ops
                    .changelink
                    .ok_or(KernelError::OperationNotSupported)?;
                // SAFETY: `dev` is live under RTNL; `data` is a valid slice.
                let rc = unsafe {
                    change_fn(
                        dyn_ops.ops.ctx,
                        Arc::as_ptr(&dev).cast::<hk_abi::drv::HkNetDev>(),
                        data.as_ptr(),
                        data.len(),
                    )
                };
                if rc < 0 {
                    return Err(crate::module::errno_to_err(rc));
                }
            }
        }
        return do_setlink(
            &r,
            net,
            &dev,
            tgt.as_ref().map(NetRef::passive),
            &ifm,
            &a,
            ext,
        );
    }
    if !create {
        let Some(group) = a.u32(IFLA_GROUP)?.filter(|_| !specified) else {
            return Err(KernelError::NoDevice);
        };
        // Linux rtnl_group_changelink: each device of the group
        for dev in net.devices().iter().filter(|d| d.group() == group) {
            do_setlink(
                &r,
                net,
                dev,
                tgt.as_ref().map(NetRef::passive),
                &ifm,
                &a,
                ext,
            )?;
        }
        return Ok(());
    }
    let Some(li) = &linkinfo else {
        return Err(KernelError::OperationNotSupported);
    };
    let Some(kind) = li.str(IFLA_INFO_KIND, 32)? else {
        return Err(KernelError::OperationNotSupported);
    };
    let np = NewlinkParams {
        src_net: net,
        net: tgt.as_ref().unwrap_or(net),
        peer_net: veth_peer_tgt.as_ref(),
        ifm: &ifm,
        tb: &a,
        linkinfo: li,
    };
    match kind {
        "dummy" => create_dummy(&r, &np, nl, ext),
        "veth" => create_veth(&r, &np, nl, ext),
        _ => {
            let mut dyn_ops = find_link_ops(kind);
            if dyn_ops.is_none() {
                // Release RTNL before invoking usermode modprobe.
                drop(r);
                let alias = alloc::format!("rtnl-link-{kind}");
                let _ = crate::module::request_module(&alias);
                if find_link_ops(kind).is_none() {
                    let _ = crate::module::request_module(kind);
                }
                r = rtnl::lock();
                if specified && link_dev(dnet, &ifm, &a)?.is_some() {
                    return Err(KernelError::AlreadyExists);
                }
                dyn_ops = find_link_ops(kind);
            }
            let Some(dyn_ops) = dyn_ops else {
                return Err(KernelError::OperationNotSupported);
            };
            create_dynamic(&r, &dyn_ops, &np, nl, ext)
        }
    }
}

/// `RTM_DELLINK` (Linux `rtnl_dellink`): delete virtual link(s) (`dummy`, `veth`).
/// Non-virtual devices (`lo`, hardware NICs) return `EOPNOTSUPP`.
pub(super) fn dellink(
    sk: &NlSock,
    _h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let ifm = ifinfo(p)?;
    let a = Attrs::checked(&p[IFINFOMSG_LEN..], &policy::LINK, LIBERAL, ext)?;
    // Linux rtnl_ensure_unique_netns with netns_id_only: a link is
    // deleted where the socket is, or where a namespace id says
    if a.has(IFLA_NET_NS_PID) || a.has(IFLA_NET_NS_FD) {
        ext.msg("specified netns attribute not supported");
        return Err(KernelError::OperationNotSupported);
    }
    // No namespace has an id here (Linux rtnl_get_net_ns_capable)
    if a.has(IFLA_TARGET_NETNSID) {
        return Err(KernelError::InvalidArgument);
    }
    let net = sk.net();
    // An index that is not positive names nothing: the name does
    let specified = ifm.index.cast_signed() > 0 || a.has(IFLA_IFNAME) || a.has(IFLA_ALT_IFNAME);
    let r = rtnl::lock();
    if specified {
        let dev = link_dev(net, &ifm, &a)?.ok_or(KernelError::NoDevice)?;
        let Some(kind) = dev.link_kind() else {
            return Err(KernelError::OperationNotSupported);
        };
        if let Some(dyn_ops) = find_link_ops(kind)
            && let Some(del_fn) = dyn_ops.ops.dellink
        {
            // SAFETY: `dev` is live under RTNL.
            unsafe {
                del_fn(
                    dyn_ops.ops.ctx,
                    Arc::as_ptr(&dev).cast::<hk_abi::drv::HkNetDev>(),
                )
            };
        }
        crate::net::core::dev::unregister_netdevice(&r, &dev);
        drop(dev);
        return Ok(());
    }
    let Some(group) = a.u32(IFLA_GROUP)? else {
        return Err(KernelError::InvalidArgument);
    };
    // Linux rtnl_group_dellink: group 0 is the default group and cannot be
    // bulk-deleted; if any member in the group is non-deletable (no link_kind),
    // return EOPNOTSUPP without deleting any device.
    if group == 0 {
        return Err(KernelError::NotPermitted);
    }
    let devs: Vec<Arc<NetDevice>> = net
        .devices()
        .into_iter()
        .filter(|d| d.group() == group)
        .collect();
    if devs.is_empty() {
        return Err(KernelError::NoDevice);
    }
    if devs.iter().any(|d| d.link_kind().is_none()) {
        return Err(KernelError::OperationNotSupported);
    }
    for dev in devs {
        crate::net::core::dev::unregister_netdevice(&r, &dev);
    }
    Ok(())
}

/// Extract and validate `IFLA_ADDRESS` for link creation, or generate a random
/// locally-administered unicast Ethernet MAC address.
fn parse_create_mac(a: &Attrs<'_>) -> Result<[u8; 6], KernelError> {
    use crate::net::ethernet::{eth_hw_addr_random, is_valid_ether_addr};
    let Some(b) = a.get(IFLA_ADDRESS) else {
        return Ok(eth_hw_addr_random());
    };
    if b.len() != ETH_ALEN {
        return Err(KernelError::InvalidArgument);
    }
    let mac = [b[0], b[1], b[2], b[3], b[4], b[5]];
    if !is_valid_ether_addr(&mac) {
        return Err(KernelError::AddressNotAvailable);
    }
    Ok(mac)
}

/// Validate and apply creation-time link attributes before registering `dev`.
fn apply_create_attrs(
    r: &RtnlGuard,
    net: &NetNamespace,
    dev: &NetDevice,
    a: &Attrs<'_>,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    validate_linkmsg(dev, a, ext)?;
    let assign = if a.has(IFLA_ADDRESS) {
        addr_assign::SET
    } else {
        addr_assign::RANDOM
    };
    dev.store_mac(&dev.mac(), assign);
    // Reject nonexistent master BEFORE registering so failed creation leaves
    // no device behind; actual enslaving runs after registration once `dev`
    // has its ifindex.
    if let Some(m) = a.u32(IFLA_MASTER)?
        && m != 0
        && net.dev_get_by_index(m).is_none()
    {
        return Err(KernelError::InvalidArgument);
    }
    if a.u8(IFLA_CARRIER)?.is_some() {
        return Err(KernelError::OperationNotSupported);
    }
    if let Some(mtu) = a.u32(IFLA_MTU)? {
        let mtu = u32::try_from(mtu.cast_signed()).map_err(|_| KernelError::InvalidArgument)?;
        let (min, max) = dev.mtu_range();
        if mtu < min || (max != 0 && mtu > max) {
            return Err(KernelError::InvalidArgument);
        }
        dev.store_mtu(mtu);
    }
    if let Some(g) = a.u32(IFLA_GROUP)? {
        dev.set_group(r, g);
    }
    if let Some(al) = a.get(IFLA_IFALIAS) {
        dev_set_alias(r, dev, al)?;
    }
    if let Some(b) = a.get(IFLA_BROADCAST) {
        let mut bc = [0u8; ETH_ALEN];
        bc.copy_from_slice(b.get(..ETH_ALEN).ok_or(KernelError::InvalidArgument)?);
        dev.store_broadcast(&bc);
    }
    if let Some(q) = a.u32(IFLA_TXQLEN)? {
        dev.store_txqlen(q);
    }
    if let Some(t) = a.u8(IFLA_OPERSTATE)? {
        dev.set_operstate(r, t);
    }
    if let Some(m) = a.u8(IFLA_LINKMODE)? {
        dev.set_link_mode(m);
    }
    {
        use crate::net::core::device::gso;
        for (t, i) in [
            (IFLA_GSO_MAX_SIZE, gso::GSO_MAX_SIZE_I),
            (IFLA_GSO_MAX_SEGS, gso::GSO_MAX_SEGS_I),
            (IFLA_GRO_MAX_SIZE, gso::GRO_MAX_SIZE_I),
            (IFLA_GSO_IPV4_MAX_SIZE, gso::GSO_IPV4_MAX_SIZE_I),
            (IFLA_GRO_IPV4_MAX_SIZE, gso::GRO_IPV4_MAX_SIZE_I),
        ] {
            if let Some(v) = a.u32(t)? {
                gso_set(dev, i, v);
            }
        }
    }
    Ok(())
}

/// Apply a new link's flags (such as `IFF_UP`), then announce it once,
/// with them (Linux `rtnl_configure_link`).
fn configure_created_link(
    r: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    ifm: &IfInfo,
    nl: NlInfo,
) -> Result<(), KernelError> {
    let old = dev.admin_flags();
    if ifm.flags != 0 || ifm.change != 0 {
        let mut f = ifm.flags;
        if ifm.change != 0 {
            f = (f & ifm.change) | (dev.get_flags() & !ifm.change);
        }
        crate::net::core::dev::change_flags(r, dev, f)?;
    }
    if let Ok(data) = build_link_msg(dev, RTM_NEWLINK, nl.seq, nl.portid, !0) {
        rtnl_notify(net, data, RTNLGRP_LINK, nl);
    }
    crate::net::core::dev::flags_changed(r, net, dev, old);
    Ok(())
}

/// What a link kind's creation gets (Linux `struct rtnl_newlink_params`
/// with the request's `ifinfomsg`).
struct NewlinkParams<'a> {
    /// The requester's namespace
    src_net: &'a NetRef,
    /// Where the device goes (Linux `dev_net(dev)`)
    net: &'a NetRef,
    /// The peer's namespace, if the request names one
    peer_net: Option<&'a NetRef>,
    ifm: &'a IfInfo,
    /// The `IFLA_*` attributes
    tb: &'a Attrs<'a>,
    /// The `IFLA_LINKINFO` attributes
    linkinfo: &'a Attrs<'a>,
}

/// Apply optional `IFLA_MASTER` to a newly registered or existing device.
fn apply_master(
    r: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    a: &Attrs<'_>,
) -> Result<bool, KernelError> {
    let Some(m) = a.u32(IFLA_MASTER)? else {
        return Ok(false);
    };
    if m == 0 {
        if let Some(cur) = dev.master() {
            cur.del_slave(r, dev)?;
            dev.set_master(r, None);
            return Ok(true);
        }
        return Ok(false);
    }
    let master = net
        .dev_get_by_index(m)
        .ok_or(KernelError::InvalidArgument)?;
    if let Some(cur) = dev.master() {
        if Arc::ptr_eq(&cur, &master) {
            return Ok(false);
        }
        return Err(KernelError::Busy);
    }
    if Arc::ptr_eq(&master, dev) {
        return Err(KernelError::InvalidArgument);
    }
    master.add_slave(r, dev)?;
    dev.set_master(r, Some(&master));
    Ok(true)
}

/// Create and register a dynamic module link (`bridge`, `vxlan`, `wireguard`, etc.).
fn create_dynamic(
    r: &RtnlGuard,
    dyn_ops: &DynLinkOps,
    p: &NewlinkParams<'_>,
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let (tnet, ifm, a, li) = (p.net, p.ifm, p.tb, p.linkinfo);
    let default_tmpl = alloc::format!("{}%d", dyn_ops.kind);
    let tmpl = a
        .str(IFLA_IFNAME, IFNAMSIZ)?
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_tmpl);
    let name = tnet.dev_get_valid_name(tmpl)?;
    let has_mac = a.has(IFLA_ADDRESS);
    let mac = if has_mac {
        parse_create_mac(a)?
    } else {
        crate::net::ethernet::eth_hw_addr_random()
    };
    let info_data = li.get(IFLA_INFO_DATA).unwrap_or(&[]);
    let mut raw_dev: *mut hk_abi::drv::HkNetDev = core::ptr::null_mut();
    // SAFETY: RTNL is held; pointers are valid for the duration of the call.
    let rc = unsafe {
        (dyn_ops.ops.newlink)(
            dyn_ops.ops.ctx,
            tnet.id,
            name.as_ptr(),
            name.len(),
            mac.as_ptr(),
            has_mac,
            info_data.as_ptr(),
            info_data.len(),
            &raw mut raw_dev,
        )
    };
    if rc < 0 {
        return Err(crate::module::errno_to_err(rc));
    }
    if raw_dev.is_null() {
        return Err(KernelError::OutOfMemory);
    }
    // SAFETY: `newlink` returned an owned `Arc<NetDevice>` via `hk_netdev_alloc_rtnl`.
    let dev = unsafe { Arc::from_raw(raw_dev.cast::<NetDevice>()) };
    apply_create_attrs(r, tnet, &dev, a, ext)?;
    tnet.passive()
        .register_device_at(r, Arc::clone(&dev), ifm.index)?;
    if let Err(e) = apply_master(r, tnet, &dev, a) {
        crate::net::core::dev::unregister_netdevice(r, &dev);
        return Err(e);
    }
    configure_created_link(r, tnet, &dev, ifm, nl)
        .inspect_err(|_| crate::net::core::dev::unregister_netdevice(r, &dev))
}

/// Create and register a `dummy` link (Linux `dummy_link_ops`).
fn create_dummy(
    r: &RtnlGuard,
    p: &NewlinkParams<'_>,
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let (tnet, ifm, a) = (p.net, p.ifm, p.tb);
    let mac = parse_create_mac(a)?;
    let tmpl = a
        .str(IFLA_IFNAME, IFNAMSIZ)?
        .filter(|s| !s.is_empty())
        .unwrap_or("dummy%d");
    let name = tnet.dev_get_valid_name(tmpl)?;
    let dev = crate::net::vdev::new_dummy(name, mac)?;
    apply_create_attrs(r, tnet, &dev, a, ext)?;
    tnet.passive()
        .register_device_at(r, Arc::clone(&dev), ifm.index)?;
    if let Err(e) = apply_master(r, tnet, &dev, a) {
        crate::net::core::dev::unregister_netdevice(r, &dev);
        return Err(e);
    }
    configure_created_link(r, tnet, &dev, ifm, nl)
        .inspect_err(|_| crate::net::core::dev::unregister_netdevice(r, &dev))
}

/// Create and register a `veth` pair (Linux `veth_newlink`).
fn create_veth(
    r: &RtnlGuard,
    p: &NewlinkParams<'_>,
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let NewlinkParams {
        src_net,
        net: tnet,
        peer_net: peer_tgt,
        ifm,
        tb: a,
        linkinfo: li,
    } = *p;
    // Parse optional IFLA_INFO_DATA -> VETH_INFO_PEER (ifinfomsg + IFLA_*).
    let peer_raw: Option<&[u8]> = if let Some(data_bytes) = li.get(IFLA_INFO_DATA) {
        let data = Attrs::checked(data_bytes, &policy::VETH, LIBERAL, ext)?;
        data.get(VETH_INFO_PEER)
    } else {
        None
    };

    let (peer_ifm, peer_attrs) = if let Some(pr) = peer_raw {
        let pifm = ifinfo(pr)?;
        if pifm.index.cast_signed() < 0 {
            ext.msg("ifindex can't be negative");
            return Err(KernelError::InvalidArgument);
        }
        let pa = Attrs::checked(&pr[IFINFOMSG_LEN..], &policy::LINK, LIBERAL, ext)?;
        ensure_unique_netns(&pa, ext)?;
        (pifm, Some(pa))
    } else {
        (
            IfInfo {
                index: 0,
                flags: 0,
                change: 0,
            },
            None,
        )
    };

    let peer_net: &NetRef = match (&peer_attrs, peer_tgt) {
        (Some(_), Some(pt)) => pt,
        (Some(_), None) => src_net,
        (None, _) => tnet,
    };

    let mac = parse_create_mac(a)?;
    let peer_mac = match &peer_attrs {
        Some(pa) => parse_create_mac(pa)?,
        None => crate::net::ethernet::eth_hw_addr_random(),
    };

    // Create, register, and configure the peer first (Linux `veth_newlink`).
    // Because the pair is not tied yet, requesting `IFF_UP` on the peer fails
    // with `ENOTCONN` and rolls back the peer registration.
    let peer_tmpl = match &peer_attrs {
        Some(pa) => pa.str(IFLA_IFNAME, IFNAMSIZ)?,
        None => None,
    }
    .filter(|s| !s.is_empty())
    .unwrap_or("veth%d");
    let peer_name = peer_net.dev_get_valid_name(peer_tmpl)?;
    let (peer, peer_ops) = crate::net::vdev::new_veth(peer_name, peer_mac)?;
    let peer_attr_src = peer_attrs.as_ref().unwrap_or(a);
    apply_create_attrs(r, peer_net, &peer, peer_attr_src, ext)?;
    peer_net
        .passive()
        .register_device_at(r, Arc::clone(&peer), peer_ifm.index)?;
    if let Some(pa) = peer_attrs.as_ref()
        && let Err(e) = apply_master(r, peer_net, &peer, pa)
    {
        crate::net::core::dev::unregister_netdevice(r, &peer);
        return Err(e);
    }
    if let Err(e) = configure_created_link(r, peer_net, &peer, &peer_ifm, NlInfo::default()) {
        crate::net::core::dev::unregister_netdevice(r, &peer);
        return Err(e);
    }

    // Create and register the primary end second: with `peer` already listed,
    // `dev_get_valid_name` and `register_device_at` naturally avoid same-netns
    // name and ifindex collisions without a duplicate allocator.
    let primary = (|| {
        let tmpl = a
            .str(IFLA_IFNAME, IFNAMSIZ)?
            .filter(|s| !s.is_empty())
            .unwrap_or("veth%d");
        let name = tnet.dev_get_valid_name(tmpl)?;
        let (dev, dev_ops) = crate::net::vdev::new_veth(name, mac)?;
        apply_create_attrs(r, tnet, &dev, a, ext)?;
        tnet.passive()
            .register_device_at(r, Arc::clone(&dev), ifm.index)?;
        Ok((dev, dev_ops))
    })();
    let (dev, dev_ops) = match primary {
        Ok(pair) => pair,
        Err(e) => {
            crate::net::core::dev::unregister_netdevice(r, &peer);
            return Err(e);
        }
    };

    dev_ops.set_peer(&peer);
    peer_ops.set_peer(&dev);
    // Re-run linkwatch_init now that both ends have their peer set so
    // `default_operstate` transitions from `IF_OPER_DOWN` to
    // `IF_OPER_LOWERLAYERDOWN` (matching Linux `veth_newlink`'s post-register
    // `netif_carrier_off`).
    peer.linkwatch_init();
    dev.linkwatch_init();

    if let Err(e) = apply_master(r, tnet, &dev, a) {
        crate::net::core::dev::unregister_netdevice(r, &dev);
        return Err(e);
    }
    configure_created_link(r, tnet, &dev, ifm, nl)
        .inspect_err(|_| crate::net::core::dev::unregister_netdevice(r, &dev))
}

/// Linux `validate_linkmsg`.
fn validate_linkmsg(dev: &NetDevice, a: &Attrs<'_>, ext: &ExtAck) -> Result<(), KernelError> {
    use crate::net::core::device::gso;
    for t in [IFLA_ADDRESS, IFLA_BROADCAST] {
        if a.get(t).is_some_and(|b| b.len() < ETH_ALEN) {
            return Err(KernelError::InvalidArgument);
        }
    }
    let (tso_size, tso_segs) = dev.tso_max();
    let limits = [
        (IFLA_GSO_MAX_SIZE, tso_size, "too big gso_max_size"),
        (
            IFLA_GSO_MAX_SEGS,
            tso_segs.min(gso::GSO_MAX_SEGS),
            "too big gso_max_segs",
        ),
        (IFLA_GRO_MAX_SIZE, gso::GRO_MAX_SIZE, "too big gro_max_size"),
        (
            IFLA_GSO_IPV4_MAX_SIZE,
            tso_size,
            "too big gso_ipv4_max_size",
        ),
        (
            IFLA_GRO_IPV4_MAX_SIZE,
            gso::GRO_MAX_SIZE,
            "too big gro_ipv4_max_size",
        ),
    ];
    for (t, max, msg) in limits {
        if a.u32(t)?.is_some_and(|v| v > max) {
            ext.msg(msg);
            return Err(KernelError::InvalidArgument);
        }
    }
    if let Some(b) = a.get(IFLA_AF_SPEC) {
        for (af, b) in nested(b)? {
            let ops = super::rtnl_af_lookup(af).ok_or(KernelError::AddressFamilyNotSupported)?;
            (ops.validate_link_af)(b, ext)?;
        }
    }
    Ok(())
}

/// The `(type, payload)` attributes nested in `b` (Linux
/// `nla_for_each_nested`); `EINVAL` if malformed.
fn nested(mut b: &[u8]) -> Result<Vec<(u16, &[u8])>, KernelError> {
    let mut v = Vec::new();
    while b.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([b[0], b[1]]));
        let ty = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff;
        if len < 4 || len > b.len() {
            return Err(KernelError::InvalidArgument);
        }
        v.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
        v.push((ty, &b[4..len]));
        b = &b[align(len).min(b.len())..];
    }
    Ok(v)
}

/// Change device `dev` as link request `a` asks (Linux `do_setlink`).
fn do_setlink(
    r: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    tgt: Option<&Arc<NetNamespace>>,
    ifm: &IfInfo,
    a: &Attrs<'_>,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    use KernelError::{InvalidArgument, OperationNotSupported};
    validate_linkmsg(dev, a, ext)?;
    let mut active_net: &NetNamespace = net;
    if let Some(t) = tgt
        && !dev.net_is(t)
    {
        let pat = a.str(IFLA_IFNAME, IFNAMSIZ)?;
        crate::net::core::dev::dev_change_net_namespace(r, dev, t, pat)?;
        active_net = t;
    }
    if a.has(IFLA_MAP) {
        return Err(OperationNotSupported);
    }
    if let Some(m) = a.get(IFLA_ADDRESS) {
        let m = m.first_chunk().ok_or(InvalidArgument)?;
        crate::net::core::dev::dev_set_mac_address(r, active_net, dev, m)?;
    }
    if let Some(mtu) = a.u32(IFLA_MTU)? {
        crate::net::core::dev::dev_set_mtu(r, active_net, dev, mtu.cast_signed())?;
    }
    let mut notify = false;
    if let Some(g) = a.u32(IFLA_GROUP)? {
        dev.set_group(r, g);
        notify = true;
    }
    if ifm.index.cast_signed() > 0
        && let Some(n) = a.str(IFLA_IFNAME, IFNAMSIZ)?
        && !n.is_empty()
        && !dev.name_eq(n)
    {
        crate::net::core::dev::dev_change_name(r, active_net, dev, n)?;
    }
    if let Some(al) = a.get(IFLA_IFALIAS) {
        dev_set_alias(r, dev, al)?;
        notify = true;
    }
    if let Some(b) = a.get(IFLA_BROADCAST) {
        let mut bc = [0u8; ETH_ALEN];
        bc.copy_from_slice(b.get(..ETH_ALEN).ok_or(InvalidArgument)?);
        dev.store_broadcast(&bc);
        notify_link(active_net, dev, 0);
    }
    if ifm.flags != 0 || ifm.change != 0 {
        let mut f = ifm.flags;
        if ifm.change != 0 {
            f = (f & ifm.change) | (dev.get_flags() & !ifm.change);
        }
        crate::net::core::dev::dev_change_flags(r, active_net, dev, f)?;
    }
    if apply_master(r, active_net, dev, a)? {
        notify = true;
    }
    if let Some(on) = a.u8(IFLA_CARRIER)? {
        dev.change_carrier(on != 0)?;
    }
    if let Some(q) = a.u32(IFLA_TXQLEN)?
        && q != dev.txqlen()
    {
        dev.store_txqlen(q);
        notify_link(active_net, dev, 0);
    }
    {
        use crate::net::core::device::gso;
        for (t, i) in [
            (IFLA_GSO_MAX_SIZE, gso::GSO_MAX_SIZE_I),
            (IFLA_GSO_MAX_SEGS, gso::GSO_MAX_SEGS_I),
            (IFLA_GRO_MAX_SIZE, gso::GRO_MAX_SIZE_I),
            (IFLA_GSO_IPV4_MAX_SIZE, gso::GSO_IPV4_MAX_SIZE_I),
            (IFLA_GRO_IPV4_MAX_SIZE, gso::GRO_IPV4_MAX_SIZE_I),
        ] {
            if let Some(v) = a.u32(t)? {
                gso_set(dev, i, v);
            }
        }
    }
    if let Some(t) = a.u8(IFLA_OPERSTATE)?
        && dev.set_operstate(r, t)
    {
        notify = true;
    }
    if let Some(m) = a.u8(IFLA_LINKMODE)?
        && dev.set_link_mode(m)
    {
        notify = true;
    }
    if let Some(b) = a.get(IFLA_VFINFO_LIST)
        && let Some(&(ty, vf)) = nested(b)?.first()
    {
        if ty != IFLA_VF_INFO || nested(vf)?.is_empty() {
            return Err(InvalidArgument);
        }
        return Err(OperationNotSupported);
    }
    if a.has(IFLA_VF_PORTS) {
        return Err(OperationNotSupported);
    }
    if let Some(b) = a.get(IFLA_PORT_SELF) {
        nested(b)?;
        return Err(OperationNotSupported);
    }
    for (af, b) in nested(a.get(IFLA_AF_SPEC).unwrap_or_default())? {
        let ops = super::rtnl_af_lookup(af).ok_or(KernelError::AddressFamilyNotSupported)?;
        (ops.set_link_af)(r, active_net, dev, b, ext)?;
        notify = true;
    }
    if a.has(IFLA_PROTO_DOWN) || a.has(IFLA_PROTO_DOWN_REASON) {
        ext.msg("Protodown not supported by device");
        return Err(OperationNotSupported);
    }
    if let Some(b) = a.get(IFLA_XDP) {
        setlink_xdp(b, ext)?;
    }
    if notify {
        notify_link(active_net, dev, 0);
    }
    Ok(())
}

/// Set GSO/GRO limit `i`: a GSO or GRO size within the legacy limit
/// is the IPv4 one too (Linux `netif_set_gso_max_size`,
/// `netif_set_gro_max_size`).
fn gso_set(dev: &NetDevice, i: usize, v: u32) {
    use crate::net::core::device::gso;
    dev.store_gso(i, v);
    let v4 = match i {
        gso::GSO_MAX_SIZE_I if v <= gso::GSO_LEGACY_MAX_SIZE => gso::GSO_IPV4_MAX_SIZE_I,
        gso::GRO_MAX_SIZE_I if v <= gso::GRO_LEGACY_MAX_SIZE => gso::GRO_IPV4_MAX_SIZE_I,
        _ => return,
    };
    dev.store_gso(v4, v);
}

/// Linux `dev_set_alias`: `EINVAL` at `IFALIASZ` bytes or more, an empty one
/// clears it.
fn dev_set_alias(_rtnl: &RtnlGuard, dev: &NetDevice, al: &[u8]) -> Result<(), KernelError> {
    if al.len() >= IFALIASZ {
        return Err(KernelError::InvalidArgument);
    }
    let s = core::str::from_utf8(until_nul(al)).map_err(|_| KernelError::InvalidArgument)?;
    let new = if s.is_empty() {
        None
    } else {
        Some(Arc::<str>::from(s))
    };
    drop(dev.swap_ifalias(new));
    Ok(())
}

/// `IFLA_XDP` of a link request (Linux `do_setlink`).
fn setlink_xdp(b: &[u8], ext: &ExtAck) -> Result<(), KernelError> {
    let x = Attrs::checked(b, &policy::XDP, LIBERAL, ext)?;
    if x.has(IFLA_XDP_ATTACHED) || x.has(IFLA_XDP_PROG_ID) {
        return Err(KernelError::InvalidArgument);
    }
    let flags = x.u32(IFLA_XDP_FLAGS)?.unwrap_or(0);
    if flags & !XDP_FLAGS_MASK != 0 || (flags & XDP_FLAGS_MODES).count_ones() > 1 {
        return Err(KernelError::InvalidArgument);
    }
    if let Some(fd) = x.u32(IFLA_XDP_FD)? {
        let replace = flags & XDP_FLAGS_REPLACE != 0;
        if replace && !x.has(IFLA_XDP_EXPECTED_FD) {
            return Err(KernelError::InvalidArgument);
        }
        if (fd as i32) >= 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let expected = x.u32(IFLA_XDP_EXPECTED_FD)?.map_or(-1, |e| e as i32);
        if replace && expected >= 0 {
            return Err(KernelError::AlreadyExists);
        }
    }
    Ok(())
}

/// Worst-case size of one `RTM_NEWLINK`/`RTM_DELLINK` message for `dev`
/// (Linux `if_nlmsg_size`).
fn if_nlmsg_size(dev: &NetDevice) -> usize {
    msg_size(IFINFOMSG_LEN)
        + attr_size(dev.name().len() + 1)
        + 18 * attr_size(4)
        + 4 * attr_size(1)
        + attr_size("noqueue".len() + 1)
        + 3 * attr_size(ETH_ALEN)
        + attr_size(200)
        + attr_size(96)
        + dev.ifalias().map_or(0, |al| attr_size(al.len() + 1))
        + dev
            .link_kind()
            .map_or(0, |k| NLA_HDRLEN + attr_size(k.len() + 1) + 256)
}

/// Build a standalone `RTM_NEWLINK`/`RTM_DELLINK` message for `dev` into a
/// preallocated `NlBuf`.
fn build_link_msg(
    dev: &NetDevice,
    ty: u16,
    seq: u32,
    pid: u32,
    change: u32,
) -> Result<Vec<u8>, KernelError> {
    let sz = if_nlmsg_size(dev);
    let mut v = nlmsg_new(sz)?;
    let mut nb = NlBuf::new(&mut v, sz);
    fill_link(&mut nb, dev, ty, 0, seq, pid, change)?;
    Ok(v)
}

/// `RTM_NEWLINK` message for `dev` into `nb` (Linux `rtnl_fill_ifinfo` subset).
fn fill_link(
    nb: &mut NlBuf<'_>,
    dev: &NetDevice,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
    change: u32,
) -> Result<(), KernelError> {
    use crate::net::core::device::gso;
    let mut h = [0u8; IFINFOMSG_LEN];
    h[0] = AF_UNSPEC as u8;
    h[2..4].copy_from_slice(&dev.link().dev_type.to_ne_bytes());
    h[4..8].copy_from_slice(&dev.ifindex().to_ne_bytes());
    h[8..12].copy_from_slice(&dev.get_flags().to_ne_bytes());
    h[12..16].copy_from_slice(&change.to_ne_bytes());
    let (min_mtu, max_mtu) = dev.mtu_range();
    let m = nb.msg_put(ty, flags, seq, pid, &h)?;
    let r = (|| -> Result<(), KernelError> {
        nb.put_str(IFLA_IFNAME, &dev.name())?;
        nb.put_u32(IFLA_TXQLEN, dev.txqlen())?;
        nb.put_u8(IFLA_OPERSTATE, dev.operstate())?;
        nb.put_u8(IFLA_LINKMODE, dev.link_mode())?;
        nb.put_u32(IFLA_MTU, dev.mtu())?;
        nb.put_u32(IFLA_MIN_MTU, min_mtu)?;
        nb.put_u32(IFLA_MAX_MTU, max_mtu)?;
        nb.put_u32(IFLA_GROUP, dev.group())?;
        nb.put_u32(IFLA_PROMISCUITY, dev.promiscuity())?;
        nb.put_u32(IFLA_ALLMULTI, dev.allmulti())?;
        nb.put_u32(IFLA_NUM_TX_QUEUES, 1)?;
        nb.put_u32(IFLA_GSO_MAX_SEGS, dev.gso(gso::GSO_MAX_SEGS_I))?;
        nb.put_u32(IFLA_GSO_MAX_SIZE, dev.gso(gso::GSO_MAX_SIZE_I))?;
        nb.put_u32(IFLA_GRO_MAX_SIZE, dev.gso(gso::GRO_MAX_SIZE_I))?;
        nb.put_u32(IFLA_GSO_IPV4_MAX_SIZE, dev.gso(gso::GSO_IPV4_MAX_SIZE_I))?;
        nb.put_u32(IFLA_GRO_IPV4_MAX_SIZE, dev.gso(gso::GRO_IPV4_MAX_SIZE_I))?;
        nb.put_u32(IFLA_TSO_MAX_SIZE, dev.tso_max().0)?;
        nb.put_u32(IFLA_TSO_MAX_SEGS, dev.tso_max().1)?;
        nb.put_u32(IFLA_NUM_RX_QUEUES, 1)?;
        nb.put_u8(IFLA_CARRIER, u8::from(dev.carrier_ok()))?;
        nb.put_str(IFLA_QDISC, "noqueue")?;
        nb.put_u32(IFLA_CARRIER_CHANGES, dev.carrier_changes())?;
        nb.put_u8(IFLA_PROTO_DOWN, 0)?;
        nb.put(IFLA_ADDRESS, &dev.mac())?;
        nb.put(IFLA_BROADCAST, &dev.broadcast())?;
        nb.put(IFLA_STATS64, &stats64(dev))?;
        nb.put(IFLA_STATS, &stats32(dev))?;
        if let Some(al) = dev.ifalias() {
            nb.put_str(IFLA_IFALIAS, &al)?;
        }
        let iflink = dev.iflink();
        if iflink != dev.ifindex() {
            nb.put_u32(IFLA_LINK, iflink)?;
        }
        let master = dev.master_ifindex();
        if master != 0 {
            nb.put_u32(IFLA_MASTER, master)?;
        }
        if let Some(kind) = dev.link_kind() {
            let off = nb.nest_start(IFLA_LINKINFO | NLA_F_NESTED)?;
            nb.put_str(IFLA_INFO_KIND, kind)?;
            let mut info_data = Vec::new();
            dev.fill_link_info(&mut info_data);
            if !info_data.is_empty() {
                nb.put(IFLA_INFO_DATA | NLA_F_NESTED, &info_data)?;
            }
            nb.nest_end(off)?;
        }
        let perm = dev.perm_mac();
        if perm != [0; ETH_ALEN] {
            nb.put(IFLA_PERM_ADDRESS, &perm)?;
        }
        Ok(())
    })();
    nb.msg_close(m, r)
}

/// Counters in `struct rtnl_link_stats64` order (25 x u64).
fn stats_vals(dev: &NetDevice) -> [u64; 25] {
    use crate::net::core::device::stat;
    let s = &dev.stats;
    let mut v = [0u64; 25];
    for (f, slot) in v.iter_mut().enumerate().take(stat::COLLISIONS + 1) {
        *slot = s.get(f);
    }
    v[23] = s.get(stat::RX_NOHANDLER);
    v
}

fn stats64(dev: &NetDevice) -> [u8; 200] {
    let mut out = [0u8; 200];
    for (i, v) in stats_vals(dev).into_iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&v.to_ne_bytes());
    }
    out
}

/// `struct rtnl_link_stats` (24 x u32).
fn stats32(dev: &NetDevice) -> [u8; 96] {
    let mut out = [0u8; 96];
    for (i, v) in stats_vals(dev).into_iter().take(24).enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&(v as u32).to_ne_bytes());
    }
    out
}

/// Announce a link change to `RTNLGRP_LINK`, `change` the flags that
/// changed (Linux `rtmsg_ifinfo` with no request: never echoed).
pub fn notify_link(net: &NetNamespace, dev: &NetDevice, change: u32) {
    if let Ok(data) = build_link_msg(dev, RTM_NEWLINK, 0, 0, change) {
        rtnl_notify(net, data, RTNLGRP_LINK, NlInfo::default());
    }
}

/// `RTM_DELLINK` for an unregistered device (Linux
/// `unregister_netdevice_many_notify`'s `rtmsg_ifinfo`, change ~0).
pub fn notify_dellink(net: &NetNamespace, dev: &NetDevice) {
    if let Ok(data) = build_link_msg(dev, RTM_DELLINK, 0, 0, !0) {
        rtnl_notify(net, data, RTNLGRP_LINK, NlInfo::default());
    }
}

/// Netdev lifecycle subscriber for `rtnetlink` link announcements
/// (Linux `rtnetlink_event`).
pub fn rtnetlink_netdev_event(
    _rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    event: crate::net::core::dev::NetdevEvent,
) {
    use crate::net::core::dev::NetdevEvent;
    match event {
        NetdevEvent::ChangeMtu { .. }
        | NetdevEvent::ChangeAddr
        | NetdevEvent::ChangeName
        | NetdevEvent::ChangeCarrier
        | NetdevEvent::ChangeFeatures => {
            notify_link(net, dev, 0);
        }
        // Register/Up/Down/Unregister/ChangeFlags emit their link messages at
        // the call sites with the exact `ifi_change` mask or `NlInfo` (and
        // todo-wait `Unregister` rebroadcasts must not re-emit `RTM_DELLINK`).
        NetdevEvent::Register
        | NetdevEvent::Up
        | NetdevEvent::Down
        | NetdevEvent::Unregister
        | NetdevEvent::ChangeFlags { .. } => {}
    }
}
