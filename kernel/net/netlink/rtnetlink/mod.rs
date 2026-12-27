//! NETLINK_ROUTE (Linux `net/core/rtnetlink.c`).
//!
//! Requests are dispatched via the dynamically registered [`RTNL_HANDLERS`]
//! `(family, msg_type)` table modeled on Linux `rtnl_register`, with
//! `AF_UNSPEC` fallback where Linux allows it. Mutating operations
//! (`NEW`/`DEL`/`SET`) require `CAP_NET_ADMIN`.
//!
//! Resumable dumps run through [`RtDump`], which drives a per-object
//! [`DumpCursor`] (and [`MultiFamilyCursor`] for generic `AF_UNSPEC`
//! multi-family dumps) from the key where the previous part ended.

mod addr;
mod link;
mod neigh;
mod netconf;
mod nexthop;
mod policy;
mod route;
mod rule;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::attr::{Hdr, NLMSG_HDRLEN, NlBuf, nlmsg_new};
use super::*;
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::device::NetDevice;
use crate::net::core::rtnl::RtnlGuard;
use crate::net::uapi::{
    AF_INET, AF_INET6, AF_UNSPEC, NETCONFA_IFINDEX_ALL, NETCONFA_IFINDEX_DEFAULT, RTM_GETNETCONF,
};
use crate::sync::SpinRwLock;
use crate::task::CAP_NET_ADMIN;
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;

// Message types (Linux RTM_*)
pub const RTM_BASE: u16 = 16;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_SETLINK: u16 = 19;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub use crate::net::core::neigh_nl::{RTM_DELNEIGH, RTM_NEWNEIGH};
pub const RTM_GETNEIGH: u16 = 30;
pub use crate::net::core::fib_rules::{RTM_DELRULE, RTM_NEWRULE};
pub const RTM_GETRULE: u16 = 34;
pub const RTM_NEWNEXTHOP: u16 = 104;
pub const RTM_DELNEXTHOP: u16 = 105;
pub const RTM_GETNEXTHOP: u16 = 106;
const RTM_MAX: u16 = 123;

// Multicast groups (Linux RTNLGRP_*)
pub const RTNLGRP_LINK: u32 = 1;
pub const RTNLGRP_IPV4_IFADDR: u32 = 5;
pub const RTNLGRP_IPV4_ROUTE: u32 = 7;
pub const RTNLGRP_NEXTHOP: u32 = 32;

pub use addr::notify_addr;
pub use link::{notify_dellink, notify_link, rtnetlink_netdev_event};
pub use nexthop::notify_nexthop;
pub use route::notify_route;

/// Handler flags (`RtnlHandler::flags`).
pub(crate) const RTNL_FLAG_NONE: u32 = 0;
/// On an `AF_UNSPEC` entry: match ONLY `family == AF_UNSPEC`, do not act as a
/// fallback for arbitrary unknown address families.
pub(crate) const RTNL_FLAG_EXACT_FAMILY: u32 = 1 << 0;

/// Single-request handler (`doit` in Linux `rtnl_link`).
pub(crate) type RtnlDoFn = fn(&NlSock, &Hdr, &[u8], NlInfo, &ExtAck) -> Result<(), KernelError>;

/// Resumable dump starter (`dumpit` setup in Linux `rtnl_link`).
pub(crate) type RtnlDumpStartFn = fn(&NlSock, &Hdr, u8, &[u8]) -> Result<DumpStart, KernelError>;

/// One `(family, msg_type)` registration in [`RTNL_HANDLERS`].
#[derive(Clone, Copy)]
pub(crate) struct RtnlHandler {
    pub family: u16,
    pub msg_type: u16,
    /// Required capability (`Some(CAP_NET_ADMIN)` for NEW/DEL/SET, `None` for GET).
    pub cap_needed: Option<crate::task::Cap>,
    pub flags: u32,
    pub doit: Option<RtnlDoFn>,
    pub dumpit: Option<RtnlDumpStartFn>,
}

/// Construct an [`RtnlHandler`] table entry (modeled on Linux `rtnl_register`).
pub(crate) const fn rtnl_handler(
    family: u16,
    msg_type: u16,
    cap_needed: Option<crate::task::Cap>,
    flags: u32,
    doit: Option<RtnlDoFn>,
    dumpit: Option<RtnlDumpStartFn>,
) -> RtnlHandler {
    RtnlHandler {
        family,
        msg_type,
        cap_needed,
        flags,
        doit,
        dumpit,
    }
}

const MAX_RTNL_HANDLERS: usize = 48;

/// Dynamic `(family, msg_type)` dispatch table (modeled on Linux `rtnl_register`).
static RTNL_HANDLERS: SpinRwLock<[Option<RtnlHandler>; MAX_RTNL_HANDLERS]> =
    SpinRwLock::new([None; MAX_RTNL_HANDLERS]);

/// Register one `(family, msg_type)` rtnetlink handler (idempotent on
/// `(family, msg_type)` so boot init and host unit tests may safely re-invoke).
pub(crate) fn rtnl_register(h: RtnlHandler) {
    let mut table = RTNL_HANDLERS.write();
    for slot in table.iter() {
        if let Some(existing) = slot
            && existing.family == h.family
            && existing.msg_type == h.msg_type
        {
            return;
        }
    }
    for slot in table.iter_mut() {
        if slot.is_none() {
            *slot = Some(h);
            return;
        }
    }
    panic!("RTNL_HANDLERS table full (max {MAX_RTNL_HANDLERS})");
}

/// Register a slice of rtnetlink handlers (modeled on Linux `rtnl_register_many`).
pub(crate) fn rtnl_register_many(hs: &[RtnlHandler]) {
    for &h in hs {
        rtnl_register(h);
    }
}

/// Validate `IFLA_AF_SPEC` attributes for one address family.
pub(crate) type RtnlValidateLinkAfFn = fn(&[u8], &ExtAck) -> Result<(), KernelError>;

/// Apply `IFLA_AF_SPEC` attributes for one address family (under `RTNL`).
pub(crate) type RtnlSetLinkAfFn =
    fn(&RtnlGuard, &NetNamespace, &NetDevice, &[u8], &ExtAck) -> Result<(), KernelError>;

/// Per-address-family `IFLA_AF_SPEC` callbacks (Linux `struct rtnl_af_ops`).
#[derive(Clone, Copy)]
pub(crate) struct RtnlAfOps {
    pub validate_link_af: RtnlValidateLinkAfFn,
    pub set_link_af: RtnlSetLinkAfFn,
}

const MAX_RTNL_AF_OPS: usize = 8;

static RTNL_AF_OPS: SpinRwLock<[Option<(u16, RtnlAfOps)>; MAX_RTNL_AF_OPS]> =
    SpinRwLock::new([None; MAX_RTNL_AF_OPS]);

/// Register `IFLA_AF_SPEC` callbacks for `family` (Linux `rtnl_af_register`).
pub(crate) fn rtnl_af_register(family: u16, ops: RtnlAfOps) {
    let mut table = RTNL_AF_OPS.write();
    for slot in table.iter() {
        if let Some((fam, _)) = slot
            && *fam == family
        {
            return;
        }
    }
    for slot in table.iter_mut() {
        if slot.is_none() {
            *slot = Some((family, ops));
            return;
        }
    }
    panic!("RTNL_AF_OPS table full (max {MAX_RTNL_AF_OPS})");
}

/// Look up `IFLA_AF_SPEC` callbacks for `family`.
pub(crate) fn rtnl_af_lookup(family: u16) -> Option<RtnlAfOps> {
    let table = RTNL_AF_OPS.read();
    table
        .iter()
        .flatten()
        .find_map(|&(fam, ops)| (fam == family).then_some(ops))
}

/// Look up a handler for `(family, msg_type)` matching `pick`, falling back
/// to `AF_UNSPEC` unless marked [`RTNL_FLAG_EXACT_FAMILY`].
pub(crate) fn lookup_handler<F: Copy>(
    family: u16,
    msg_type: u16,
    pick: impl Fn(&RtnlHandler) -> Option<F>,
) -> Option<(RtnlHandler, F)> {
    let table = RTNL_HANDLERS.read();
    if let Some(found) = table.iter().flatten().find_map(|h| {
        (h.family == family && h.msg_type == msg_type)
            .then(|| pick(h).map(|f| (*h, f)))
            .flatten()
    }) {
        return Some(found);
    }
    if family != AF_UNSPEC {
        return table.iter().flatten().find_map(|h| {
            (h.family == AF_UNSPEC
                && h.msg_type == msg_type
                && (h.flags & RTNL_FLAG_EXACT_FAMILY == 0))
                .then(|| pick(h).map(|f| (*h, f)))
                .flatten()
        });
    }
    None
}

/// Generic `AF_UNSPEC` dump fan-out (Linux `rtnl_dump_all`): runs every
/// registered per-family `dumpit` for `h.ty` in registration order and
/// chains their cursors into a [`MultiFamilyCursor`].
fn dump_all(sk: &NlSock, h: &Hdr, family: u8, p: &[u8]) -> Result<DumpStart, KernelError> {
    if u16::from(family) != AF_UNSPEC {
        return DumpStart::empty();
    }
    const MAX_FANOUT: usize = 8;
    let mut dumpits: [Option<RtnlDumpStartFn>; MAX_FANOUT] = [None; MAX_FANOUT];
    let mut count = 0;
    {
        let table = RTNL_HANDLERS.read();
        for entry in table.iter().flatten() {
            if entry.family != AF_UNSPEC
                && entry.msg_type == h.ty
                && let Some(dumpit) = entry.dumpit
            {
                assert!(
                    count < MAX_FANOUT,
                    "rtnl dump_all fan-out exceeded {MAX_FANOUT}"
                );
                dumpits[count] = Some(dumpit);
                count += 1;
            }
        }
    }
    let mut cursors: Vec<Box<dyn DumpCursor>> = Vec::new();
    let mut flags = NLM_F_MULTI;
    for dumpit in dumpits[..count].iter().flatten() {
        let start = dumpit(sk, h, family, p)?;
        if start.is_err {
            return Ok(start);
        }
        flags |= start.flags;
        cursors
            .try_reserve(1)
            .map_err(|_| KernelError::OutOfMemory)?;
        cursors.push(start.cursor);
    }
    if cursors.is_empty() {
        DumpStart::empty()
    } else if cursors.len() == 1
        && let Some(cursor) = cursors.pop()
    {
        Ok(DumpStart {
            cursor,
            flags,
            is_err: false,
        })
    } else {
        Ok(DumpStart {
            cursor: try_box(MultiFamilyCursor { cursors, idx: 0 })?,
            flags,
            is_err: false,
        })
    }
}

/// Register core rtnetlink handlers (links, neighbours, FIB rules, and
/// generic `AF_UNSPEC` dump fan-out entries).
pub fn init() {
    rtnl_register_many(&[
        // Links (family-agnostic)
        rtnl_handler(
            AF_UNSPEC,
            RTM_NEWLINK,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(link::newlink),
            None,
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_DELLINK,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(link::dellink),
            None,
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_GETLINK,
            None,
            RTNL_FLAG_NONE,
            Some(link::getlink),
            Some(link::dump_start),
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_SETLINK,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(link::setlink),
            None,
        ),
        // Generic AF_UNSPEC dump fan-out for multi-family message types
        rtnl_handler(
            AF_UNSPEC,
            RTM_GETADDR,
            None,
            RTNL_FLAG_NONE,
            None,
            Some(dump_all),
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_GETROUTE,
            None,
            RTNL_FLAG_NONE,
            None,
            Some(dump_all),
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_GETNETCONF,
            None,
            RTNL_FLAG_EXACT_FAMILY,
            None,
            Some(dump_all),
        ),
        // Neighbours (ARP + NDP)
        rtnl_handler(
            AF_UNSPEC,
            RTM_NEWNEIGH,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(neigh::newneigh),
            None,
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_DELNEIGH,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(neigh::delneigh),
            None,
        ),
        rtnl_handler(
            AF_INET,
            RTM_GETNEIGH,
            None,
            RTNL_FLAG_NONE,
            Some(neigh::getneigh),
            Some(neigh::dump_start_v4),
        ),
        rtnl_handler(
            AF_INET6,
            RTM_GETNEIGH,
            None,
            RTNL_FLAG_NONE,
            Some(neigh::getneigh),
            Some(neigh::dump_start_v6),
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_GETNEIGH,
            None,
            RTNL_FLAG_NONE,
            Some(neigh::getneigh),
            Some(dump_all),
        ),
        // FIB rules (IPv4 + IPv6)
        rtnl_handler(
            AF_UNSPEC,
            RTM_NEWRULE,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(rule::newrule),
            None,
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_DELRULE,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(rule::delrule),
            None,
        ),
        rtnl_handler(
            AF_INET,
            RTM_GETRULE,
            None,
            RTNL_FLAG_NONE,
            None,
            Some(rule::dump_start_v4),
        ),
        rtnl_handler(
            AF_INET6,
            RTM_GETRULE,
            None,
            RTNL_FLAG_NONE,
            None,
            Some(rule::dump_start_v6),
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_GETRULE,
            None,
            RTNL_FLAG_NONE,
            None,
            Some(dump_all),
        ),
        // Per-family handlers (temporarily registered here until moved to inet/ and inet6/)
        rtnl_handler(
            AF_INET,
            RTM_NEWADDR,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(addr::newaddr),
            None,
        ),
        rtnl_handler(
            AF_INET,
            RTM_DELADDR,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(addr::deladdr),
            None,
        ),
        rtnl_handler(
            AF_INET,
            RTM_GETADDR,
            None,
            RTNL_FLAG_NONE,
            None,
            Some(addr::dump_start_v4),
        ),
        rtnl_handler(
            AF_INET6,
            RTM_NEWADDR,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(addr::newaddr6),
            None,
        ),
        rtnl_handler(
            AF_INET6,
            RTM_DELADDR,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(addr::deladdr6),
            None,
        ),
        rtnl_handler(
            AF_INET6,
            RTM_GETADDR,
            None,
            RTNL_FLAG_NONE,
            None,
            Some(addr::dump_start_v6),
        ),
        rtnl_handler(
            AF_INET,
            RTM_NEWROUTE,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(route::newroute),
            None,
        ),
        rtnl_handler(
            AF_INET,
            RTM_DELROUTE,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(route::delroute),
            None,
        ),
        rtnl_handler(
            AF_INET,
            RTM_GETROUTE,
            None,
            RTNL_FLAG_NONE,
            Some(route::getroute),
            Some(route::dump_start_v4),
        ),
        rtnl_handler(
            AF_INET6,
            RTM_NEWROUTE,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(route::newroute6),
            None,
        ),
        rtnl_handler(
            AF_INET6,
            RTM_DELROUTE,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(route::delroute6),
            None,
        ),
        rtnl_handler(
            AF_INET6,
            RTM_GETROUTE,
            None,
            RTNL_FLAG_NONE,
            Some(route::getroute6),
            Some(route::dump_start_v6),
        ),
        rtnl_handler(
            AF_INET,
            RTM_GETNETCONF,
            None,
            RTNL_FLAG_NONE,
            Some(netconf::getnetconf4),
            Some(netconf::dump_start_v4),
        ),
        rtnl_handler(
            AF_INET6,
            RTM_GETNETCONF,
            None,
            RTNL_FLAG_NONE,
            Some(netconf::getnetconf6),
            Some(netconf::dump_start_v6),
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_NEWNEXTHOP,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(nexthop::newnexthop),
            None,
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_DELNEXTHOP,
            Some(CAP_NET_ADMIN),
            RTNL_FLAG_NONE,
            Some(nexthop::delnexthop),
            None,
        ),
        rtnl_handler(
            AF_UNSPEC,
            RTM_GETNEXTHOP,
            None,
            RTNL_FLAG_NONE,
            Some(nexthop::getnexthop),
            Some(nexthop::dump_start),
        ),
    ]);

    rtnl_af_register(
        AF_INET,
        RtnlAfOps {
            validate_link_af: crate::net::inet::devconf::validate_link_af,
            set_link_af: crate::net::inet::devconf::set_link_af,
        },
    );
    rtnl_af_register(
        AF_INET6,
        RtnlAfOps {
            validate_link_af: |b, _ext| crate::net::inet6::rtnetlink::validate_link_af6(b),
            set_link_af: |_r, _net, dev, b, _ext| {
                crate::net::inet6::rtnetlink::set_link_af6(dev, b)
            },
        },
    );
}

/// Process a buffer of requests sent to the kernel (Linux
/// `netlink_rcv_skb` + `rtnetlink_rcv_msg`).
pub fn rcv(sk: &Arc<NlSock>, data: &[u8], explicit: bool, _creds: &Creds) {
    rcv_skb(sk, data, |h, msg, ext| {
        rcv_msg(sk, h, &msg[NLMSG_HDRLEN..], explicit, ext)
    });
}

/// One request: permission check, then table-driven `dumpit` or `doit`.
/// Returns `Ok(true)` if a dump was started, `Ok(false)` for a normal request.
#[inline(never)]
fn rcv_msg(
    sk: &Arc<NlSock>,
    h: &Hdr,
    p: &[u8],
    explicit: bool,
    ext: &ExtAck,
) -> Result<bool, KernelError> {
    if h.ty > RTM_MAX {
        crate::trace::compat::netlink(NETLINK_ROUTE, h.ty);
        return Err(KernelError::OperationNotSupported);
    }
    // All messages carry at least the family byte
    let Some(&family) = p.first() else {
        return Ok(false);
    };
    let kind = (h.ty - RTM_BASE) & 3;
    const KIND_GET: u16 = 2;
    if kind != KIND_GET && !sk.net_capable(CAP_NET_ADMIN, explicit) {
        return Err(KernelError::NotPermitted);
    }
    if kind == KIND_GET && h.flags & NLM_F_DUMP != 0 {
        let Some((entry, dumpit)) = lookup_handler(u16::from(family), h.ty, |h| h.dumpit) else {
            crate::trace::compat::netlink(NETLINK_ROUTE, h.ty);
            return Err(KernelError::OperationNotSupported);
        };
        if let Some(cap) = entry.cap_needed
            && !sk.net_capable(cap, explicit)
        {
            return Err(KernelError::NotPermitted);
        }
        let start = dumpit(sk, h, family, p)?;
        let cb = RtDump::new(start.cursor, start.flags, h.seq, sk.portid());
        sk.dump_start(try_box(cb)?, h.seq)?;
        return Ok(true);
    }
    let Some((entry, doit)) = lookup_handler(u16::from(family), h.ty, |h| h.doit) else {
        crate::trace::compat::netlink(NETLINK_ROUTE, h.ty);
        return Err(KernelError::OperationNotSupported);
    };
    if let Some(cap) = entry.cap_needed
        && !sk.net_capable(cap, explicit)
    {
        return Err(KernelError::NotPermitted);
    }
    let nl = NlInfo {
        portid: sk.portid(),
        seq: h.seq,
        report: h.flags & NLM_F_ECHO != 0,
    };
    doit(sk, h, p, nl, ext)?;
    Ok(false)
}

/// Where a dump goes on (Linux `cb->ctx`): the key of the object its next
/// part begins with, in ascending order of the walk, and the index among
/// those of one key.
pub(crate) type DumpPos = ([u32; 4], usize);

/// Shared state passed to each [`DumpCursor::fill`] invocation.
pub(crate) struct DumpCtx {
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
    pub pos: DumpPos,
    /// `DumpCb::base_seq`
    pub base_seq: u32,
}

impl DumpCtx {
    pub fn new(flags: u16, seq: u32, pid: u32) -> Self {
        Self {
            flags,
            seq,
            pid,
            pos: DumpPos::default(),
            base_seq: 0,
        }
    }

    /// Put the objects of `items`, each with its key, from `self.pos` on into
    /// the part while they fit (Linux: a dump's fill meets EMSGSIZE, the
    /// part ends there and the next resumes at that object). `items` may
    /// be an RCU walk: nothing here allocates.
    pub fn take<T>(
        &mut self,
        nb: &mut NlBuf<'_>,
        items: impl IntoIterator<Item = ([u32; 4], T)>,
        f: impl Fn(&mut NlBuf<'_>, T) -> Result<(), KernelError>,
    ) -> Result<bool, KernelError> {
        let mut at = DumpPos::default();
        for (key, it) in items {
            at = if key == at.0 { at } else { (key, 0) };
            if at >= self.pos {
                let r = f(nb, it);
                if !fit(nb, r)? {
                    self.pos = at;
                    return Ok(false);
                }
            }
            at.1 += 1;
        }
        Ok(true)
    }
}

/// Per-object resumable rtnetlink dump cursor.
pub(crate) trait DumpCursor: Send {
    /// Fill `nb` with the next messages starting at `ctx.pos`. Returns
    /// `Ok(true)` when exhausted, `Ok(false)` when `nb` has no room left
    /// (with `ctx.pos` positioned at the next message to emit).
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError>;

    /// Optional extended ACK error string reported in `NLMSG_DONE`.
    fn ext_msg(&self) -> Option<&'static str> {
        None
    }
}

/// Initial state returned by a [`RtnlDumpStartFn`].
pub(crate) struct DumpStart {
    pub cursor: Box<dyn DumpCursor>,
    pub flags: u16,
    pub is_err: bool,
}

impl DumpStart {
    pub fn new<C: DumpCursor + 'static>(cursor: C, extra_flags: u16) -> Result<Self, KernelError> {
        Ok(Self {
            cursor: try_box(cursor)?,
            flags: NLM_F_MULTI | extra_flags,
            is_err: false,
        })
    }

    pub fn empty() -> Result<Self, KernelError> {
        Self::new(EmptyCursor, 0)
    }

    pub fn error(err: KernelError, msg: Option<&'static str>) -> Result<Self, KernelError> {
        Ok(Self {
            cursor: try_box(ErrorCursor { err, msg })?,
            flags: NLM_F_MULTI,
            is_err: true,
        })
    }

    pub fn bad(err: KernelError, msg: &'static str) -> Result<Self, KernelError> {
        Self::error(err, Some(msg))
    }
}

/// Cursor that produces no messages.
pub(crate) struct EmptyCursor;

impl DumpCursor for EmptyCursor {
    fn fill(
        &mut self,
        _: &NlSock,
        _: &mut NlBuf<'_>,
        _: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        Ok(true)
    }
}

/// Cursor that terminates immediately with an errno and optional extack message
/// in `NLMSG_DONE` (used when strict dump request validation fails).
pub(crate) struct ErrorCursor {
    err: KernelError,
    msg: Option<&'static str>,
}

impl DumpCursor for ErrorCursor {
    fn fill(
        &mut self,
        _: &NlSock,
        _: &mut NlBuf<'_>,
        _: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        Err(self.err)
    }

    fn ext_msg(&self) -> Option<&'static str> {
        self.msg
    }
}

/// Chains per-family cursors sequentially for generic `AF_UNSPEC` dumps.
struct MultiFamilyCursor {
    cursors: Vec<Box<dyn DumpCursor>>,
    idx: usize,
}

impl DumpCursor for MultiFamilyCursor {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        while self.idx < self.cursors.len() {
            if !self.cursors[self.idx].fill(sk, nb, ctx)? {
                return Ok(false);
            }
            self.idx += 1;
            ctx.pos = DumpPos::default();
        }
        Ok(true)
    }

    fn ext_msg(&self) -> Option<&'static str> {
        self.cursors.get(self.idx).and_then(|c| c.ext_msg())
    }
}

/// Shared device + "all" + "default" netconf dump iteration for IPv4/IPv6.
pub(crate) fn fill_netconf_dev<C>(
    net: &NetNamespace,
    nb: &mut NlBuf<'_>,
    ctx: &mut DumpCtx,
    dev_cnf: impl Fn(&NetDevice) -> &C,
    all_cnf: &C,
    dflt_cnf: &C,
    emit: impl Fn(&mut NlBuf<'_>, i32, &C) -> Result<(), KernelError>,
) -> Result<bool, KernelError> {
    let g = crate::sync::rcu::read_lock();
    let devs = net.devices_rcu(&g).map(|d| {
        let i = d.ifindex();
        ([i, 0, 0, 0], (i.cast_signed(), dev_cnf(d)))
    });
    let fixed = [
        ([u32::MAX, 0, 0, 0], (NETCONFA_IFINDEX_ALL, all_cnf)),
        ([u32::MAX, 1, 0, 0], (NETCONFA_IFINDEX_DEFAULT, dflt_cnf)),
    ];
    ctx.take(nb, devs.chain(fixed), |nb, (ifindex, c)| {
        emit(nb, ifindex, c)
    })
}

/// The [`DumpCb`] of every rtnetlink dump: it drives a boxed [`DumpCursor`].
struct RtDump {
    cursor: Box<dyn DumpCursor>,
    ctx: DumpCtx,
}

impl RtDump {
    fn new(cursor: Box<dyn DumpCursor>, flags: u16, seq: u32, pid: u32) -> Self {
        Self {
            cursor,
            ctx: DumpCtx::new(flags, seq, pid),
        }
    }
}

impl DumpCb for RtDump {
    fn fill(&mut self, sk: &NlSock, nb: &mut NlBuf<'_>) -> Result<bool, KernelError> {
        self.cursor.fill(sk, nb, &mut self.ctx)
    }

    fn base_seq(&self) -> u32 {
        self.ctx.base_seq
    }

    fn ext_msg(&self) -> Option<&'static str> {
        self.cursor.ext_msg()
    }
}

/// Send a single unicast reply to `sk`.
pub(crate) fn reply(sk: &NlSock, data: Vec<u8>) {
    sk.unicast(kernel_skb(data, 0));
}

/// Send a notification to `group`, and back to the requester when it
/// asked (`NLM_F_ECHO`; Linux `rtnl_notify` -> `nlmsg_notify`).
pub fn rtnl_notify(net: &NetNamespace, data: Vec<u8>, group: u32, nl: NlInfo) {
    // Linux rtnl_notify(GFP_KERNEL): no lock held here
    let skb = kernel_skb(data, group);
    notify(net, NETLINK_ROUTE, skb, nl.portid, nl.report, Gfp::KERNEL);
}

/// A message of at most `size` bytes that `fill` writes.
pub(crate) fn sized_msg(
    size: usize,
    fill: impl FnOnce(&mut NlBuf<'_>) -> Result<(), KernelError>,
) -> Result<Vec<u8>, KernelError> {
    let mut v = nlmsg_new(size).map_err(|_| KernelError::NoBufferSpace)?;
    fill(&mut NlBuf::new(&mut v, size))?;
    Ok(v)
}

/// `rtnl_notify` a message, or tell `group` that one is missing (Linux
/// `rtnl_set_sk_err`).
pub(crate) fn rtnl_announce(
    net: &NetNamespace,
    m: Result<Vec<u8>, KernelError>,
    group: u32,
    nl: NlInfo,
) {
    match m {
        Ok(v) => rtnl_notify(net, v, group, nl),
        Err(e) => super::set_err(net, NETLINK_ROUTE, group, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::netlink::attr::msg_size;

    #[test]
    fn rtnl_handlers_table_well_formed() {
        init();
        let table = RTNL_HANDLERS.read();
        let entries: Vec<RtnlHandler> = table.iter().flatten().copied().collect();
        drop(table);
        assert!(!entries.is_empty());
        for (i, a) in entries.iter().enumerate() {
            assert!(
                a.msg_type >= RTM_BASE && a.msg_type <= RTM_MAX,
                "handler {i} has out-of-range msg_type {}",
                a.msg_type
            );
            assert!(
                a.doit.is_some() || a.dumpit.is_some(),
                "handler ({}, {}) has neither doit nor dumpit",
                a.family,
                a.msg_type
            );
            let is_get = ((a.msg_type - RTM_BASE) & 3) == 2;
            if is_get {
                assert!(
                    a.cap_needed.is_none(),
                    "GET handler ({}, {}) should not require capability",
                    a.family,
                    a.msg_type
                );
            } else {
                assert_eq!(
                    a.cap_needed,
                    Some(CAP_NET_ADMIN),
                    "mutating handler ({}, {}) must require CAP_NET_ADMIN",
                    a.family,
                    a.msg_type
                );
            }
            for b in &entries[i + 1..] {
                assert!(
                    !(a.family == b.family && a.msg_type == b.msg_type),
                    "duplicate RTNL_HANDLERS entry for (family={}, msg_type={})",
                    a.family,
                    a.msg_type
                );
            }
        }
    }

    #[test]
    fn rtnl_handlers_dispatch_v4_v6_and_fallback() {
        init();
        let doit = |fam, ty| lookup_handler(fam, ty, |h| h.doit);
        let dumpit = |fam, ty| lookup_handler(fam, ty, |h| h.dumpit);

        // AF_INET vs AF_INET6 have distinct doit and dumpit handlers for ADDR/ROUTE/NETCONF.
        for ty in [
            RTM_NEWADDR,
            RTM_DELADDR,
            RTM_NEWROUTE,
            RTM_DELROUTE,
            RTM_GETROUTE,
            RTM_GETNETCONF,
        ] {
            let (h4, f4) = doit(AF_INET, ty).expect("AF_INET doit");
            let (h6, f6) = doit(AF_INET6, ty).expect("AF_INET6 doit");
            assert_eq!(h4.family, AF_INET);
            assert_eq!(h6.family, AF_INET6);
            assert_ne!(
                f4 as usize, f6 as usize,
                "AF_INET and AF_INET6 should route to distinct doit handlers for {ty}"
            );
            // Unknown family must not fall back for family-specific doits.
            assert!(doit(99, ty).is_none());
        }

        // GETADDR and GETRULE are dump-only.
        for ty in [RTM_GETADDR, RTM_GETRULE] {
            assert!(doit(AF_INET, ty).is_none());
            assert!(doit(AF_INET6, ty).is_none());
            assert!(doit(AF_UNSPEC, ty).is_none());
            assert!(dumpit(AF_INET, ty).is_some());
            assert!(dumpit(AF_INET6, ty).is_some());
            assert!(dumpit(AF_UNSPEC, ty).is_some());
            assert!(dumpit(99, ty).is_some());
        }

        // RTM_GETNETCONF dump supports AF_INET, AF_INET6, and exact AF_UNSPEC,
        // but rejects unknown families and AF_UNSPEC doit.
        assert!(doit(AF_UNSPEC, RTM_GETNETCONF).is_none());
        assert!(dumpit(AF_UNSPEC, RTM_GETNETCONF).is_some());
        assert!(dumpit(AF_INET, RTM_GETNETCONF).is_some());
        assert!(dumpit(AF_INET6, RTM_GETNETCONF).is_some());
        assert!(dumpit(99, RTM_GETNETCONF).is_none());

        // Links and nexthops use AF_UNSPEC fallback for any family.
        for ty in [
            RTM_NEWLINK,
            RTM_DELLINK,
            RTM_GETLINK,
            RTM_SETLINK,
            RTM_NEWNEXTHOP,
            RTM_DELNEXTHOP,
            RTM_GETNEXTHOP,
        ] {
            assert_eq!(doit(AF_INET, ty).unwrap().0.family, AF_UNSPEC);
            assert_eq!(doit(AF_INET6, ty).unwrap().0.family, AF_UNSPEC);
        }
        assert_eq!(dumpit(AF_INET, RTM_GETLINK).unwrap().0.family, AF_UNSPEC);
        assert_eq!(
            dumpit(AF_INET6, RTM_GETNEXTHOP).unwrap().0.family,
            AF_UNSPEC
        );
    }

    #[test]
    fn multi_family_cursor_resumes_across_parts() {
        struct SliceCursor(&'static [u32]);

        impl DumpCursor for SliceCursor {
            fn fill(
                &mut self,
                _: &NlSock,
                nb: &mut NlBuf<'_>,
                ctx: &mut DumpCtx,
            ) -> Result<bool, KernelError> {
                let (flags, seq, pid) = (ctx.flags, ctx.seq, ctx.pid);
                ctx.take(nb, self.0.iter().map(|&v| ([v, 0, 0, 0], v)), |nb, v| {
                    let m = nb.msg_put(RTM_NEWADDR, flags, seq, pid, &v.to_ne_bytes())?;
                    nb.msg_end(m);
                    Ok(())
                })
            }
        }

        crate::net::core::netns::net_ns_init();
        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let sk = NlSock::test_subscribe(net, NETLINK_ROUTE, 0);
        let mut cursor = MultiFamilyCursor {
            cursors: alloc::vec![
                Box::new(SliceCursor(&[10, 20, 30])),
                Box::new(SliceCursor(&[1, 2])),
            ],
            idx: 0,
        };
        let mut ctx = DumpCtx::new(NLM_F_MULTI, 7, 1);
        let one_msg = msg_size(4);
        let cap = one_msg * 2;
        let mut seen = Vec::new();

        loop {
            let mut buf = nlmsg_new(cap).unwrap();
            let mut nb = NlBuf::new(&mut buf, cap);
            let done = cursor.fill(&sk, &mut nb, &mut ctx).unwrap();
            let mut off = 0;
            while off < buf.len() {
                let h = Hdr::parse(&buf[off..]).unwrap();
                let payload = &buf[off + NLMSG_HDRLEN..off + h.len as usize];
                seen.push(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
                off += super::attr::align(h.len as usize);
            }
            if done {
                break;
            }
        }

        assert_eq!(seen, alloc::vec![10, 20, 30, 1, 2]);
        sk.test_close();
    }
}
