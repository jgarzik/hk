//! NETLINK_GENERIC (Linux net/netlink/genetlink.c): the families, by
//! name and number, their requests checked against each operation's
//! policy, and the controller family `nlctrl` that tells of them

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

use super::attr::{Attrs, Hdr, NLA_F_NESTED, NLMSG_HDRLEN, NlBuf, NlMsg, nlmsg_new};
use super::policy::{Kind, LIBERAL, Policy, PolicyList, STRICT, table};
use super::{
    Creds, DumpCb, ExtAck, NLM_F_ACK, NLM_F_DUMP, NLM_F_ECHO, NLM_F_MULTI, NLM_F_REQUEST,
    NLMSG_MIN_TYPE, NlSock, fit, kernel_skb, rcv_skb,
};
use crate::sync::RwSem;
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;

/// Generic netlink header length (`sizeof(struct genlmsghdr)`)
pub const GENL_HDRLEN: usize = 4;

// Family numbers (Linux include/uapi/linux/genetlink.h)
pub const GENL_ID_CTRL: u16 = NLMSG_MIN_TYPE;
const GENL_START_ALLOC: u16 = NLMSG_MIN_TYPE + 3;
const GENL_MAX_ID: u16 = 1023;
const GENL_NAMSIZ: u16 = 16;

// Operation flags (Linux GENL_*)
const GENL_CMD_CAP_DO: u32 = 0x02;
const GENL_CMD_CAP_DUMP: u32 = 0x04;
const GENL_CMD_CAP_HASPOL: u32 = 0x08;
/// CAP_NET_ADMIN in the socket's namespace
pub const GENL_UNS_ADMIN_PERM: u32 = 0x10;

// Controller commands (Linux CTRL_CMD_*)
const CTRL_CMD_NEWFAMILY: u8 = 1;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_CMD_GETPOLICY: u8 = 10;

// Controller attributes (Linux CTRL_ATTR_*)
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;
const CTRL_ATTR_HDRSIZE: u16 = 4;
const CTRL_ATTR_MAXATTR: u16 = 5;
const CTRL_ATTR_OPS: u16 = 6;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_POLICY: u16 = 8;
const CTRL_ATTR_OP_POLICY: u16 = 9;
const CTRL_ATTR_OP: u16 = 10;

const CTRL_ATTR_OP_ID: u16 = 1;
const CTRL_ATTR_OP_FLAGS: u16 = 2;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;
const CTRL_ATTR_POLICY_DO: u16 = 1;
const CTRL_ATTR_POLICY_DUMP: u16 = 2;

/// Parsed `struct genlmsghdr`
#[derive(Clone, Copy, Debug)]
pub struct GenlHdr {
    pub cmd: u8,
    pub version: u8,
    pub reserved: u16,
}

impl GenlHdr {
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < GENL_HDRLEN {
            return None;
        }
        Some(Self {
            cmd: b[0],
            version: b[1],
            reserved: u16::from_ne_bytes([b[2], b[3]]),
        })
    }

    pub fn to_bytes(self) -> [u8; 4] {
        let r = self.reserved.to_ne_bytes();
        [self.cmd, self.version, r[0], r[1]]
    }
}

/// One command (Linux struct genl_ops): the policy of its plain
/// request and of its dump; None: there is no such request
#[derive(Clone, Copy)]
pub struct GenlOp {
    pub cmd: u8,
    /// GENL_UNS_ADMIN_PERM or 0
    pub flags: u32,
    pub doit: Option<&'static Policy>,
    pub dumpit: Option<&'static Policy>,
    /// How strictly a plain request's attributes are checked (a dump's
    /// always are STRICT)
    pub level: u8,
}

impl GenlOp {
    /// The flags as told to user space
    fn caps(&self) -> u32 {
        let cap = |p: Option<_>, c| {
            if p.is_some() {
                c | GENL_CMD_CAP_HASPOL
            } else {
                0
            }
        };
        self.flags | cap(self.doit, GENL_CMD_CAP_DO) | cap(self.dumpit, GENL_CMD_CAP_DUMP)
    }
}

/// A request whose attributes passed the operation's policy (Linux
/// struct genl_info)
pub struct GenlInfo<'a> {
    pub sk: &'a Arc<NlSock>,
    pub h: &'a Hdr,
    pub cmd: u8,
    pub attrs: Attrs<'a>,
    pub ext: &'a ExtAck,
}

impl GenlInfo<'_> {
    pub fn is_dump(&self) -> bool {
        self.h.flags & NLM_F_DUMP == NLM_F_DUMP
    }
}

/// true: a dump was started
pub type GenlDispatch = fn(&GenlInfo<'_>) -> Result<bool, KernelError>;

/// Linux struct genl_family
pub struct GenlFamily {
    pub name: &'static str,
    pub version: u8,
    /// Commands from this one on must leave the reserved bits 0
    pub resv_start_op: u8,
    pub ops: &'static [GenlOp],
    pub mcast_groups: &'static [&'static str],
    pub dispatch: GenlDispatch,
    /// Its number and its first group's, given by `register`
    id: AtomicU16,
    mcgrp_offset: AtomicU32,
}

impl GenlFamily {
    pub const fn new(
        name: &'static str,
        version: u8,
        resv_start_op: u8,
        ops: &'static [GenlOp],
        mcast_groups: &'static [&'static str],
        dispatch: GenlDispatch,
    ) -> Self {
        Self {
            name,
            version,
            resv_start_op,
            ops,
            mcast_groups,
            dispatch,
            id: AtomicU16::new(0),
            mcgrp_offset: AtomicU32::new(0),
        }
    }

    /// The number, constant once the family can be found
    pub fn id(&self) -> u16 {
        self.id.load(Ordering::Relaxed)
    }

    /// Its `i`th multicast group
    pub fn group(&self, i: usize) -> u32 {
        self.mcgrp_offset.load(Ordering::Relaxed) + i as u32
    }

    /// Begin a message of this family (Linux genlmsg_put)
    pub fn put(
        &self,
        nb: &mut NlBuf<'_>,
        (pid, seq): (u32, u32),
        flags: u16,
        cmd: u8,
    ) -> Result<NlMsg, KernelError> {
        let h = GenlHdr {
            cmd,
            version: self.version,
            reserved: 0,
        };
        nb.msg_put(self.id(), flags, seq, pid, &h.to_bytes())
    }

    fn op(&self, cmd: u32) -> Option<&'static GenlOp> {
        self.ops.iter().find(|o| u32::from(o.cmd) == cmd)
    }
}

/// The families, by number, and the groups taken (Linux genl_fam_idr
/// and mc_groups, under cb_lock)
struct Families {
    v: Vec<&'static GenlFamily>,
    groups: u64,
}

/// Families are never unregistered, so what is found stays after the
/// lock is dropped
static FAMILIES: RwSem<Families> = RwSem::new(Families {
    v: Vec::new(),
    // 0 and 1, and those of numbers with a fixed family
    groups: 0x3 | 0x7 << GENL_ID_CTRL,
});

/// `n` free groups in a row; the socket has 64
fn free_groups(used: u64, n: usize) -> Option<u32> {
    let want = 1u64.checked_shl(n as u32)?.wrapping_sub(1);
    (0..=64 - n as u32).find(|&i| used & (want << i) == 0)
}

/// Linux genl_register_family
pub fn register(fam: &'static GenlFamily) -> Result<(), KernelError> {
    let mut f = FAMILIES.write();
    if f.v.iter().any(|o| o.name == fam.name) {
        return Err(KernelError::AlreadyExists);
    }
    let (id, first) = if core::ptr::eq(fam, &raw const CTRL_FAMILY) {
        (GENL_ID_CTRL, GENL_ID_CTRL.into())
    } else {
        let last = f.v.last().map_or(0, |o| o.id());
        let n = fam.mcast_groups.len();
        let first = free_groups(f.groups, n).ok_or(KernelError::OutOfMemory)?;
        f.groups |= ((1 << n) - 1) << first;
        ((last + 1).max(GENL_START_ALLOC), first)
    };
    if id > GENL_MAX_ID {
        return Err(KernelError::NoSpace);
    }
    f.v.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
    fam.id.store(id, Ordering::Relaxed);
    fam.mcgrp_offset.store(first, Ordering::Relaxed);
    f.v.push(fam);
    Ok(())
}

/// Register the controller, before any other family (Linux genl_init)
pub fn init() {
    register(&CTRL_FAMILY).expect("the first family");
}

fn find(f: impl Fn(&GenlFamily) -> bool) -> Option<&'static GenlFamily> {
    FAMILIES.read().v.iter().copied().find(|x| f(x))
}

/// A family owns multicast group `group` (Linux genl_bind)
pub fn owns_group(group: u32) -> bool {
    find(|f| (0..f.mcast_groups.len()).any(|i| f.group(i) == group)).is_some()
}

// ============================================================================
// Requests
// ============================================================================

/// Kernel receiver for NETLINK_GENERIC (Linux genl_rcv)
pub fn rcv(sk: &Arc<NlSock>, data: &[u8], explicit: bool, _creds: &Creds) {
    rcv_skb(sk, data, |h, msg, ext| rcv_msg(sk, h, msg, explicit, ext));
}

/// Linux genl_header_check
fn header_check(fam: &GenlFamily, h: &Hdr, gh: GenlHdr, ext: &ExtAck) -> Result<(), KernelError> {
    if gh.cmd < fam.resv_start_op {
        return Ok(());
    }
    if gh.reserved != 0 {
        ext.msg("genlmsghdr.reserved field is not 0");
        return Err(KernelError::InvalidArgument);
    }
    let dump = if h.flags & NLM_F_DUMP == NLM_F_DUMP {
        NLM_F_DUMP
    } else {
        0
    };
    if h.flags & !(dump | NLM_F_REQUEST | NLM_F_ACK | NLM_F_ECHO) != 0 {
        ext.msg("ambiguous or reserved bits set in nlmsg_flags");
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Linux genl_family_rcv_msg
fn rcv_msg(
    sk: &Arc<NlSock>,
    h: &Hdr,
    msg: &[u8],
    explicit: bool,
    ext: &ExtAck,
) -> Result<bool, KernelError> {
    let fam = find(|f| f.id() == h.ty).ok_or(KernelError::NotFound)?;
    let p = &msg[NLMSG_HDRLEN..];
    let gh = GenlHdr::parse(p).ok_or(KernelError::InvalidArgument)?;
    header_check(fam, h, gh, ext)?;
    let dump = h.flags & NLM_F_DUMP == NLM_F_DUMP;
    let op = fam.op(gh.cmd.into());
    let (pol, level) = match op {
        Some(o) if dump => (o.dumpit, STRICT),
        Some(o) => (o.doit, o.level),
        None => (None, STRICT),
    };
    let (Some(op), Some(pol)) = (op, pol) else {
        return Err(KernelError::OperationNotSupported);
    };
    if op.flags & GENL_UNS_ADMIN_PERM != 0 && !sk.net_capable(crate::task::CAP_NET_ADMIN, explicit)
    {
        return Err(KernelError::NotPermitted);
    }
    (fam.dispatch)(&GenlInfo {
        sk,
        h,
        cmd: gh.cmd,
        attrs: Attrs::checked(&p[GENL_HDRLEN..], pol, level, ext)?,
        ext,
    })
}

// ============================================================================
// The controller
// ============================================================================

static FAMILY_POLICY: Policy = Policy::new(&table::<{ CTRL_ATTR_FAMILY_NAME as usize + 1 }>(&[
    (CTRL_ATTR_FAMILY_ID, Kind::U16),
    (CTRL_ATTR_FAMILY_NAME, Kind::NulStr(GENL_NAMSIZ - 1)),
]));

static POLICY_POLICY: Policy = Policy::new(&table::<{ CTRL_ATTR_OP as usize + 1 }>(&[
    (CTRL_ATTR_FAMILY_ID, Kind::U16),
    (CTRL_ATTR_FAMILY_NAME, Kind::NulStr(GENL_NAMSIZ - 1)),
    (CTRL_ATTR_OP, Kind::U32),
]));

static CTRL_OPS: &[GenlOp] = &[
    GenlOp {
        cmd: CTRL_CMD_GETFAMILY,
        flags: 0,
        doit: Some(&FAMILY_POLICY),
        dumpit: Some(&FAMILY_POLICY),
        level: LIBERAL,
    },
    GenlOp {
        cmd: CTRL_CMD_GETPOLICY,
        flags: 0,
        doit: None,
        dumpit: Some(&POLICY_POLICY),
        level: STRICT,
    },
];

static CTRL_FAMILY: GenlFamily = GenlFamily::new(
    "nlctrl",
    2,
    CTRL_CMD_GETPOLICY + 1,
    CTRL_OPS,
    &["notify"],
    ctrl_dispatch,
);

/// Room for a family's description
const FAMILY_MSG: usize = 4096;

fn ctrl_dispatch(r: &GenlInfo<'_>) -> Result<bool, KernelError> {
    let to = (r.sk.portid(), r.h.seq);
    if !r.is_dump() {
        let fam = family_of(r)?;
        let mut v = nlmsg_new(FAMILY_MSG)?;
        fill_info(&mut NlBuf::new(&mut v, FAMILY_MSG), fam, to, 0)?;
        r.sk.unicast(kernel_skb(v, 0));
        return Ok(false);
    }
    let cb: Box<dyn DumpCb> = if r.cmd == CTRL_CMD_GETFAMILY {
        try_box(CtrlDump { idx: 0, to })?
    } else {
        try_box(PolicyDump::new(r, to)?)?
    };
    r.sk.dump_start(cb, r.h.seq)?;
    Ok(true)
}

/// The family a request names; with both attributes the name counts
/// (Linux ctrl_getfamily)
fn family_of(r: &GenlInfo<'_>) -> Result<&'static GenlFamily, KernelError> {
    let found = if let Some(n) = r.attrs.str(CTRL_ATTR_FAMILY_NAME, GENL_NAMSIZ.into())? {
        find(|f| f.name == n)
    } else if let Some(id) = r.attrs.u16(CTRL_ATTR_FAMILY_ID)? {
        find(|f| f.id() == id)
    } else {
        return Err(KernelError::InvalidArgument);
    };
    found.ok_or(KernelError::NotFound)
}

/// Describe `fam` (Linux ctrl_fill_info)
fn fill_info(
    nb: &mut NlBuf<'_>,
    fam: &GenlFamily,
    to: (u32, u32),
    flags: u16,
) -> Result<(), KernelError> {
    let m = CTRL_FAMILY.put(nb, to, flags, CTRL_CMD_NEWFAMILY)?;
    let r = fill_family(nb, fam);
    nb.msg_close(m, r)
}

fn fill_family(nb: &mut NlBuf<'_>, fam: &GenlFamily) -> Result<(), KernelError> {
    nb.put_str(CTRL_ATTR_FAMILY_NAME, fam.name)?;
    nb.put_u16(CTRL_ATTR_FAMILY_ID, fam.id())?;
    nb.put_u32(CTRL_ATTR_VERSION, fam.version.into())?;
    nb.put_u32(CTRL_ATTR_HDRSIZE, 0)?;
    // Each operation has its own policy
    nb.put_u32(CTRL_ATTR_MAXATTR, 0)?;
    let ops = nb.nest_start(CTRL_ATTR_OPS)?;
    for (i, op) in (1..).zip(fam.ops) {
        let n = nb.nest_start(i)?;
        nb.put_u32(CTRL_ATTR_OP_ID, op.cmd.into())?;
        nb.put_u32(CTRL_ATTR_OP_FLAGS, op.caps())?;
        nb.nest_end(n)?;
    }
    nb.nest_end(ops)?;
    if fam.mcast_groups.is_empty() {
        return Ok(());
    }
    let groups = nb.nest_start(CTRL_ATTR_MCAST_GROUPS)?;
    for (i, name) in fam.mcast_groups.iter().enumerate() {
        let n = nb.nest_start(i as u16 + 1)?;
        nb.put_u32(CTRL_ATTR_MCAST_GRP_ID, fam.group(i))?;
        nb.put_str(CTRL_ATTR_MCAST_GRP_NAME, name)?;
        nb.nest_end(n)?;
    }
    nb.nest_end(groups)
}

struct CtrlDump {
    idx: usize,
    to: (u32, u32),
}

impl DumpCb for CtrlDump {
    fn fill(&mut self, _sk: &NlSock, nb: &mut NlBuf<'_>) -> Result<bool, KernelError> {
        loop {
            let Some(fam) = FAMILIES.read().v.get(self.idx).copied() else {
                return Ok(true);
            };
            let r = fill_info(nb, fam, self.to, NLM_F_MULTI);
            if !fit(nb, r)? {
                return Ok(false);
            }
            self.idx += 1;
        }
    }
}

/// CTRL_CMD_GETPOLICY: which policy each operation has, then the
/// policies (Linux struct ctrl_dump_policy_ctx)
struct PolicyDump {
    fam: &'static GenlFamily,
    to: (u32, u32),
    /// The operations still to tell of
    ops: &'static [GenlOp],
    list: PolicyList,
}

impl PolicyDump {
    /// Linux ctrl_dumppolicy_start
    fn new(r: &GenlInfo<'_>, to: (u32, u32)) -> Result<Self, KernelError> {
        // Here the number counts, not the name
        let fam = match r.attrs.u16(CTRL_ATTR_FAMILY_ID)? {
            Some(id) => find(|f| f.id() == id).ok_or(KernelError::NotFound)?,
            None => family_of(r)?,
        };
        let ops = match r.attrs.u32(CTRL_ATTR_OP)? {
            None => fam.ops,
            Some(cmd) => {
                let op = fam.op(cmd).ok_or_else(|| {
                    r.ext
                        .bad_attr(r.attrs.get(CTRL_ATTR_OP).unwrap_or_default());
                    KernelError::NotFound
                })?;
                core::slice::from_ref(op)
            }
        };
        let mut list = PolicyList::default();
        for p in ops.iter().flat_map(|o| [o.doit, o.dumpit]).flatten() {
            list.add(p)?;
        }
        Ok(Self { fam, to, ops, list })
    }

    /// One message, its body by `f` (Linux ctrl_dumppolicy_prep)
    fn msg(
        &mut self,
        nb: &mut NlBuf<'_>,
        f: impl FnOnce(&mut Self, &mut NlBuf<'_>) -> Result<(), KernelError>,
    ) -> Result<(), KernelError> {
        let m = CTRL_FAMILY.put(nb, self.to, NLM_F_MULTI, CTRL_CMD_GETPOLICY)?;
        let r = nb
            .put_u16(CTRL_ATTR_FAMILY_ID, self.fam.id())
            .and_then(|()| f(self, nb));
        nb.msg_close(m, r)
    }

    /// Linux ctrl_dumppolicy_put_op
    fn put_op(&self, nb: &mut NlBuf<'_>, op: &GenlOp) -> Result<(), KernelError> {
        let pol = nb.nest_start(CTRL_ATTR_OP_POLICY | NLA_F_NESTED)?;
        let n = nb.nest_start(u16::from(op.cmd) | NLA_F_NESTED)?;
        for (ty, p) in [
            (CTRL_ATTR_POLICY_DO, op.doit),
            (CTRL_ATTR_POLICY_DUMP, op.dumpit),
        ] {
            if let Some(i) = p.and_then(|p| self.list.index(p)) {
                nb.put_u32(ty, i)?;
            }
        }
        nb.nest_end(n)?;
        nb.nest_end(pol)
    }
}

impl DumpCb for PolicyDump {
    fn fill(&mut self, _sk: &NlSock, nb: &mut NlBuf<'_>) -> Result<bool, KernelError> {
        while let Some((op, rest)) = self.ops.split_first() {
            let r = self.msg(nb, |s, nb| s.put_op(nb, op));
            if !fit(nb, r)? {
                return Ok(false);
            }
            self.ops = rest;
        }
        while !self.list.finished() {
            let r = self.msg(nb, |s, nb| {
                let n = nb.nest_start(CTRL_ATTR_POLICY | NLA_F_NESTED)?;
                s.list.write(nb)?;
                nb.nest_end(n)
            });
            if !fit(nb, r)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::free_groups;

    #[test]
    fn groups_in_a_row() {
        let used = 0x3 | 0x7 << 16;
        assert_eq!(free_groups(used, 1), Some(2));
        assert_eq!(free_groups(used, 14), Some(2));
        assert_eq!(free_groups(used, 15), Some(19));
        assert_eq!(free_groups(used, 46), None);
        assert_eq!(free_groups(u64::MAX >> 1, 1), Some(63));
        assert_eq!(free_groups(u64::MAX, 1), None);
        assert_eq!(free_groups(0, 64), None);
    }
}
