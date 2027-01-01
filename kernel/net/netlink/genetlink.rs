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
const GENL_HDRLEN: usize = 4;

// Family numbers (Linux include/uapi/linux/genetlink.h)
const GENL_ID_CTRL: u16 = NLMSG_MIN_TYPE;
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

/// A dynamic generic netlink family registered by a loadable `.ko` module.
pub struct DynGenlFamily {
    pub name: alloc::string::String,
    pub version: u8,
    pub id: u16,
    pub mcgrp_offset: u32,
    pub ops: Vec<hk_abi::drv::HkGenlOp>,
    pub mcast_groups: Vec<alloc::string::String>,
    pub handler: hk_abi::drv::HkGenlHandlerFn,
    pub ctx: *mut core::ffi::c_void,
}

// SAFETY: module callback pointers stay valid until `unregister_dynamic`.
unsafe impl Send for DynGenlFamily {}
// SAFETY: handler synchronizes internally.
unsafe impl Sync for DynGenlFamily {}

#[derive(Clone)]
enum FamilyRef {
    Static(&'static GenlFamily),
    Dynamic(Arc<DynGenlFamily>),
}

impl FamilyRef {
    fn id(&self) -> u16 {
        match self {
            Self::Static(f) => f.id(),
            Self::Dynamic(f) => f.id,
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Static(f) => f.name,
            Self::Dynamic(f) => &f.name,
        }
    }

    fn version(&self) -> u8 {
        match self {
            Self::Static(f) => f.version,
            Self::Dynamic(f) => f.version,
        }
    }

    fn owns_group(&self, group: u32) -> bool {
        match self {
            Self::Static(f) => (0..f.mcast_groups.len()).any(|i| f.group(i) == group),
            Self::Dynamic(f) => {
                let n = f.mcast_groups.len() as u32;
                group >= f.mcgrp_offset && group < f.mcgrp_offset + n
            }
        }
    }
}

/// The families, by number, and the groups taken (Linux genl_fam_idr
/// and mc_groups, under cb_lock)
struct Families {
    v: Vec<FamilyRef>,
    groups: u64,
    next_id: u16,
}

static FAMILIES: RwSem<Families> = RwSem::new(Families {
    v: Vec::new(),
    // 0 and 1, and those of numbers with a fixed family
    groups: 0x3 | 0x7 << GENL_ID_CTRL,
    next_id: GENL_START_ALLOC,
});

/// `n` free groups in a row; the socket has 64
fn free_groups(used: u64, n: usize) -> Option<u32> {
    if n == 0 {
        return Some(0);
    }
    let want = 1u64.checked_shl(n as u32)?.wrapping_sub(1);
    (0..=64 - n as u32).find(|&i| used & (want << i) == 0)
}

/// Linux genl_register_family
pub fn register(fam: &'static GenlFamily) -> Result<(), KernelError> {
    let mut f = FAMILIES.write();
    if f.v.iter().any(|o| o.name() == fam.name) {
        return Err(KernelError::AlreadyExists);
    }
    let (id, first) = if core::ptr::eq(fam, &raw const CTRL_FAMILY) {
        (GENL_ID_CTRL, GENL_ID_CTRL.into())
    } else {
        let n = fam.mcast_groups.len();
        let first = free_groups(f.groups, n).ok_or(KernelError::OutOfMemory)?;
        if n > 0 {
            f.groups |= ((1u64 << n) - 1) << first;
        }
        let id = f.next_id;
        if id > GENL_MAX_ID {
            return Err(KernelError::NoSpace);
        }
        f.next_id = id + 1;
        (id, first)
    };
    f.v.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
    fam.id.store(id, Ordering::Relaxed);
    fam.mcgrp_offset.store(first, Ordering::Relaxed);
    f.v.push(FamilyRef::Static(fam));
    Ok(())
}

/// Register a dynamic generic netlink family from a loadable `.ko` module.
pub fn register_dynamic(
    name: alloc::string::String,
    version: u8,
    ops: Vec<hk_abi::drv::HkGenlOp>,
    mcast_groups: Vec<alloc::string::String>,
    handler: hk_abi::drv::HkGenlHandlerFn,
    ctx: *mut core::ffi::c_void,
) -> Result<(u16, u32), KernelError> {
    let mut f = FAMILIES.write();
    if f.v.iter().any(|o| o.name() == name) {
        return Err(KernelError::AlreadyExists);
    }
    let n = mcast_groups.len();
    let first = free_groups(f.groups, n).ok_or(KernelError::OutOfMemory)?;
    let id = f.next_id;
    if id > GENL_MAX_ID {
        return Err(KernelError::NoSpace);
    }
    let dyn_fam = crate::util::kalloc::try_arc(DynGenlFamily {
        name,
        version,
        id,
        mcgrp_offset: first,
        ops,
        mcast_groups,
        handler,
        ctx,
    })?;
    f.v.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
    if n > 0 {
        f.groups |= ((1u64 << n) - 1) << first;
    }
    f.next_id = id + 1;
    f.v.push(FamilyRef::Dynamic(dyn_fam));
    Ok((id, first))
}

/// Unregister a dynamic generic netlink family by its family ID.
pub fn unregister_dynamic(id: u16) {
    let mut f = FAMILIES.write();
    let Some(pos) = f.v.iter().position(|o| o.id() == id) else {
        return;
    };
    if let FamilyRef::Dynamic(d) = f.v.remove(pos) {
        let n = d.mcast_groups.len();
        if n > 0 {
            f.groups &= !(((1u64 << n) - 1) << d.mcgrp_offset);
        }
    }
}

/// Register the controller, before any other family (Linux genl_init)
pub fn init() {
    register(&CTRL_FAMILY).expect("the first family");
}

fn find(f: impl Fn(&FamilyRef) -> bool) -> Option<FamilyRef> {
    FAMILIES.read().v.iter().find(|x| f(x)).cloned()
}

/// A family owns multicast group `group` (Linux genl_bind)
pub fn owns_group(group: u32) -> bool {
    find(|f| f.owns_group(group)).is_some()
}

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
    match fam {
        FamilyRef::Static(fam) => {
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
            if op.flags & GENL_UNS_ADMIN_PERM != 0
                && !sk.net_capable(crate::task::CAP_NET_ADMIN, explicit)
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
        FamilyRef::Dynamic(fam) => {
            let dump = h.flags & NLM_F_DUMP == NLM_F_DUMP;
            let op = fam
                .ops
                .iter()
                .find(|o| o.cmd == gh.cmd)
                .ok_or(KernelError::OperationNotSupported)?;
            let need_cap = if dump {
                GENL_CMD_CAP_DUMP
            } else {
                GENL_CMD_CAP_DO
            };
            if op.flags & need_cap == 0 {
                return Err(KernelError::OperationNotSupported);
            }
            if op.flags & GENL_UNS_ADMIN_PERM != 0
                && !sk.net_capable(crate::task::CAP_NET_ADMIN, explicit)
            {
                return Err(KernelError::NotPermitted);
            }
            let attrs = &p[GENL_HDRLEN..];
            let nl_ptr = core::ptr::from_ref(&**sk).cast::<hk_abi::drv::HkNlSock>();
            // SAFETY: module handler stays valid while `fam` is registered.
            let rc = unsafe {
                (fam.handler)(
                    fam.ctx,
                    nl_ptr,
                    sk.net().id,
                    sk.portid(),
                    h.seq,
                    gh.cmd,
                    h.flags,
                    attrs.as_ptr(),
                    attrs.len(),
                )
            };
            if rc < 0 {
                Err(crate::module::errno_to_err(rc))
            } else {
                Ok(rc > 0)
            }
        }
    }
}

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
        fill_info(&mut NlBuf::new(&mut v, FAMILY_MSG), &fam, to, 0)?;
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
fn family_of(r: &GenlInfo<'_>) -> Result<FamilyRef, KernelError> {
    if let Some(n) = r.attrs.str(CTRL_ATTR_FAMILY_NAME, GENL_NAMSIZ.into())? {
        if let Some(f) = find(|f| f.name() == n) {
            return Ok(f);
        }
        let alias = alloc::format!("net-pf-16-proto-16-family-{n}");
        let _ = crate::module::request_module(&alias);
        if let Some(f) = find(|f| f.name() == n) {
            return Ok(f);
        }
        let _ = crate::module::request_module(n);
        return find(|f| f.name() == n).ok_or(KernelError::NotFound);
    }
    if let Some(id) = r.attrs.u16(CTRL_ATTR_FAMILY_ID)? {
        return find(|f| f.id() == id).ok_or(KernelError::NotFound);
    }
    Err(KernelError::InvalidArgument)
}

/// Describe `fam` (Linux ctrl_fill_info)
fn fill_info(
    nb: &mut NlBuf<'_>,
    fam: &FamilyRef,
    to: (u32, u32),
    flags: u16,
) -> Result<(), KernelError> {
    let m = CTRL_FAMILY.put(nb, to, flags, CTRL_CMD_NEWFAMILY)?;
    let r = fill_family(nb, fam);
    nb.msg_close(m, r)
}

fn fill_family(nb: &mut NlBuf<'_>, fam: &FamilyRef) -> Result<(), KernelError> {
    nb.put_str(CTRL_ATTR_FAMILY_NAME, fam.name())?;
    nb.put_u16(CTRL_ATTR_FAMILY_ID, fam.id())?;
    nb.put_u32(CTRL_ATTR_VERSION, fam.version().into())?;
    nb.put_u32(CTRL_ATTR_HDRSIZE, 0)?;
    // Each operation has its own policy
    nb.put_u32(CTRL_ATTR_MAXATTR, 0)?;
    match fam {
        FamilyRef::Static(f) => {
            let ops = nb.nest_start(CTRL_ATTR_OPS)?;
            for (i, op) in (1..).zip(f.ops) {
                let n = nb.nest_start(i)?;
                nb.put_u32(CTRL_ATTR_OP_ID, op.cmd.into())?;
                nb.put_u32(CTRL_ATTR_OP_FLAGS, op.caps())?;
                nb.nest_end(n)?;
            }
            nb.nest_end(ops)?;
            if f.mcast_groups.is_empty() {
                return Ok(());
            }
            let groups = nb.nest_start(CTRL_ATTR_MCAST_GROUPS)?;
            for (i, name) in f.mcast_groups.iter().enumerate() {
                let n = nb.nest_start(i as u16 + 1)?;
                nb.put_u32(CTRL_ATTR_MCAST_GRP_ID, f.group(i))?;
                nb.put_str(CTRL_ATTR_MCAST_GRP_NAME, name)?;
                nb.nest_end(n)?;
            }
            nb.nest_end(groups)
        }
        FamilyRef::Dynamic(f) => {
            let ops = nb.nest_start(CTRL_ATTR_OPS)?;
            for (i, op) in (1u16..).zip(&f.ops) {
                let n = nb.nest_start(i)?;
                nb.put_u32(CTRL_ATTR_OP_ID, op.cmd.into())?;
                nb.put_u32(CTRL_ATTR_OP_FLAGS, op.flags)?;
                nb.nest_end(n)?;
            }
            nb.nest_end(ops)?;
            if f.mcast_groups.is_empty() {
                return Ok(());
            }
            let groups = nb.nest_start(CTRL_ATTR_MCAST_GROUPS)?;
            for (i, name) in f.mcast_groups.iter().enumerate() {
                let n = nb.nest_start(i as u16 + 1)?;
                nb.put_u32(CTRL_ATTR_MCAST_GRP_ID, f.mcgrp_offset + i as u32)?;
                nb.put_str(CTRL_ATTR_MCAST_GRP_NAME, name)?;
                nb.nest_end(n)?;
            }
            nb.nest_end(groups)
        }
    }
}

struct CtrlDump {
    idx: usize,
    to: (u32, u32),
}

impl DumpCb for CtrlDump {
    fn fill(&mut self, _sk: &NlSock, nb: &mut NlBuf<'_>) -> Result<bool, KernelError> {
        loop {
            let Some(fam) = FAMILIES.read().v.get(self.idx).cloned() else {
                return Ok(true);
            };
            let r = fill_info(nb, &fam, self.to, NLM_F_MULTI);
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
        let fam_ref = match r.attrs.u16(CTRL_ATTR_FAMILY_ID)? {
            Some(id) => find(|f| f.id() == id).ok_or(KernelError::NotFound)?,
            None => family_of(r)?,
        };
        let FamilyRef::Static(fam) = fam_ref else {
            return Err(KernelError::OperationNotSupported);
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
