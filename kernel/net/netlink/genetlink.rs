//! NETLINK_GENERIC (Linux net/netlink/genetlink.c)
//!
//! Generic netlink control bus (`GENL_ID_CTRL` / `"nlctrl"`) and static family
//! dispatch. Built-in families register via `FAMILIES` with fixed IDs starting
//! at `GENL_START_ALLOC` (19) and multicast groups starting at 16.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::attr::{Attrs, Hdr, Msg, NLA_F_NESTED, NLMSG_HDRLEN, align};
use super::{
    Creds, DumpCb, NLM_F_ACK, NLM_F_DUMP, NLM_F_MULTI, NLM_F_REQUEST, NLMSG_MIN_TYPE, NlSock, ack,
    kernel_skb,
};
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;

/// Generic netlink header length (`sizeof(struct genlmsghdr)`)
pub const GENL_HDRLEN: usize = 4;

// Reserved/assigned family IDs (Linux include/uapi/linux/genetlink.h)
pub const GENL_ID_CTRL: u16 = NLMSG_MIN_TYPE; // 16
pub const GENL_START_ALLOC: u16 = NLMSG_MIN_TYPE + 3; // 19
pub const GENL_ID_ETHTOOL: u16 = GENL_START_ALLOC; // 19

// Op capability flags (Linux GENL_*)
pub const GENL_ADMIN_PERM: u32 = 0x01;
pub const GENL_CMD_CAP_DO: u32 = 0x02;
pub const GENL_CMD_CAP_DUMP: u32 = 0x04;

// Controller commands (Linux CTRL_CMD_*)
const CTRL_CMD_NEWFAMILY: u8 = 1;
const CTRL_CMD_GETFAMILY: u8 = 3;

// Controller attributes (Linux CTRL_ATTR_*)
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;
const CTRL_ATTR_HDRSIZE: u16 = 4;
const CTRL_ATTR_MAXATTR: u16 = 5;
const CTRL_ATTR_OPS: u16 = 6;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_MAX: u16 = 10;

const CTRL_ATTR_OP_ID: u16 = 1;
const CTRL_ATTR_OP_FLAGS: u16 = 2;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;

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

/// One advertised command in `CTRL_ATTR_OPS`
#[derive(Clone, Copy)]
pub struct GenlOp {
    pub cmd: u8,
    pub flags: u32,
}

/// One multicast group advertised in `CTRL_ATTR_MCAST_GROUPS`
#[derive(Clone, Copy)]
pub struct GenlMcastGroup {
    pub name: &'static str,
    pub id: u32,
}

/// Handler result: `Ok(true)` if a multipart dump was started (no trailing ACK),
/// `Ok(false)` for a completed unicast request.
pub type GenlDispatch = fn(&Arc<NlSock>, &Hdr, GenlHdr, &[u8]) -> Result<bool, KernelError>;

/// Registered generic netlink family (Linux `struct genl_family`)
pub struct GenlFamily {
    pub id: u16,
    pub name: &'static str,
    pub version: u32,
    pub hdrsize: u32,
    pub maxattr: u32,
    pub ops: &'static [GenlOp],
    pub mcast_groups: &'static [GenlMcastGroup],
    pub dispatch: GenlDispatch,
}

static CTRL_OPS: &[GenlOp] = &[GenlOp {
    cmd: CTRL_CMD_GETFAMILY,
    flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
}];

static CTRL_MCGRPS: &[GenlMcastGroup] = &[GenlMcastGroup {
    name: "notify",
    id: 16,
}];

static CTRL_FAMILY: GenlFamily = GenlFamily {
    id: GENL_ID_CTRL,
    name: "nlctrl",
    version: 2,
    hdrsize: 0,
    maxattr: CTRL_ATTR_MAX as u32,
    ops: CTRL_OPS,
    mcast_groups: CTRL_MCGRPS,
    dispatch: ctrl_dispatch,
};

/// All built-in generic netlink families
static FAMILIES: &[&GenlFamily] = &[&CTRL_FAMILY, &crate::net::ethtool::netlink::ETHTOOL_FAMILY];

fn family_by_id(id: u16) -> Option<&'static GenlFamily> {
    FAMILIES.iter().copied().find(|f| f.id == id)
}

fn family_by_name(name: &str) -> Option<&'static GenlFamily> {
    FAMILIES.iter().copied().find(|f| f.name == name)
}

/// Build a `CTRL_CMD_NEWFAMILY` message describing `fam`
fn build_family_msg(fam: &GenlFamily, flags: u16, seq: u32, pid: u32) -> Vec<u8> {
    let mut m = Msg::new(GENL_ID_CTRL, flags, seq, pid);
    m.put(
        &GenlHdr {
            cmd: CTRL_CMD_NEWFAMILY,
            version: 2,
            reserved: 0,
        }
        .to_bytes(),
    );
    m.attr(CTRL_ATTR_FAMILY_ID, &fam.id.to_ne_bytes());
    m.str(CTRL_ATTR_FAMILY_NAME, fam.name);
    m.u32(CTRL_ATTR_VERSION, fam.version);
    m.u32(CTRL_ATTR_HDRSIZE, fam.hdrsize);
    m.u32(CTRL_ATTR_MAXATTR, fam.maxattr);

    if !fam.ops.is_empty() {
        let ops_nest = m.nest_start(CTRL_ATTR_OPS | NLA_F_NESTED);
        for (i, op) in fam.ops.iter().enumerate() {
            let item = m.nest_start(((i + 1) as u16) | NLA_F_NESTED);
            m.u32(CTRL_ATTR_OP_ID, u32::from(op.cmd));
            m.u32(CTRL_ATTR_OP_FLAGS, op.flags);
            let _ = m.nest_end(item);
        }
        let _ = m.nest_end(ops_nest);
    }

    if !fam.mcast_groups.is_empty() {
        let mc_nest = m.nest_start(CTRL_ATTR_MCAST_GROUPS | NLA_F_NESTED);
        for (i, grp) in fam.mcast_groups.iter().enumerate() {
            let item = m.nest_start(((i + 1) as u16) | NLA_F_NESTED);
            m.str(CTRL_ATTR_MCAST_GRP_NAME, grp.name);
            m.u32(CTRL_ATTR_MCAST_GRP_ID, grp.id);
            let _ = m.nest_end(item);
        }
        let _ = m.nest_end(mc_nest);
    }

    m.finish()
}

struct CtrlDump {
    idx: usize,
    seq: u32,
    pid: u32,
}

impl DumpCb for CtrlDump {
    fn fill(&mut self, _sk: &NlSock, buf: &mut Vec<u8>) -> Result<bool, KernelError> {
        let limit = super::rtnetlink::DUMP_SIZE.saturating_sub(NLMSG_HDRLEN + 4);
        while self.idx < FAMILIES.len() {
            let msg = build_family_msg(FAMILIES[self.idx], NLM_F_MULTI, self.seq, self.pid);
            if !buf.is_empty() && buf.len() + msg.len() > limit {
                return Ok(false);
            }
            buf.extend_from_slice(&msg);
            self.idx += 1;
        }
        Ok(true)
    }
}

fn ctrl_dispatch(
    sk: &Arc<NlSock>,
    h: &Hdr,
    gh: GenlHdr,
    attr_bytes: &[u8],
) -> Result<bool, KernelError> {
    match gh.cmd {
        CTRL_CMD_GETFAMILY => {
            if h.flags & NLM_F_DUMP == NLM_F_DUMP {
                let cb: Box<dyn DumpCb> = try_box(CtrlDump {
                    idx: 0,
                    seq: h.seq,
                    pid: sk.portid(),
                })?;
                sk.dump_start(cb, h.seq)?;
                return Ok(true);
            }
            let attrs = Attrs::parse(attr_bytes, CTRL_ATTR_MAX)?;
            let fam = if let Some(raw) = attrs.get(CTRL_ATTR_FAMILY_ID) {
                if raw.len() < 2 {
                    return Err(KernelError::InvalidArgument);
                }
                let id = u16::from_ne_bytes([raw[0], raw[1]]);
                family_by_id(id).ok_or(KernelError::NotFound)?
            } else if let Some(name) = attrs.str(CTRL_ATTR_FAMILY_NAME, 16)? {
                family_by_name(name).ok_or(KernelError::NotFound)?
            } else {
                return Err(KernelError::InvalidArgument);
            };
            let reply = build_family_msg(fam, 0, h.seq, sk.portid());
            sk.unicast(kernel_skb(reply, 0));
            Ok(false)
        }
        _ => Err(KernelError::OperationNotSupported),
    }
}

/// A family owns multicast group `group` (Linux genl_bind)
pub fn owns_group(group: u32) -> bool {
    FAMILIES
        .iter()
        .any(|f| f.mcast_groups.iter().any(|g| g.id == group))
}

/// Kernel receiver for `NETLINK_GENERIC` (Linux `genl_rcv`)
pub fn rcv(sk: &Arc<NlSock>, mut data: &[u8], explicit: bool, _creds: &Creds) {
    while data.len() >= NLMSG_HDRLEN {
        let Some(h) = Hdr::parse(data) else {
            return;
        };
        let len = h.len as usize;
        if len < NLMSG_HDRLEN || data.len() < len {
            return;
        }
        let msg = &data[..len];
        let res = if h.flags & NLM_F_REQUEST == 0 || h.ty < NLMSG_MIN_TYPE {
            Ok(false)
        } else {
            (|| -> Result<bool, KernelError> {
                let fam = family_by_id(h.ty).ok_or(KernelError::NotFound)?;
                let payload = &msg[NLMSG_HDRLEN..];
                let gh = GenlHdr::parse(payload).ok_or(KernelError::InvalidArgument)?;
                if let Some(op) = fam.ops.iter().find(|o| o.cmd == gh.cmd) {
                    let dump = h.flags & NLM_F_DUMP == NLM_F_DUMP;
                    let need = if dump {
                        GENL_CMD_CAP_DUMP
                    } else {
                        GENL_CMD_CAP_DO
                    };
                    if op.flags & need == 0 {
                        return Err(KernelError::OperationNotSupported);
                    }
                    if op.flags & GENL_ADMIN_PERM != 0
                        && !sk.net_capable(crate::task::CAP_NET_ADMIN, explicit)
                    {
                        return Err(KernelError::NotPermitted);
                    }
                }
                (fam.dispatch)(sk, &h, gh, &payload[GENL_HDRLEN..])
            })()
        };
        match res {
            Ok(true) => {}
            Ok(false) if h.flags & NLM_F_ACK != 0 => ack(sk, &h, msg, 0),
            Ok(false) => {}
            Err(e) => ack(sk, &h, msg, -e.errno()),
        }
        data = &data[align(len).min(data.len())..];
    }
}
