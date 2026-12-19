//! `ethtool` generic netlink family (Linux net/ethtool/netlink.c)
//!
//! Exposes core GET operations (`STRSET`, `LINKINFO`, `LINKMODES`, `LINKSTATE`,
//! `DEBUG`, `FEATURES`, `RINGS`, `CHANNELS`) over `NETLINK_GENERIC` with both
//! compact and verbose bitsets, single-device lookup (`DEV_INDEX`/`DEV_NAME`),
//! and `NLM_F_DUMP` across all devices in the socket's network namespace.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::net::device::NetDevice;
use crate::net::ethtool::{
    ETH_SS_COUNT, ETH_SS_FEATURES, ETH_SS_LINK_MODES, ETH_SS_MSG_CLASSES, ETH_SS_PHY_STATS,
    ETH_SS_PRIV_FLAGS, ETH_SS_STATS, ETH_SS_TEST, FEATURE_NAMES, LINK_MODE_NAMES, MSG_CLASS_NAMES,
    STAT_NAMES, XCVR_INTERNAL, get_link, link_mode, stats_count,
};
use crate::net::netlink::attr::{Attrs, Hdr, Msg, NLA_F_NESTED, NLA_HDRLEN, NlBuf, align};
use crate::net::netlink::fit;
use crate::net::netlink::genetlink::{
    GENL_ADMIN_PERM, GENL_CMD_CAP_DO, GENL_CMD_CAP_DUMP, GENL_ID_ETHTOOL, GenlFamily, GenlHdr,
    GenlMcastGroup, GenlOp,
};
use crate::net::netlink::{DumpCb, NLM_F_DUMP, NLM_F_MULTI, NlSock, kernel_skb};
use crate::net::rtnl::{self, RtnlGuard};
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;

// User -> kernel message IDs (Linux enum ethtool_msg_user)
const ETHTOOL_MSG_STRSET_GET: u8 = 1;
const ETHTOOL_MSG_LINKINFO_GET: u8 = 2;
const ETHTOOL_MSG_LINKINFO_SET: u8 = 3;
const ETHTOOL_MSG_LINKMODES_GET: u8 = 4;
const ETHTOOL_MSG_LINKMODES_SET: u8 = 5;
const ETHTOOL_MSG_LINKSTATE_GET: u8 = 6;
const ETHTOOL_MSG_DEBUG_GET: u8 = 7;
const ETHTOOL_MSG_DEBUG_SET: u8 = 8;
const ETHTOOL_MSG_FEATURES_GET: u8 = 11;
const ETHTOOL_MSG_FEATURES_SET: u8 = 12;
const ETHTOOL_MSG_RINGS_GET: u8 = 15;
const ETHTOOL_MSG_RINGS_SET: u8 = 16;
const ETHTOOL_MSG_CHANNELS_GET: u8 = 17;
const ETHTOOL_MSG_CHANNELS_SET: u8 = 18;

// Kernel -> user reply message IDs (Linux enum ethtool_msg_kernel)
const ETHTOOL_MSG_STRSET_GET_REPLY: u8 = 1;
const ETHTOOL_MSG_LINKINFO_GET_REPLY: u8 = 2;
const ETHTOOL_MSG_LINKMODES_GET_REPLY: u8 = 4;
const ETHTOOL_MSG_LINKSTATE_GET_REPLY: u8 = 6;
const ETHTOOL_MSG_DEBUG_GET_REPLY: u8 = 7;
const ETHTOOL_MSG_FEATURES_GET_REPLY: u8 = 11;
const ETHTOOL_MSG_RINGS_GET_REPLY: u8 = 16;
const ETHTOOL_MSG_CHANNELS_GET_REPLY: u8 = 18;

// Common header attributes (ETHTOOL_A_HEADER_*)
const ETHTOOL_A_HEADER_DEV_INDEX: u16 = 1;
const ETHTOOL_A_HEADER_DEV_NAME: u16 = 2;
const ETHTOOL_A_HEADER_FLAGS: u16 = 3;
const ETHTOOL_A_HEADER_MAX: u16 = 4;

const ETHTOOL_FLAG_COMPACT_BITSETS: u32 = 1 << 0;

// Bitset attributes (ETHTOOL_A_BITSET_*)
const ETHTOOL_A_BITSET_NOMASK: u16 = 1;
const ETHTOOL_A_BITSET_SIZE: u16 = 2;
const ETHTOOL_A_BITSET_BITS: u16 = 3;
const ETHTOOL_A_BITSET_VALUE: u16 = 4;
const ETHTOOL_A_BITSET_MASK: u16 = 5;
const ETHTOOL_A_BITSET_BITS_BIT: u16 = 1;
const ETHTOOL_A_BITSET_BIT_INDEX: u16 = 1;
const ETHTOOL_A_BITSET_BIT_NAME: u16 = 2;
const ETHTOOL_A_BITSET_BIT_VALUE: u16 = 3;

// STRSET attributes
const ETHTOOL_A_STRSET_HEADER: u16 = 1;
const ETHTOOL_A_STRSET_STRINGSETS: u16 = 2;
const ETHTOOL_A_STRSET_COUNTS_ONLY: u16 = 3;
const ETHTOOL_A_STRINGSETS_STRINGSET: u16 = 1;
const ETHTOOL_A_STRINGSET_ID: u16 = 1;
const ETHTOOL_A_STRINGSET_COUNT: u16 = 2;
const ETHTOOL_A_STRINGSET_STRINGS: u16 = 3;
const ETHTOOL_A_STRINGS_STRING: u16 = 1;
const ETHTOOL_A_STRING_INDEX: u16 = 1;
const ETHTOOL_A_STRING_VALUE: u16 = 2;

// LINKINFO attributes
const ETHTOOL_A_LINKINFO_HEADER: u16 = 1;
const ETHTOOL_A_LINKINFO_PORT: u16 = 2;
const ETHTOOL_A_LINKINFO_PHYADDR: u16 = 3;
const ETHTOOL_A_LINKINFO_TP_MDIX: u16 = 4;
const ETHTOOL_A_LINKINFO_TP_MDIX_CTRL: u16 = 5;
const ETHTOOL_A_LINKINFO_TRANSCEIVER: u16 = 6;

// LINKMODES attributes
const ETHTOOL_A_LINKMODES_HEADER: u16 = 1;
const ETHTOOL_A_LINKMODES_AUTONEG: u16 = 2;
const ETHTOOL_A_LINKMODES_OURS: u16 = 3;
const ETHTOOL_A_LINKMODES_SPEED: u16 = 5;
const ETHTOOL_A_LINKMODES_DUPLEX: u16 = 6;

// LINKSTATE attributes
const ETHTOOL_A_LINKSTATE_HEADER: u16 = 1;
const ETHTOOL_A_LINKSTATE_LINK: u16 = 2;

// DEBUG attributes
const ETHTOOL_A_DEBUG_HEADER: u16 = 1;
const ETHTOOL_A_DEBUG_MSGMASK: u16 = 2;

// FEATURES attributes
const ETHTOOL_A_FEATURES_HEADER: u16 = 1;
const ETHTOOL_A_FEATURES_HW: u16 = 2;
const ETHTOOL_A_FEATURES_WANTED: u16 = 3;
const ETHTOOL_A_FEATURES_ACTIVE: u16 = 4;
const ETHTOOL_A_FEATURES_NOCHANGE: u16 = 5;

// RINGS attributes
const ETHTOOL_A_RINGS_HEADER: u16 = 1;
const ETHTOOL_A_RINGS_RX_MAX: u16 = 2;
const ETHTOOL_A_RINGS_TX_MAX: u16 = 5;
const ETHTOOL_A_RINGS_RX: u16 = 6;
const ETHTOOL_A_RINGS_TX: u16 = 9;

// CHANNELS attributes
const ETHTOOL_A_CHANNELS_HEADER: u16 = 1;
const ETHTOOL_A_CHANNELS_RX_MAX: u16 = 2;
const ETHTOOL_A_CHANNELS_TX_MAX: u16 = 3;
const ETHTOOL_A_CHANNELS_OTHER_MAX: u16 = 4;
const ETHTOOL_A_CHANNELS_COMBINED_MAX: u16 = 5;
const ETHTOOL_A_CHANNELS_RX_COUNT: u16 = 6;
const ETHTOOL_A_CHANNELS_TX_COUNT: u16 = 7;
const ETHTOOL_A_CHANNELS_OTHER_COUNT: u16 = 8;
const ETHTOOL_A_CHANNELS_COMBINED_COUNT: u16 = 9;

static ETHTOOL_OPS: &[GenlOp] = &[
    GenlOp {
        cmd: ETHTOOL_MSG_STRSET_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_LINKINFO_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_LINKINFO_SET,
        flags: GENL_ADMIN_PERM | GENL_CMD_CAP_DO,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_LINKMODES_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_LINKMODES_SET,
        flags: GENL_ADMIN_PERM | GENL_CMD_CAP_DO,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_LINKSTATE_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_DEBUG_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_DEBUG_SET,
        flags: GENL_ADMIN_PERM | GENL_CMD_CAP_DO,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_FEATURES_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_FEATURES_SET,
        flags: GENL_ADMIN_PERM | GENL_CMD_CAP_DO,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_RINGS_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_RINGS_SET,
        flags: GENL_ADMIN_PERM | GENL_CMD_CAP_DO,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_CHANNELS_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOp {
        cmd: ETHTOOL_MSG_CHANNELS_SET,
        flags: GENL_ADMIN_PERM | GENL_CMD_CAP_DO,
    },
];

static ETHTOOL_MCGRPS: &[GenlMcastGroup] = &[GenlMcastGroup {
    name: "monitor",
    id: 17,
}];

pub static ETHTOOL_FAMILY: GenlFamily = GenlFamily {
    id: GENL_ID_ETHTOOL,
    name: "ethtool",
    version: 1,
    hdrsize: 0,
    maxattr: 20,
    ops: ETHTOOL_OPS,
    mcast_groups: ETHTOOL_MCGRPS,
    dispatch,
};

struct ReqHdr<'a> {
    dev_index: Option<u32>,
    dev_name: Option<&'a str>,
    flags: u32,
}

fn parse_req_hdr<'a>(attrs: &Attrs<'a>, hdr_attr: u16) -> Result<ReqHdr<'a>, KernelError> {
    let Some(raw) = attrs.get(hdr_attr) else {
        return Ok(ReqHdr {
            dev_index: None,
            dev_name: None,
            flags: 0,
        });
    };
    let h = Attrs::parse(raw, ETHTOOL_A_HEADER_MAX)?;
    let dev_index = h.u32(ETHTOOL_A_HEADER_DEV_INDEX)?;
    let dev_name = h.str(ETHTOOL_A_HEADER_DEV_NAME, 16)?;
    let flags = h.u32(ETHTOOL_A_HEADER_FLAGS)?.unwrap_or(0);
    Ok(ReqHdr {
        dev_index,
        dev_name,
        flags,
    })
}

/// Parse optional `ETHTOOL_A_STRSET_STRINGSETS` filter into a bitmask of
/// requested string set IDs, 0 = none named (Linux strset_parse_request)
fn parse_strset_filter(attrs: &Attrs<'_>) -> Result<u32, KernelError> {
    let Some(mut raw) = attrs.get(ETHTOOL_A_STRSET_STRINGSETS) else {
        return Ok(0);
    };
    const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));
    let mut mask = 0u32;
    while raw.len() >= NLA_HDRLEN {
        let len = u16::from_ne_bytes([raw[0], raw[1]]) as usize;
        let ty = u16::from_ne_bytes([raw[2], raw[3]]) & NLA_TYPE_MASK;
        if len < NLA_HDRLEN || len > raw.len() {
            return Err(KernelError::InvalidArgument);
        }
        if ty == ETHTOOL_A_STRINGSETS_STRINGSET {
            let ss = Attrs::parse(&raw[NLA_HDRLEN..len], 4)?;
            let id = ss
                .u32(ETHTOOL_A_STRINGSET_ID)?
                .ok_or(KernelError::InvalidArgument)?;
            if id >= ETH_SS_COUNT {
                return Err(KernelError::OperationNotSupported);
            }
            mask |= 1 << id;
        }
        raw = &raw[align(len).min(raw.len())..];
    }
    Ok(mask)
}

fn resolve_dev(sk: &NlSock, rh: &ReqHdr<'_>) -> Result<Arc<NetDevice>, KernelError> {
    let net = sk.net();
    if let Some(idx) = rh.dev_index {
        let dev = net.dev_get_by_index(idx).ok_or(KernelError::NoDevice)?;
        if let Some(name) = rh.dev_name
            && !dev.name_eq(name)
        {
            return Err(KernelError::NoDevice);
        }
        Ok(dev)
    } else if let Some(name) = rh.dev_name {
        net.get_device(name).ok_or(KernelError::NoDevice)
    } else {
        Err(KernelError::InvalidArgument)
    }
}

fn put_reply_hdr(m: &mut Msg, attr_id: u16, dev: &NetDevice) {
    let n = m.nest_start(attr_id | NLA_F_NESTED);
    m.u32(ETHTOOL_A_HEADER_DEV_INDEX, dev.ifindex());
    m.str(ETHTOOL_A_HEADER_DEV_NAME, &dev.name());
    let _ = m.nest_end(n);
}

fn bit_in(words: &[u32], idx: u32) -> bool {
    let w = (idx / 32) as usize;
    let b = idx % 32;
    words.get(w).is_some_and(|v| (*v & (1u32 << b)) != 0)
}

/// Encode an `ETHTOOL_A_BITSET_*` nested attribute (compact or verbose)
/// supporting arbitrary word counts (>32 bits).
fn put_bitset(
    m: &mut Msg,
    attr_id: u16,
    vals: &[u32],
    mask: Option<&[u32]>,
    nbits: u32,
    names: &[&str],
    compact: bool,
) {
    let nest = m.nest_start(attr_id | NLA_F_NESTED);
    if mask.is_none() {
        m.attr(ETHTOOL_A_BITSET_NOMASK, &[]);
    }
    m.u32(ETHTOOL_A_BITSET_SIZE, nbits);
    if compact {
        let nwords = (nbits as usize).div_ceil(32).max(1);
        let mut vb = [0u8; 32];
        let byte_len = (nwords * 4).min(vb.len());
        for (i, w) in vals.iter().enumerate() {
            let off = i * 4;
            if off + 4 <= byte_len {
                vb[off..off + 4].copy_from_slice(&w.to_ne_bytes());
            }
        }
        m.attr(ETHTOOL_A_BITSET_VALUE, &vb[..byte_len]);
        if let Some(mk) = mask {
            let mut mb = [0u8; 32];
            for (i, w) in mk.iter().enumerate() {
                let off = i * 4;
                if off + 4 <= byte_len {
                    mb[off..off + 4].copy_from_slice(&w.to_ne_bytes());
                }
            }
            m.attr(ETHTOOL_A_BITSET_MASK, &mb[..byte_len]);
        }
    } else {
        let bits = m.nest_start(ETHTOOL_A_BITSET_BITS | NLA_F_NESTED);
        let iter_words = mask.unwrap_or(vals);
        for i in 0..nbits {
            if !bit_in(iter_words, i) {
                continue;
            }
            let b = m.nest_start(ETHTOOL_A_BITSET_BITS_BIT | NLA_F_NESTED);
            m.u32(ETHTOOL_A_BITSET_BIT_INDEX, i);
            if let Some(name) = names.get(i as usize) {
                m.str(ETHTOOL_A_BITSET_BIT_NAME, name);
            }
            if mask.is_some() && bit_in(vals, i) {
                m.attr(ETHTOOL_A_BITSET_BIT_VALUE, &[]);
            }
            let _ = m.nest_end(b);
        }
        let _ = m.nest_end(bits);
    }
    let _ = m.nest_end(nest);
}

fn put_stringset(m: &mut Msg, id: u32, names: &[&str], counts_only: bool) {
    let ss = m.nest_start(ETHTOOL_A_STRINGSETS_STRINGSET | NLA_F_NESTED);
    m.u32(ETHTOOL_A_STRINGSET_ID, id);
    m.u32(ETHTOOL_A_STRINGSET_COUNT, names.len() as u32);
    if !counts_only {
        let sl = m.nest_start(ETHTOOL_A_STRINGSET_STRINGS | NLA_F_NESTED);
        for (i, s) in names.iter().enumerate() {
            let st = m.nest_start(ETHTOOL_A_STRINGS_STRING | NLA_F_NESTED);
            m.u32(ETHTOOL_A_STRING_INDEX, i as u32);
            m.str(ETHTOOL_A_STRING_VALUE, s);
            let _ = m.nest_end(st);
        }
        let _ = m.nest_end(sl);
    }
    let _ = m.nest_end(ss);
}

/// String sets a device has of its own (Linux info_template's per_dev)
const PER_DEV_SETS: u32 =
    1 << ETH_SS_TEST | 1 << ETH_SS_STATS | 1 << ETH_SS_PRIV_FLAGS | 1 << ETH_SS_PHY_STATS;

/// The string sets every device shares
const GLOBAL_SETS: [(u32, &[&str]); 3] = [
    (ETH_SS_FEATURES, FEATURE_NAMES),
    (ETH_SS_LINK_MODES, LINK_MODE_NAMES),
    (ETH_SS_MSG_CLASSES, MSG_CLASS_NAMES),
];

/// The sets asked for; with none named a device's own for a device,
/// else the shared ones (Linux strset_include)
fn put_strsets(m: &mut Msg, req: &EthReq, dev: Option<&NetDevice>) {
    let want = match (req.strset_filter, dev) {
        (0, Some(_)) => PER_DEV_SETS,
        (0, None) => !PER_DEV_SETS,
        (mask, _) => mask,
    };
    let sets = m.nest_start(ETHTOOL_A_STRSET_STRINGSETS | NLA_F_NESTED);
    if want & 1 << ETH_SS_STATS != 0 && dev.is_some_and(|d| stats_count(d) > 0) {
        put_stringset(m, ETH_SS_STATS, STAT_NAMES, req.counts_only);
    }
    for (id, names) in GLOBAL_SETS {
        if want & 1 << id != 0 {
            put_stringset(m, id, names, req.counts_only);
        }
    }
    let _ = m.nest_end(sets);
}

#[derive(Clone, Copy)]
struct EthReq {
    cmd: u8,
    flags: u32,
    counts_only: bool,
    /// ETH_SS_* bits named by the request
    strset_filter: u32,
}

fn fill_for_dev(
    rtnl: &RtnlGuard,
    req: EthReq,
    dev: &Arc<NetDevice>,
    nl_flags: u16,
    seq: u32,
    pid: u32,
) -> Result<Vec<u8>, KernelError> {
    let compact = req.flags & ETHTOOL_FLAG_COMPACT_BITSETS != 0;
    let info = dev.ethtool_info();
    let reply_cmd = match req.cmd {
        ETHTOOL_MSG_STRSET_GET => ETHTOOL_MSG_STRSET_GET_REPLY,
        ETHTOOL_MSG_LINKINFO_GET => {
            if !info.has_link_settings {
                return Err(KernelError::OperationNotSupported);
            }
            ETHTOOL_MSG_LINKINFO_GET_REPLY
        }
        ETHTOOL_MSG_LINKMODES_GET => {
            if !info.has_link_settings {
                return Err(KernelError::OperationNotSupported);
            }
            ETHTOOL_MSG_LINKMODES_GET_REPLY
        }
        ETHTOOL_MSG_LINKSTATE_GET => ETHTOOL_MSG_LINKSTATE_GET_REPLY,
        ETHTOOL_MSG_DEBUG_GET => {
            if info.msglevel.is_none() {
                return Err(KernelError::OperationNotSupported);
            }
            ETHTOOL_MSG_DEBUG_GET_REPLY
        }
        ETHTOOL_MSG_FEATURES_GET => ETHTOOL_MSG_FEATURES_GET_REPLY,
        ETHTOOL_MSG_RINGS_GET => {
            if info.ring.is_none() {
                return Err(KernelError::OperationNotSupported);
            }
            ETHTOOL_MSG_RINGS_GET_REPLY
        }
        ETHTOOL_MSG_CHANNELS_GET => {
            if info.channels.is_none() {
                return Err(KernelError::OperationNotSupported);
            }
            ETHTOOL_MSG_CHANNELS_GET_REPLY
        }
        _ => return Err(KernelError::OperationNotSupported),
    };

    let mut m = Msg::new(GENL_ID_ETHTOOL, nl_flags, seq, pid);
    m.put(
        &GenlHdr {
            cmd: reply_cmd,
            version: 1,
            reserved: 0,
        }
        .to_bytes(),
    );

    match req.cmd {
        ETHTOOL_MSG_STRSET_GET => {
            put_reply_hdr(&mut m, ETHTOOL_A_STRSET_HEADER, dev);
            put_strsets(&mut m, &req, Some(dev));
        }
        ETHTOOL_MSG_LINKINFO_GET => {
            put_reply_hdr(&mut m, ETHTOOL_A_LINKINFO_HEADER, dev);
            m.u8(ETHTOOL_A_LINKINFO_PORT, info.port);
            m.u8(ETHTOOL_A_LINKINFO_PHYADDR, 0);
            m.u8(ETHTOOL_A_LINKINFO_TP_MDIX, 0);
            m.u8(ETHTOOL_A_LINKINFO_TP_MDIX_CTRL, 0);
            m.u8(ETHTOOL_A_LINKINFO_TRANSCEIVER, XCVR_INTERNAL);
        }
        ETHTOOL_MSG_LINKMODES_GET => {
            put_reply_hdr(&mut m, ETHTOOL_A_LINKMODES_HEADER, dev);
            m.u8(ETHTOOL_A_LINKMODES_AUTONEG, info.autoneg);
            let adv = [info.advertising];
            let sup = [info.supported];
            put_bitset(
                &mut m,
                ETHTOOL_A_LINKMODES_OURS,
                &adv,
                Some(&sup),
                (link_mode::NWORDS * 32) as u32,
                LINK_MODE_NAMES,
                compact,
            );
            m.u32(ETHTOOL_A_LINKMODES_SPEED, info.speed);
            m.u8(ETHTOOL_A_LINKMODES_DUPLEX, info.duplex);
        }
        ETHTOOL_MSG_LINKSTATE_GET => {
            put_reply_hdr(&mut m, ETHTOOL_A_LINKSTATE_HEADER, dev);
            if let Some(link) = get_link(rtnl, dev) {
                m.u8(ETHTOOL_A_LINKSTATE_LINK, link.into());
            }
        }
        ETHTOOL_MSG_DEBUG_GET => {
            put_reply_hdr(&mut m, ETHTOOL_A_DEBUG_HEADER, dev);
            put_bitset(
                &mut m,
                ETHTOOL_A_DEBUG_MSGMASK,
                &[info.msglevel.unwrap_or(0)],
                None,
                MSG_CLASS_NAMES.len() as u32,
                MSG_CLASS_NAMES,
                compact,
            );
        }
        ETHTOOL_MSG_FEATURES_GET => {
            put_reply_hdr(&mut m, ETHTOOL_A_FEATURES_HEADER, dev);
            let nbits = FEATURE_NAMES.len() as u32;
            let nwords = FEATURE_NAMES.len().div_ceil(32).min(8);
            let mut all = [0u32; 8];
            for (blk, slot) in all[..nwords].iter_mut().enumerate() {
                let rem = FEATURE_NAMES.len().saturating_sub(blk * 32);
                *slot = if rem >= 32 {
                    u32::MAX
                } else {
                    (1u32 << rem) - 1
                };
            }
            put_bitset(
                &mut m,
                ETHTOOL_A_FEATURES_HW,
                &[],
                Some(&all[..nwords]),
                nbits,
                FEATURE_NAMES,
                compact,
            );
            put_bitset(
                &mut m,
                ETHTOOL_A_FEATURES_WANTED,
                &[],
                None,
                nbits,
                FEATURE_NAMES,
                compact,
            );
            put_bitset(
                &mut m,
                ETHTOOL_A_FEATURES_ACTIVE,
                &[],
                None,
                nbits,
                FEATURE_NAMES,
                compact,
            );
            put_bitset(
                &mut m,
                ETHTOOL_A_FEATURES_NOCHANGE,
                &all[..nwords],
                None,
                nbits,
                FEATURE_NAMES,
                compact,
            );
        }
        ETHTOOL_MSG_RINGS_GET => {
            let r = info.ring.ok_or(KernelError::OperationNotSupported)?;
            put_reply_hdr(&mut m, ETHTOOL_A_RINGS_HEADER, dev);
            m.u32(ETHTOOL_A_RINGS_RX_MAX, r.rx_max_pending);
            m.u32(ETHTOOL_A_RINGS_TX_MAX, r.tx_max_pending);
            m.u32(ETHTOOL_A_RINGS_RX, r.rx_pending);
            m.u32(ETHTOOL_A_RINGS_TX, r.tx_pending);
        }
        ETHTOOL_MSG_CHANNELS_GET => {
            let ch = info.channels.ok_or(KernelError::OperationNotSupported)?;
            put_reply_hdr(&mut m, ETHTOOL_A_CHANNELS_HEADER, dev);
            m.u32(ETHTOOL_A_CHANNELS_RX_MAX, ch.max_rx);
            m.u32(ETHTOOL_A_CHANNELS_TX_MAX, ch.max_tx);
            m.u32(ETHTOOL_A_CHANNELS_OTHER_MAX, ch.max_other);
            m.u32(ETHTOOL_A_CHANNELS_COMBINED_MAX, ch.max_combined);
            m.u32(ETHTOOL_A_CHANNELS_RX_COUNT, ch.rx_count);
            m.u32(ETHTOOL_A_CHANNELS_TX_COUNT, ch.tx_count);
            m.u32(ETHTOOL_A_CHANNELS_OTHER_COUNT, ch.other_count);
            m.u32(ETHTOOL_A_CHANNELS_COMBINED_COUNT, ch.combined_count);
        }
        _ => return Err(KernelError::OperationNotSupported),
    }

    Ok(m.finish())
}

struct EthDump {
    req: EthReq,
    /// Ifindex it goes on from (Linux ctx->pos_ifindex)
    ifindex: u32,
    seq: u32,
    pid: u32,
}

impl DumpCb for EthDump {
    fn fill(&mut self, sk: &NlSock, nb: &mut NlBuf<'_>) -> Result<bool, KernelError> {
        for dev in sk.net().devices() {
            if dev.ifindex() < self.ifindex {
                continue;
            }
            let g = rtnl::lock();
            let msg = fill_for_dev(&g, self.req, &dev, NLM_F_MULTI, self.seq, self.pid);
            drop(g);
            match msg {
                Ok(msg) => {
                    let r = nb.put_raw(&msg);
                    if !fit(nb, r)? {
                        self.ifindex = dev.ifindex();
                        return Ok(false);
                    }
                }
                Err(KernelError::OperationNotSupported) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }
}

fn dispatch(
    sk: &Arc<NlSock>,
    h: &Hdr,
    gh: GenlHdr,
    attr_bytes: &[u8],
) -> Result<bool, KernelError> {
    let attrs = Attrs::parse(attr_bytes, 20)?;
    let rh = parse_req_hdr(&attrs, 1)?;
    let counts_only = gh.cmd == ETHTOOL_MSG_STRSET_GET && attrs.has(ETHTOOL_A_STRSET_COUNTS_ONLY);
    let strset_filter = if gh.cmd == ETHTOOL_MSG_STRSET_GET {
        parse_strset_filter(&attrs)?
    } else {
        0
    };
    let req = EthReq {
        cmd: gh.cmd,
        flags: rh.flags,
        counts_only,
        strset_filter,
    };

    match gh.cmd {
        ETHTOOL_MSG_STRSET_GET
        | ETHTOOL_MSG_LINKINFO_GET
        | ETHTOOL_MSG_LINKMODES_GET
        | ETHTOOL_MSG_LINKSTATE_GET
        | ETHTOOL_MSG_DEBUG_GET
        | ETHTOOL_MSG_FEATURES_GET
        | ETHTOOL_MSG_RINGS_GET
        | ETHTOOL_MSG_CHANNELS_GET => {
            if h.flags & NLM_F_DUMP == NLM_F_DUMP {
                // Linux ethnl_default_start: the device named has to
                // exist, and is ignored
                if rh.dev_index.is_some() || rh.dev_name.is_some() {
                    resolve_dev(sk, &rh)?;
                }
                let cb: Box<dyn DumpCb> = try_box(EthDump {
                    req,
                    ifindex: 0,
                    seq: h.seq,
                    pid: sk.portid(),
                })?;
                sk.dump_start(cb, h.seq)?;
                return Ok(true);
            }
            // Linux ethnl_default_doit: the header attribute is required
            if !attrs.has(1) {
                return Err(KernelError::InvalidArgument);
            }
            if gh.cmd == ETHTOOL_MSG_STRSET_GET && rh.dev_index.is_none() && rh.dev_name.is_none() {
                // Linux strset_prepare_data
                if strset_filter & PER_DEV_SETS != 0 {
                    return Err(KernelError::InvalidArgument);
                }
                let mut m = Msg::new(GENL_ID_ETHTOOL, 0, h.seq, sk.portid());
                m.put(
                    &GenlHdr {
                        cmd: ETHTOOL_MSG_STRSET_GET_REPLY,
                        version: 1,
                        reserved: 0,
                    }
                    .to_bytes(),
                );
                put_strsets(&mut m, &req, None);
                sk.unicast(kernel_skb(m.finish(), 0));
                return Ok(false);
            }
            let dev = resolve_dev(sk, &rh)?;
            let r = rtnl::lock();
            let reply = fill_for_dev(&r, req, &dev, 0, h.seq, sk.portid())?;
            drop(r);
            sk.unicast(kernel_skb(reply, 0));
            Ok(false)
        }
        _ => Err(KernelError::OperationNotSupported),
    }
}
