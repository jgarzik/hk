//! `ethtool` generic netlink family (Linux net/ethtool/netlink.c)
//!
//! Exposes GET operations (`STRSET`, `LINKINFO`, `LINKMODES`, `LINKSTATE`,
//! `DEBUG`, `FEATURES`, `RINGS`, `CHANNELS`) over `NETLINK_GENERIC` with both
//! compact and verbose bitsets, single-device lookup (`DEV_INDEX`/`DEV_NAME`),
//! and `NLM_F_DUMP` across all devices in the socket's network namespace;
//! and changes features, link settings, rings and channels, which it
//! announces to the "monitor" group.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::device::NetDevice;
use crate::net::core::rtnl::{self, RtnlGuard};
use crate::net::ethtool::set::{self, Bad, EthtoolSet};
use crate::net::ethtool::{
    ETH_SS_COUNT, ETH_SS_FEATURES, ETH_SS_LINK_MODES, ETH_SS_MSG_CLASSES, ETH_SS_PHY_STATS,
    ETH_SS_PRIV_FLAGS, ETH_SS_STATS, ETH_SS_TEST, FEATURE_NAMES, LINK_MODE_NAMES, MSG_CLASS_NAMES,
    PORT_OTHER, STAT_NAMES, XCVR_INTERNAL, get_link, link_mode, stats_count,
};
use crate::net::netlink::attr::{
    Attrs, NLA_F_NESTED, NLA_HDRLEN, NLMSG_HDRLEN, NlBuf, attr_size, msg_size, nlmsg_new,
};
use crate::net::netlink::fit;
use crate::net::netlink::genetlink::{
    self, GENL_UNS_ADMIN_PERM, GenlFamily, GenlHdr, GenlInfo, GenlOp,
};
use crate::net::netlink::policy::{self, Policy, STRICT};
use crate::net::netlink::{DumpCb, ExtAck, NETLINK_GENERIC, NLM_F_MULTI, NlSock, kernel_skb};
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
const ETHTOOL_MSG_MODULE_GET: u8 = 34;

#[path = "policies.rs"]
mod policies;

// Kernel -> user reply message IDs (Linux enum ethtool_msg_kernel)
const ETHTOOL_MSG_STRSET_GET_REPLY: u8 = 1;
const ETHTOOL_MSG_LINKINFO_GET_REPLY: u8 = 2;
const ETHTOOL_MSG_LINKMODES_GET_REPLY: u8 = 4;
const ETHTOOL_MSG_LINKSTATE_GET_REPLY: u8 = 6;
const ETHTOOL_MSG_DEBUG_GET_REPLY: u8 = 7;
const ETHTOOL_MSG_FEATURES_GET_REPLY: u8 = 11;
const ETHTOOL_MSG_FEATURES_SET_REPLY: u8 = 12;

/// A change the "monitor" group is told, by the command whose reply
/// tells the same (Linux ethnl_default_notify_ops)
#[derive(Clone, Copy)]
pub enum Ntf {
    Linkinfo,
    Linkmodes,
    Features,
    Rings,
    Channels,
}

impl Ntf {
    /// The GET command and the notification (Linux ETHTOOL_MSG_*_NTF)
    const fn cmds(self) -> (u8, u8) {
        match self {
            Self::Linkinfo => (ETHTOOL_MSG_LINKINFO_GET, 3),
            Self::Linkmodes => (ETHTOOL_MSG_LINKMODES_GET, 5),
            Self::Features => (ETHTOOL_MSG_FEATURES_GET, 13),
            Self::Rings => (ETHTOOL_MSG_RINGS_GET, 17),
            Self::Channels => (ETHTOOL_MSG_CHANNELS_GET, 19),
        }
    }
}
const ETHTOOL_MSG_RINGS_GET_REPLY: u8 = 16;
const ETHTOOL_MSG_CHANNELS_GET_REPLY: u8 = 18;

// Common header attributes (ETHTOOL_A_HEADER_*)
/// Where every command has its header
const ETHTOOL_A_HEADER: u16 = 1;
const ETHTOOL_A_HEADER_DEV_INDEX: u16 = 1;
const ETHTOOL_A_HEADER_DEV_NAME: u16 = 2;
const ETHTOOL_A_HEADER_FLAGS: u16 = 3;
const ETHTOOL_A_HEADER_PHY_INDEX: u16 = 4;

const ETHTOOL_FLAG_COMPACT_BITSETS: u32 = 1 << 0;
const ETHTOOL_FLAG_OMIT_REPLY: u32 = 1 << 1;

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

// What only requests have
const ETHTOOL_A_LINKMODES_MASTER_SLAVE_CFG: u16 = 7;
const ETHTOOL_A_LINKMODES_LANES: u16 = 9;
const ETHTOOL_A_RINGS_RX_MINI: u16 = 7;
const ETHTOOL_A_RINGS_RX_JUMBO: u16 = 8;
const ETHTOOL_A_RINGS_RX_BUF_LEN: u16 = 10;
const ETHTOOL_A_RINGS_TCP_DATA_SPLIT: u16 = 11;
const ETHTOOL_A_RINGS_CQE_SIZE: u16 = 12;
const ETHTOOL_A_RINGS_TX_PUSH: u16 = 13;
const ETHTOOL_A_RINGS_RX_PUSH: u16 = 14;
const ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN: u16 = 15;
const ETHTOOL_A_RINGS_HDS_THRESH: u16 = 17;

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

/// A command that only reads: alone for one device, as a dump for all
const fn get(cmd: u8, p: &'static Policy) -> GenlOp {
    GenlOp {
        cmd,
        flags: 0,
        doit: Some(p),
        dumpit: Some(p),
        level: STRICT,
    }
}

const fn set(cmd: u8, p: &'static Policy) -> GenlOp {
    GenlOp {
        cmd,
        flags: GENL_UNS_ADMIN_PERM,
        doit: Some(p),
        dumpit: None,
        level: STRICT,
    }
}

static ETHTOOL_OPS: &[GenlOp] = &[
    get(ETHTOOL_MSG_STRSET_GET, &policies::STRSET_GET),
    get(ETHTOOL_MSG_LINKINFO_GET, &policies::GET),
    set(ETHTOOL_MSG_LINKINFO_SET, &policies::LINKINFO_SET),
    get(ETHTOOL_MSG_LINKMODES_GET, &policies::GET),
    set(ETHTOOL_MSG_LINKMODES_SET, &policies::LINKMODES_SET),
    get(ETHTOOL_MSG_LINKSTATE_GET, &policies::STATS_GET),
    get(ETHTOOL_MSG_DEBUG_GET, &policies::GET),
    set(ETHTOOL_MSG_DEBUG_SET, &policies::DEBUG_SET),
    get(ETHTOOL_MSG_FEATURES_GET, &policies::GET),
    set(ETHTOOL_MSG_FEATURES_SET, &policies::FEATURES_SET),
    get(ETHTOOL_MSG_RINGS_GET, &policies::GET),
    set(ETHTOOL_MSG_RINGS_SET, &policies::RINGS_SET),
    get(ETHTOOL_MSG_CHANNELS_GET, &policies::GET),
    set(ETHTOOL_MSG_CHANNELS_SET, &policies::CHANNELS_SET),
];

static ETHTOOL_FAMILY: GenlFamily = GenlFamily::new(
    "ethtool",
    1,
    ETHTOOL_MSG_MODULE_GET + 1,
    ETHTOOL_OPS,
    &["monitor"],
    dispatch,
);

/// Linux ethnl_init
pub fn init() {
    genetlink::register(&ETHTOOL_FAMILY).expect("the ethtool family");
}

/// What the header asks for (Linux struct ethnl_req_info)
#[derive(Default)]
struct ReqInfo {
    dev: Option<Arc<NetDevice>>,
    flags: u32,
}

/// The request header, its attributes checked with the command's (Linux
/// ethnl_parse_header_dev_get)
fn parse_hdr(r: &GenlInfo<'_>, need_dev: bool) -> Result<ReqInfo, KernelError> {
    use KernelError::{InvalidArgument, NoDevice};
    let ext = r.ext;
    let Some(raw) = r.attrs.get(ETHTOOL_A_HEADER) else {
        if !need_dev {
            return Ok(ReqInfo::default());
        }
        ext.msg("request header missing");
        return Err(InvalidArgument);
    };
    let bad = |b, m, e| {
        ext.attr_msg(b, m);
        Err(e)
    };
    let h = Attrs::parse_lenient(raw, ETHTOOL_A_HEADER_PHY_INDEX);
    let name = h.str(ETHTOOL_A_HEADER_DEV_NAME, policies::ALTIFNAMSIZ.into())?;
    let net = r.sk.net();
    let dev = if let Some(i) = h.u32(ETHTOOL_A_HEADER_DEV_INDEX)? {
        let b = h.get(ETHTOOL_A_HEADER_DEV_INDEX).unwrap_or_default();
        match net.dev_get_by_index(i) {
            None => return bad(b, "no device matches ifindex", NoDevice),
            Some(d) if name.is_some_and(|n| !d.name_eq(n)) => {
                return bad(raw, "ifindex and name do not match", NoDevice);
            }
            d => d,
        }
    } else if let Some(n) = name {
        let b = h.get(ETHTOOL_A_HEADER_DEV_NAME).unwrap_or_default();
        match net.get_device(n) {
            None => return bad(b, "no device matches name", NoDevice),
            d => d,
        }
    } else if need_dev {
        return bad(raw, "neither ifindex nor name specified", InvalidArgument);
    } else {
        None
    };
    if h.has(ETHTOOL_A_HEADER_PHY_INDEX) {
        return match dev {
            None => bad(raw, "phy_index set without a netdev", InvalidArgument),
            // No device has a PHY of its own here
            Some(_) => bad(raw, "no phy matching phyindex", NoDevice),
        };
    }
    let flags = h.u32(ETHTOOL_A_HEADER_FLAGS)?.unwrap_or(0);
    Ok(ReqInfo { dev, flags })
}

/// The string sets asked for, as bits, 0: none named (Linux
/// strset_parse_request)
fn parse_strset_filter(attrs: &Attrs<'_>, ext: &ExtAck) -> Result<u32, KernelError> {
    let Some(raw) = attrs.get(ETHTOOL_A_STRSET_STRINGSETS) else {
        return Ok(0);
    };
    let mut bits = 0u32;
    let mut r = Ok(());
    policy::walk(raw, &policies::STRINGSETS, STRICT, ext, 0, &mut |_, b| {
        if r.is_ok() {
            r = strset_id(b, ext).map(|id| bits |= 1 << id);
        }
    })?;
    r?;
    Ok(bits)
}

/// Linux strset_get_id
fn strset_id(b: &[u8], ext: &ExtAck) -> Result<u32, KernelError> {
    let a = Attrs::checked(b, &policies::STRINGSET, STRICT, ext)?;
    match a.u32(ETHTOOL_A_STRINGSET_ID)? {
        None => Err(KernelError::InvalidArgument),
        Some(id) if id < ETH_SS_COUNT => Ok(id),
        Some(_) => {
            ext.attr_msg(b, "unknown string set id");
            Err(KernelError::OperationNotSupported)
        }
    }
}

fn reply_hdr_size(dev: &NetDevice) -> usize {
    NLA_HDRLEN + attr_size(4) + attr_size(dev.name().len() + 1)
}

fn put_reply_hdr(nb: &mut NlBuf<'_>, attr_id: u16, dev: &NetDevice) -> Result<(), KernelError> {
    let n = nb.nest_start(attr_id | NLA_F_NESTED)?;
    nb.put_u32(ETHTOOL_A_HEADER_DEV_INDEX, dev.ifindex())?;
    nb.put_str(ETHTOOL_A_HEADER_DEV_NAME, &dev.name())?;
    nb.nest_end(n)
}

fn bit_in(words: &[u32], idx: u32) -> bool {
    let w = (idx / 32) as usize;
    let b = idx % 32;
    words.get(w).is_some_and(|v| (*v & (1u32 << b)) != 0)
}

fn bitset_size(
    vals: &[u32],
    mask: Option<&[u32]>,
    nbits: u32,
    names: &[&str],
    compact: bool,
) -> usize {
    let mut sz = NLA_HDRLEN + attr_size(4);
    if mask.is_none() {
        sz += attr_size(0);
    }
    if compact {
        let nwords = (nbits as usize).div_ceil(32).max(1);
        let byte_len = (nwords * 4).min(32);
        sz += attr_size(byte_len);
        if mask.is_some() {
            sz += attr_size(byte_len);
        }
    } else {
        sz += NLA_HDRLEN;
        let iter_words = mask.unwrap_or(vals);
        for i in 0..nbits {
            if !bit_in(iter_words, i) {
                continue;
            }
            sz += NLA_HDRLEN + attr_size(4);
            if let Some(name) = names.get(i as usize) {
                sz += attr_size(name.len() + 1);
            }
            if mask.is_some() && bit_in(vals, i) {
                sz += attr_size(0);
            }
        }
    }
    sz
}

/// Encode an `ETHTOOL_A_BITSET_*` nested attribute (compact or verbose)
/// supporting arbitrary word counts (>32 bits).
fn put_bitset(
    nb: &mut NlBuf<'_>,
    attr_id: u16,
    vals: &[u32],
    mask: Option<&[u32]>,
    nbits: u32,
    names: &[&str],
    compact: bool,
) -> Result<(), KernelError> {
    let nest = nb.nest_start(attr_id | NLA_F_NESTED)?;
    if mask.is_none() {
        nb.put(ETHTOOL_A_BITSET_NOMASK, &[])?;
    }
    nb.put_u32(ETHTOOL_A_BITSET_SIZE, nbits)?;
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
        nb.put(ETHTOOL_A_BITSET_VALUE, &vb[..byte_len])?;
        if let Some(mk) = mask {
            let mut mb = [0u8; 32];
            for (i, w) in mk.iter().enumerate() {
                let off = i * 4;
                if off + 4 <= byte_len {
                    mb[off..off + 4].copy_from_slice(&w.to_ne_bytes());
                }
            }
            nb.put(ETHTOOL_A_BITSET_MASK, &mb[..byte_len])?;
        }
    } else {
        let bits = nb.nest_start(ETHTOOL_A_BITSET_BITS | NLA_F_NESTED)?;
        let iter_words = mask.unwrap_or(vals);
        for i in 0..nbits {
            if !bit_in(iter_words, i) {
                continue;
            }
            let b = nb.nest_start(ETHTOOL_A_BITSET_BITS_BIT | NLA_F_NESTED)?;
            nb.put_u32(ETHTOOL_A_BITSET_BIT_INDEX, i)?;
            if let Some(name) = names.get(i as usize) {
                nb.put_str(ETHTOOL_A_BITSET_BIT_NAME, name)?;
            }
            if mask.is_some() && bit_in(vals, i) {
                nb.put(ETHTOOL_A_BITSET_BIT_VALUE, &[])?;
            }
            nb.nest_end(b)?;
        }
        nb.nest_end(bits)?;
    }
    nb.nest_end(nest)
}

fn features_size(val: u64, mask: Option<u64>, compact: bool) -> usize {
    let words = |v: u64| [v as u32, (v >> 32) as u32];
    bitset_size(
        &words(val)[..FEATURE_NAMES.len().div_ceil(32)],
        mask.map(words).as_ref().map(|w| &w[..]),
        FEATURE_NAMES.len() as u32,
        FEATURE_NAMES,
        compact,
    )
}

/// A bitset of `features::*`
fn put_features(
    nb: &mut NlBuf<'_>,
    attr: u16,
    val: u64,
    mask: Option<u64>,
    compact: bool,
) -> Result<(), KernelError> {
    let words = |v: u64| [v as u32, (v >> 32) as u32];
    put_bitset(
        nb,
        attr,
        &words(val)[..FEATURE_NAMES.len().div_ceil(32)],
        mask.map(words).as_ref().map(|w| &w[..]),
        FEATURE_NAMES.len() as u32,
        FEATURE_NAMES,
        compact,
    )
}

/// A bitset of at most 64 bits with the names `names`: the bits' values
/// and those it is about (Linux ethnl_parse_bitset)
fn parse_bitset(raw: &[u8], names: &[&str], ext: &ExtAck) -> Result<(u64, u64), KernelError> {
    let a = Attrs::checked(raw, &policies::BITSET, STRICT, ext)?;
    let bad = |b, m| {
        ext.attr_msg(b, m);
        Err(KernelError::InvalidArgument)
    };
    let all = u64::MAX >> (64 - names.len());
    let no_mask = a.has(ETHTOOL_A_BITSET_NOMASK);
    let (value, mask) = (a.get(ETHTOOL_A_BITSET_VALUE), a.get(ETHTOOL_A_BITSET_MASK));
    let Some(bits) = a.get(ETHTOOL_A_BITSET_BITS) else {
        return compact_bitset(&a, raw, all, ext);
    };
    if let Some(b) = value {
        return bad(b, "value only allowed in compact bitset");
    }
    if let Some(b) = mask {
        return bad(b, "mask only allowed in compact bitset");
    }
    let (mut val, mut about) = (0, if no_mask { all } else { 0 });
    let mut r = Ok(());
    policy::walk(bits, &policies::BITS, STRICT, ext, 0, &mut |_, b| {
        if r.is_ok() {
            r = parse_bit(b, names, ext).map(|(i, on)| {
                val |= u64::from(no_mask || on) << i;
                about |= 1 << i;
            });
        }
    })?;
    r?;
    Ok((val, about))
}

/// Linux ethnl_compact_sanity_checks and ethnl_parse_bitset's compact
/// half
fn compact_bitset(
    a: &Attrs<'_>,
    raw: &[u8],
    all: u64,
    ext: &ExtAck,
) -> Result<(u64, u64), KernelError> {
    let bad = |b, m| {
        ext.attr_msg(b, m);
        Err(KernelError::InvalidArgument)
    };
    let no_mask = a.has(ETHTOOL_A_BITSET_NOMASK);
    let mask = a.get(ETHTOOL_A_BITSET_MASK);
    if let Some(b) = mask.filter(|_| no_mask) {
        return bad(b, "mask not allowed in list bitset");
    }
    let Some(size) = a.u32(ETHTOOL_A_BITSET_SIZE)? else {
        return bad(raw, "missing size in compact bitset");
    };
    let Some(value) = a.get(ETHTOOL_A_BITSET_VALUE) else {
        return bad(raw, "missing value in compact bitset");
    };
    if !no_mask && mask.is_none() {
        return bad(raw, "missing mask in compact nonlist bitset");
    }
    let len = size.div_ceil(32) as usize * 4;
    if value.len() != len {
        return bad(value, "bitset value length does not match size");
    }
    if let Some(b) = mask.filter(|b| b.len() != len) {
        return bad(b, "bitset mask length does not match size");
    }
    // Bits past ours may be there, but only as zeroes; those past `size`
    // in its last word do not count
    let word = |b: &[u8], i: usize| {
        let w = b
            .get(i * 4..i * 4 + 4)
            .map_or(0, |w| u32::from_ne_bytes([w[0], w[1], w[2], w[3]]));
        let left = size.saturating_sub(i as u32 * 32);
        if left < 32 {
            w & !(u32::MAX << left)
        } else {
            w
        }
    };
    let test = mask.unwrap_or(value);
    let low = |b: &[u8]| u64::from(word(b, 0)) | u64::from(word(b, 1)) << 32;
    if low(test) & !all != 0 || (2..len / 4).any(|i| word(test, i) != 0) {
        return bad(test, "cannot modify bits past kernel bitset size");
    }
    Ok((low(value) & all, mask.map_or(all, low)))
}

/// One bit of a bitset by number or name, and its value (Linux
/// ethnl_parse_bit)
fn parse_bit(raw: &[u8], names: &[&str], ext: &ExtAck) -> Result<(usize, bool), KernelError> {
    let a = Attrs::checked(raw, &policies::BIT, STRICT, ext)?;
    let on = a.has(ETHTOOL_A_BITSET_BIT_VALUE);
    let name = a.get(ETHTOOL_A_BITSET_BIT_NAME);
    let called = |b: &[u8], n: &str| b.split(|c| *c == 0).next() == Some(n.as_bytes());
    if let Some(i) = a.u32(ETHTOOL_A_BITSET_BIT_INDEX)? {
        let b = a.get(ETHTOOL_A_BITSET_BIT_INDEX).unwrap_or_default();
        let Some(n) = names.get(i as usize) else {
            ext.attr_msg(b, "bit index too high");
            return Err(KernelError::OperationNotSupported);
        };
        if name.is_some_and(|b| !called(b, n)) {
            ext.attr_msg(raw, "bit index and name mismatch");
            return Err(KernelError::InvalidArgument);
        }
        return Ok((i as usize, on));
    }
    let Some(b) = name else {
        ext.attr_msg(raw, "neither bit index nor name specified");
        return Err(KernelError::InvalidArgument);
    };
    match names.iter().position(|n| called(b, n)) {
        Some(i) => Ok((i, on)),
        None => {
            ext.attr_msg(b, "bit name not found");
            Err(KernelError::OperationNotSupported)
        }
    }
}

fn stringset_size(names: &[&str], counts_only: bool) -> usize {
    let mut sz = NLA_HDRLEN + 2 * attr_size(4);
    if !counts_only {
        sz += NLA_HDRLEN;
        for s in names {
            sz += NLA_HDRLEN + attr_size(4) + attr_size(s.len() + 1);
        }
    }
    sz
}

fn put_stringset(
    nb: &mut NlBuf<'_>,
    id: u32,
    names: &[&str],
    counts_only: bool,
) -> Result<(), KernelError> {
    let ss = nb.nest_start(ETHTOOL_A_STRINGSETS_STRINGSET | NLA_F_NESTED)?;
    nb.put_u32(ETHTOOL_A_STRINGSET_ID, id)?;
    nb.put_u32(ETHTOOL_A_STRINGSET_COUNT, names.len() as u32)?;
    if !counts_only {
        let sl = nb.nest_start(ETHTOOL_A_STRINGSET_STRINGS | NLA_F_NESTED)?;
        for (i, s) in names.iter().enumerate() {
            let st = nb.nest_start(ETHTOOL_A_STRINGS_STRING | NLA_F_NESTED)?;
            nb.put_u32(ETHTOOL_A_STRING_INDEX, i as u32)?;
            nb.put_str(ETHTOOL_A_STRING_VALUE, s)?;
            nb.nest_end(st)?;
        }
        nb.nest_end(sl)?;
    }
    nb.nest_end(ss)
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

fn strsets_size(req: &EthReq, dev: Option<&NetDevice>) -> usize {
    let want = match (req.strset_filter, dev) {
        (0, Some(_)) => PER_DEV_SETS,
        (0, None) => !PER_DEV_SETS,
        (mask, _) => mask,
    };
    let mut sz = NLA_HDRLEN;
    if want & 1 << ETH_SS_STATS != 0 && dev.is_some_and(|d| stats_count(d) > 0) {
        sz += stringset_size(STAT_NAMES, req.counts_only);
    }
    for (id, names) in GLOBAL_SETS {
        if want & 1 << id != 0 {
            sz += stringset_size(names, req.counts_only);
        }
    }
    sz
}

/// The sets asked for; with none named a device's own for a device,
/// else the shared ones (Linux strset_include)
fn put_strsets(
    nb: &mut NlBuf<'_>,
    req: &EthReq,
    dev: Option<&NetDevice>,
) -> Result<(), KernelError> {
    let want = match (req.strset_filter, dev) {
        (0, Some(_)) => PER_DEV_SETS,
        (0, None) => !PER_DEV_SETS,
        (mask, _) => mask,
    };
    let sets = nb.nest_start(ETHTOOL_A_STRSET_STRINGSETS | NLA_F_NESTED)?;
    if want & 1 << ETH_SS_STATS != 0 && dev.is_some_and(|d| stats_count(d) > 0) {
        put_stringset(nb, ETH_SS_STATS, STAT_NAMES, req.counts_only)?;
    }
    for (id, names) in GLOBAL_SETS {
        if want & 1 << id != 0 {
            put_stringset(nb, id, names, req.counts_only)?;
        }
    }
    nb.nest_end(sets)
}

#[derive(Clone, Copy)]
struct EthReq {
    cmd: u8,
    flags: u32,
    counts_only: bool,
    /// ETH_SS_* bits named by the request
    strset_filter: u32,
}

fn reply_size(req: EthReq, dev: &NetDevice) -> usize {
    let compact = req.flags & ETHTOOL_FLAG_COMPACT_BITSETS != 0;
    let info = dev.ethtool_info();
    let base = msg_size(4) + reply_hdr_size(dev);
    base + match req.cmd {
        ETHTOOL_MSG_STRSET_GET => strsets_size(&req, Some(dev)),
        ETHTOOL_MSG_LINKINFO_GET => 5 * attr_size(1),
        ETHTOOL_MSG_LINKMODES_GET => {
            2 * attr_size(1)
                + attr_size(4)
                + bitset_size(
                    &[info.advertising],
                    Some(&[info.supported]),
                    (link_mode::NWORDS * 32) as u32,
                    LINK_MODE_NAMES,
                    compact,
                )
        }
        ETHTOOL_MSG_LINKSTATE_GET => attr_size(1),
        ETHTOOL_MSG_DEBUG_GET => bitset_size(
            &[info.msglevel.unwrap_or(0)],
            None,
            MSG_CLASS_NAMES.len() as u32,
            MSG_CLASS_NAMES,
            compact,
        ),
        ETHTOOL_MSG_FEATURES_GET => {
            let f = &dev.features;
            let all = (1 << FEATURE_NAMES.len()) - 1;
            features_size(f.hw(), Some(all), compact)
                + features_size(f.wanted(), None, compact)
                + features_size(f.active(), None, compact)
                + features_size(0, None, compact)
        }
        ETHTOOL_MSG_RINGS_GET => 4 * attr_size(4),
        ETHTOOL_MSG_CHANNELS_GET => 8 * attr_size(4),
        _ => 0,
    }
}

fn build_for_dev(
    rtnl: &RtnlGuard,
    req: EthReq,
    dev: &Arc<NetDevice>,
    nl_flags: u16,
    seq: u32,
    pid: u32,
) -> Result<Vec<u8>, KernelError> {
    let sz = reply_size(req, dev);
    let mut v = nlmsg_new(sz)?;
    let mut nb = NlBuf::new(&mut v, sz);
    fill_for_dev(&mut nb, rtnl, req, dev, nl_flags, seq, pid)?;
    Ok(v)
}

fn fill_for_dev(
    nb: &mut NlBuf<'_>,
    rtnl: &RtnlGuard,
    req: EthReq,
    dev: &Arc<NetDevice>,
    nl_flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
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

    let genl = GenlHdr {
        cmd: reply_cmd,
        version: 1,
        reserved: 0,
    }
    .to_bytes();
    let m = nb.msg_put(ETHTOOL_FAMILY.id(), nl_flags, seq, pid, &genl)?;
    let r = (|| -> Result<(), KernelError> {
        match req.cmd {
            ETHTOOL_MSG_STRSET_GET => {
                put_reply_hdr(nb, ETHTOOL_A_STRSET_HEADER, dev)?;
                put_strsets(nb, &req, Some(dev))?;
            }
            ETHTOOL_MSG_LINKINFO_GET => {
                put_reply_hdr(nb, ETHTOOL_A_LINKINFO_HEADER, dev)?;
                nb.put_u8(ETHTOOL_A_LINKINFO_PORT, info.port)?;
                nb.put_u8(ETHTOOL_A_LINKINFO_PHYADDR, 0)?;
                nb.put_u8(ETHTOOL_A_LINKINFO_TP_MDIX, 0)?;
                nb.put_u8(ETHTOOL_A_LINKINFO_TP_MDIX_CTRL, 0)?;
                nb.put_u8(ETHTOOL_A_LINKINFO_TRANSCEIVER, XCVR_INTERNAL)?;
            }
            ETHTOOL_MSG_LINKMODES_GET => {
                put_reply_hdr(nb, ETHTOOL_A_LINKMODES_HEADER, dev)?;
                nb.put_u8(ETHTOOL_A_LINKMODES_AUTONEG, info.autoneg)?;
                let adv = [info.advertising];
                let sup = [info.supported];
                put_bitset(
                    nb,
                    ETHTOOL_A_LINKMODES_OURS,
                    &adv,
                    Some(&sup),
                    (link_mode::NWORDS * 32) as u32,
                    LINK_MODE_NAMES,
                    compact,
                )?;
                nb.put_u32(ETHTOOL_A_LINKMODES_SPEED, info.speed)?;
                nb.put_u8(ETHTOOL_A_LINKMODES_DUPLEX, info.duplex)?;
            }
            ETHTOOL_MSG_LINKSTATE_GET => {
                put_reply_hdr(nb, ETHTOOL_A_LINKSTATE_HEADER, dev)?;
                if let Some(link) = get_link(rtnl, dev) {
                    nb.put_u8(ETHTOOL_A_LINKSTATE_LINK, link.into())?;
                }
            }
            ETHTOOL_MSG_DEBUG_GET => {
                put_reply_hdr(nb, ETHTOOL_A_DEBUG_HEADER, dev)?;
                put_bitset(
                    nb,
                    ETHTOOL_A_DEBUG_MSGMASK,
                    &[info.msglevel.unwrap_or(0)],
                    None,
                    MSG_CLASS_NAMES.len() as u32,
                    MSG_CLASS_NAMES,
                    compact,
                )?;
            }
            ETHTOOL_MSG_FEATURES_GET => {
                put_reply_hdr(nb, ETHTOOL_A_FEATURES_HEADER, dev)?;
                let f = &dev.features;
                let all = (1 << FEATURE_NAMES.len()) - 1;
                put_features(nb, ETHTOOL_A_FEATURES_HW, f.hw(), Some(all), compact)?;
                put_features(nb, ETHTOOL_A_FEATURES_WANTED, f.wanted(), None, compact)?;
                put_features(nb, ETHTOOL_A_FEATURES_ACTIVE, f.active(), None, compact)?;
                // Linux NETIF_F_NEVER_CHANGE: none of those hk has
                put_features(nb, ETHTOOL_A_FEATURES_NOCHANGE, 0, None, compact)?;
            }
            ETHTOOL_MSG_RINGS_GET => {
                let r = info.ring.ok_or(KernelError::OperationNotSupported)?;
                put_reply_hdr(nb, ETHTOOL_A_RINGS_HEADER, dev)?;
                nb.put_u32(ETHTOOL_A_RINGS_RX_MAX, r.rx_max_pending)?;
                nb.put_u32(ETHTOOL_A_RINGS_TX_MAX, r.tx_max_pending)?;
                nb.put_u32(ETHTOOL_A_RINGS_RX, r.rx_pending)?;
                nb.put_u32(ETHTOOL_A_RINGS_TX, r.tx_pending)?;
            }
            ETHTOOL_MSG_CHANNELS_GET => {
                let ch = info.channels.ok_or(KernelError::OperationNotSupported)?;
                put_reply_hdr(nb, ETHTOOL_A_CHANNELS_HEADER, dev)?;
                nb.put_u32(ETHTOOL_A_CHANNELS_RX_MAX, ch.max_rx)?;
                nb.put_u32(ETHTOOL_A_CHANNELS_TX_MAX, ch.max_tx)?;
                nb.put_u32(ETHTOOL_A_CHANNELS_OTHER_MAX, ch.max_other)?;
                nb.put_u32(ETHTOOL_A_CHANNELS_COMBINED_MAX, ch.max_combined)?;
                nb.put_u32(ETHTOOL_A_CHANNELS_RX_COUNT, ch.rx_count)?;
                nb.put_u32(ETHTOOL_A_CHANNELS_TX_COUNT, ch.tx_count)?;
                nb.put_u32(ETHTOOL_A_CHANNELS_OTHER_COUNT, ch.other_count)?;
                nb.put_u32(ETHTOOL_A_CHANNELS_COMBINED_COUNT, ch.combined_count)?;
            }
            _ => return Err(KernelError::OperationNotSupported),
        }
        Ok(())
    })();
    nb.msg_close(m, r)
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
            let r = fill_for_dev(nb, &g, self.req, &dev, NLM_F_MULTI, self.seq, self.pid);
            drop(g);
            if matches!(r, Err(KernelError::OperationNotSupported)) {
                continue;
            }
            if !fit(nb, r)? {
                self.ifindex = dev.ifindex();
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Linux ethnl_default_doit and ethnl_default_start
fn dispatch(r: &GenlInfo<'_>) -> Result<bool, KernelError> {
    let strset = r.cmd == ETHTOOL_MSG_STRSET_GET;
    if !is_get(r.cmd) {
        return match r.cmd {
            ETHTOOL_MSG_FEATURES_SET => set_features(r),
            _ => set_dev(r),
        };
    }
    let info = parse_hdr(r, !r.is_dump() && !strset)?;
    let req = EthReq {
        cmd: r.cmd,
        flags: info.flags,
        counts_only: strset && r.attrs.has(ETHTOOL_A_STRSET_COUNTS_ONLY),
        strset_filter: if strset {
            parse_strset_filter(&r.attrs, r.ext)?
        } else {
            0
        },
    };
    let (seq, pid) = (r.h.seq, r.sk.portid());
    if r.is_dump() {
        // A device named is ignored
        let cb: Box<dyn DumpCb> = try_box(EthDump {
            req,
            ifindex: 0,
            seq,
            pid,
        })?;
        r.sk.dump_start(cb, seq)?;
        return Ok(true);
    }
    let Some(dev) = info.dev else {
        strsets_reply(r, &req)?;
        return Ok(false);
    };
    let g = rtnl::lock();
    let reply = build_for_dev(&g, req, &dev, 0, seq, pid)?;
    drop(g);
    r.sk.unicast(kernel_skb(reply, 0));
    Ok(false)
}

/// Change what a driver keeps, and tell of it if something did change
/// (Linux ethnl_default_set_doit)
fn set_dev(r: &GenlInfo<'_>) -> Result<bool, KernelError> {
    let dev = parse_hdr(r, true)?.dev.ok_or(KernelError::NoDevice)?;
    let rtnl = rtnl::lock();
    let ntf = match r.cmd {
        ETHTOOL_MSG_LINKINFO_SET => set_linkinfo(r, &rtnl, &dev)?,
        ETHTOOL_MSG_LINKMODES_SET => set_linkmodes(r, &rtnl, &dev)?,
        ETHTOOL_MSG_RINGS_SET => set_rings(r, &rtnl, &dev)?,
        ETHTOOL_MSG_CHANNELS_SET => set_channels(r, &rtnl, &dev)?,
        // No driver lets its message mask be set
        _ => return Err(KernelError::OperationNotSupported),
    };
    if let Some(ntf) = ntf {
        notify(&rtnl, r.sk.net(), &dev, ntf);
    }
    Ok(false)
}

/// Put `new`, if given, in `v`: true if that changes it (Linux
/// ethnl_update_u32)
fn update<T: PartialEq>(v: &mut T, new: Option<T>) -> bool {
    match new {
        Some(n) if n != *v => {
            *v = n;
            true
        }
        _ => false,
    }
}

fn link_failed(r: &GenlInfo<'_>, e: KernelError) -> KernelError {
    r.ext.msg("link settings update failed");
    e
}

/// Linux ethnl_set_linkinfo
fn set_linkinfo(
    r: &GenlInfo<'_>,
    rtnl: &RtnlGuard,
    dev: &NetDevice,
) -> Result<Option<Ntf>, KernelError> {
    let mut i = dev.ethtool_info();
    if !i.set.link {
        return Err(KernelError::OperationNotSupported);
    }
    let (mut phy, mut mdix) = (0, 0);
    let changed = update(&mut i.port, r.attrs.u8(ETHTOOL_A_LINKINFO_PORT)?)
        | update(&mut phy, r.attrs.u8(ETHTOOL_A_LINKINFO_PHYADDR)?)
        | update(&mut mdix, r.attrs.u8(ETHTOOL_A_LINKINFO_TP_MDIX_CTRL)?);
    if !changed {
        return Ok(None);
    }
    let plain = i.port == PORT_OTHER && i.autoneg | phy | mdix == 0;
    set::link(rtnl, dev, i.speed, i.duplex, plain).map_err(|e| link_failed(r, e))?;
    Ok(Some(Ntf::Linkinfo))
}

/// Linux ethnl_set_linkmodes
fn set_linkmodes(
    r: &GenlInfo<'_>,
    rtnl: &RtnlGuard,
    dev: &NetDevice,
) -> Result<Option<Ntf>, KernelError> {
    use KernelError::{InvalidArgument, OperationNotSupported};
    let a = &r.attrs;
    let bad = |ty, m, e| {
        r.ext.attr_msg(a.get(ty).unwrap_or_default(), m);
        Err(e)
    };
    let cfg = a.u8(ETHTOOL_A_LINKMODES_MASTER_SLAVE_CFG)?;
    // MASTER_SLAVE_CFG_MASTER_PREFERRED to _SLAVE_FORCE
    if cfg.is_some_and(|v| !(2..=5).contains(&v)) {
        return bad(
            ETHTOOL_A_LINKMODES_MASTER_SLAVE_CFG,
            "master/slave value is invalid",
            OperationNotSupported,
        );
    }
    let lanes = a.u32(ETHTOOL_A_LINKMODES_LANES)?;
    if lanes.is_some_and(|v| !v.is_power_of_two()) {
        return bad(
            ETHTOOL_A_LINKMODES_LANES,
            "lanes value is invalid",
            InvalidArgument,
        );
    }
    let mut i = dev.ethtool_info();
    if !i.set.link {
        return Err(OperationNotSupported);
    }
    if cfg.is_some() {
        return bad(
            ETHTOOL_A_LINKMODES_MASTER_SLAVE_CFG,
            "master/slave configuration not supported by device",
            OperationNotSupported,
        );
    }
    let mut changed = update(&mut i.autoneg, a.u8(ETHTOOL_A_LINKMODES_AUTONEG)?);
    if lanes.is_some() && i.autoneg == 0 {
        return bad(
            ETHTOOL_A_LINKMODES_LANES,
            "lanes configuration not supported by device",
            OperationNotSupported,
        );
    }
    changed |= lanes.is_some();
    if let Some(b) = a.get(ETHTOOL_A_LINKMODES_OURS) {
        let (val, mask) = parse_bitset(b, LINK_MODE_NAMES, r.ext)?;
        changed |= (u64::from(i.advertising) ^ val) & mask != 0;
    }
    changed |= update(&mut i.speed, a.u32(ETHTOOL_A_LINKMODES_SPEED)?)
        | update(&mut i.duplex, a.u8(ETHTOOL_A_LINKMODES_DUPLEX)?);
    if !changed {
        return Ok(None);
    }
    let plain = i.port == PORT_OTHER && i.autoneg == 0;
    set::link(rtnl, dev, i.speed, i.duplex, plain).map_err(|e| link_failed(r, e))?;
    Ok(Some(Ntf::Linkmodes))
}

/// Linux ethnl_set_rings_validate, ethnl_set_rings
fn set_rings(
    r: &GenlInfo<'_>,
    rtnl: &RtnlGuard,
    dev: &NetDevice,
) -> Result<Option<Ntf>, KernelError> {
    const EXTRA: [(u16, &str); 7] = [
        (
            ETHTOOL_A_RINGS_RX_BUF_LEN,
            "setting rx buf len not supported",
        ),
        (
            ETHTOOL_A_RINGS_TCP_DATA_SPLIT,
            "setting TCP data split is not supported",
        ),
        (
            ETHTOOL_A_RINGS_HDS_THRESH,
            "setting hds-thresh is not supported",
        ),
        (ETHTOOL_A_RINGS_CQE_SIZE, "setting cqe size not supported"),
        (ETHTOOL_A_RINGS_TX_PUSH, "setting tx push not supported"),
        (ETHTOOL_A_RINGS_RX_PUSH, "setting rx push not supported"),
        (
            ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN,
            "setting tx push buf len is not supported",
        ),
    ];
    let a = &r.attrs;
    for (ty, m) in EXTRA {
        if let Some(b) = a.get(ty) {
            r.ext.attr_msg(b, m);
            return Err(KernelError::OperationNotSupported);
        }
    }
    let info = dev.ethtool_info();
    let Some(mut ring) = info.ring.filter(|_| info.set.ring) else {
        return Err(KernelError::OperationNotSupported);
    };
    let (mut mini, mut jumbo) = (0, 0);
    let changed = update(&mut ring.rx_pending, a.u32(ETHTOOL_A_RINGS_RX)?)
        | update(&mut mini, a.u32(ETHTOOL_A_RINGS_RX_MINI)?)
        | update(&mut jumbo, a.u32(ETHTOOL_A_RINGS_RX_JUMBO)?)
        | update(&mut ring.tx_pending, a.u32(ETHTOOL_A_RINGS_TX)?);
    if !changed {
        return Ok(None);
    }
    let bad = match set::bad_ring(&ring) {
        Some(Bad::Rx) => Some(ETHTOOL_A_RINGS_RX),
        // No device has the other two
        _ if mini != 0 => Some(ETHTOOL_A_RINGS_RX_MINI),
        _ if jumbo != 0 => Some(ETHTOOL_A_RINGS_RX_JUMBO),
        Some(_) => Some(ETHTOOL_A_RINGS_TX),
        None => None,
    };
    if let Some(ty) = bad {
        let b = a.get(ty).unwrap_or_default();
        r.ext.attr_msg(b, "requested ring size exceeds maximum");
        return Err(KernelError::InvalidArgument);
    }
    dev.ethtool_set(rtnl, &EthtoolSet::Ring(ring))?;
    Ok(Some(Ntf::Rings))
}

/// Linux ethnl_set_channels
fn set_channels(
    r: &GenlInfo<'_>,
    rtnl: &RtnlGuard,
    dev: &NetDevice,
) -> Result<Option<Ntf>, KernelError> {
    let a = &r.attrs;
    let info = dev.ethtool_info();
    let Some(mut c) = info.channels.filter(|_| info.set.channels) else {
        return Err(KernelError::OperationNotSupported);
    };
    let combined = update(
        &mut c.combined_count,
        a.u32(ETHTOOL_A_CHANNELS_COMBINED_COUNT)?,
    );
    let changed = combined
        | update(&mut c.rx_count, a.u32(ETHTOOL_A_CHANNELS_RX_COUNT)?)
        | update(&mut c.tx_count, a.u32(ETHTOOL_A_CHANNELS_TX_COUNT)?)
        | update(&mut c.other_count, a.u32(ETHTOOL_A_CHANNELS_OTHER_COUNT)?);
    if !changed {
        return Ok(None);
    }
    let attr = |b| match b {
        Bad::Rx => ETHTOOL_A_CHANNELS_RX_COUNT,
        Bad::Tx => ETHTOOL_A_CHANNELS_TX_COUNT,
        Bad::Other => ETHTOOL_A_CHANNELS_OTHER_COUNT,
        Bad::Combined => ETHTOOL_A_CHANNELS_COMBINED_COUNT,
    };
    // The attribute may not be there: then the request as a whole is bad
    let bad = |ty, m| {
        match a.get(ty) {
            Some(b) => r.ext.attr_msg(b, m),
            None => r.ext.msg(m),
        }
        Err(KernelError::InvalidArgument)
    };
    if let Some(b) = set::too_many(&c) {
        return bad(attr(b), "requested channel count exceeds maximum");
    }
    if let Some(b) = set::too_few(&c) {
        return bad(
            attr(if combined { Bad::Combined } else { b }),
            "requested channel counts would result in no RX or TX channel being configured",
        );
    }
    dev.ethtool_set(rtnl, &EthtoolSet::Channels(c))?;
    Ok(Some(Ntf::Channels))
}

/// Change features by name or number, and answer with what came out
/// otherwise than asked and what changed (Linux ethnl_set_features)
fn set_features(r: &GenlInfo<'_>) -> Result<bool, KernelError> {
    let raw = r
        .attrs
        .get(ETHTOOL_A_FEATURES_WANTED)
        .ok_or(KernelError::InvalidArgument)?;
    let info = parse_hdr(r, true)?;
    let dev = info.dev.ok_or(KernelError::NoDevice)?;
    let rtnl = rtnl::lock();
    let f = &dev.features;
    let (old_active, old_wanted) = (f.active(), f.wanted());
    let (val, mask) = parse_bitset(raw, FEATURE_NAMES, r.ext)?;
    let wanted = old_wanted & !mask | val & mask;
    super::want_features(&rtnl, r.sk.net(), &dev, wanted, u64::MAX);
    let active = f.active();
    if info.flags & ETHTOOL_FLAG_OMIT_REPLY != 0 {
        drop(rtnl);
        return Ok(false);
    }
    let compact = info.flags & ETHTOOL_FLAG_COMPACT_BITSETS != 0;
    let unmet = (wanted ^ active) & mask;
    let changed = old_active ^ active;
    // Build the reply under RTNL so `dev.name()` cannot change between
    // `reply_hdr_size` and `put_reply_hdr`.
    let sz = msg_size(4)
        + reply_hdr_size(&dev)
        + features_size(wanted & unmet, Some(unmet), compact)
        + features_size(active & changed, Some(changed), compact);
    let mut v = nlmsg_new(sz)?;
    let mut nb = NlBuf::new(&mut v, sz);
    let genl = GenlHdr {
        cmd: ETHTOOL_MSG_FEATURES_SET_REPLY,
        version: 1,
        reserved: 0,
    }
    .to_bytes();
    let m = nb.msg_put(ETHTOOL_FAMILY.id(), 0, r.h.seq, r.sk.portid(), &genl)?;
    let res = (|| -> Result<(), KernelError> {
        put_reply_hdr(&mut nb, ETHTOOL_A_FEATURES_HEADER, &dev)?;
        put_features(
            &mut nb,
            ETHTOOL_A_FEATURES_WANTED,
            wanted & unmet,
            Some(unmet),
            compact,
        )?;
        put_features(
            &mut nb,
            ETHTOOL_A_FEATURES_ACTIVE,
            active & changed,
            Some(changed),
            compact,
        )
    })();
    drop(rtnl);
    nb.msg_close(m, res)?;
    r.sk.unicast(kernel_skb(v, 0));
    Ok(false)
}

/// Tell the "monitor" group what a device has now (Linux ethtool_notify,
/// ethnl_default_notify)
pub fn notify(rtnl: &RtnlGuard, net: &NetNamespace, dev: &Arc<NetDevice>, what: Ntf) {
    let (get, ntf) = what.cmds();
    let req = EthReq {
        cmd: get,
        flags: ETHTOOL_FLAG_COMPACT_BITSETS,
        counts_only: false,
        strset_filter: 0,
    };
    let group = ETHTOOL_FAMILY.group(0);
    let Ok(mut msg) = build_for_dev(rtnl, req, dev, 0, BCAST_SEQ.fetch_add(1, Relaxed), 0) else {
        return;
    };
    // The reply it is made as has another number
    msg[NLMSG_HDRLEN] = ntf;
    let skb = kernel_skb(msg, group);
    crate::net::netlink::broadcast(net, NETLINK_GENERIC, skb, 0, Gfp::KERNEL);
}

/// Numbers the notifications (Linux ethnl_bcast_seq)
static BCAST_SEQ: AtomicU32 = AtomicU32::new(1);

fn is_get(cmd: u8) -> bool {
    ETHTOOL_OPS
        .iter()
        .any(|o| o.cmd == cmd && o.dumpit.is_some())
}

/// The string sets that belong to no device (Linux strset_prepare_data)
fn strsets_reply(r: &GenlInfo<'_>, req: &EthReq) -> Result<(), KernelError> {
    if req.strset_filter & PER_DEV_SETS != 0 {
        r.ext.msg("requested per device strings without dev");
        return Err(KernelError::InvalidArgument);
    }
    let sz = msg_size(4) + strsets_size(req, None);
    let mut v = nlmsg_new(sz)?;
    let mut nb = NlBuf::new(&mut v, sz);
    let genl = GenlHdr {
        cmd: ETHTOOL_MSG_STRSET_GET_REPLY,
        version: 1,
        reserved: 0,
    }
    .to_bytes();
    let m = nb.msg_put(ETHTOOL_FAMILY.id(), 0, r.h.seq, r.sk.portid(), &genl)?;
    let res = put_strsets(&mut nb, req, None);
    nb.msg_close(m, res)?;
    r.sk.unicast(kernel_skb(v, 0));
    Ok(())
}
