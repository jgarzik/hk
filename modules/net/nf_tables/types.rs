//! nftables netlink constants, compiled expression VM, set/interval lookup,
//! token-bucket rate limiter, and ruleset data structures.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use hk_mod::drv_abi::{
    HK_NF_ACCEPT, HK_NF_CT_ESTABLISHED, HK_NF_CT_INVALID, HK_NF_CT_NEW, HK_NF_CT_RELATED,
    HK_NF_DROP, HK_NFPROTO_INET, HK_NFPROTO_IPV4, HK_NFPROTO_IPV6, HkNetDev, HkNfHookState, HkSkb,
};
use hk_mod::net::Skb;
use hk_mod::net_ext::{netdev_primary_ipv4, skb_ct_state, skb_mark, skb_set_mark};
#[cfg(not(test))]
use hk_mod::sync::{SpinLock, monotonic_ns};

unsafe extern "C" {
    fn hk_ct_apply_nat4(
        netns_id: u64,
        raw_skb: *mut HkSkb,
        is_snat: bool,
        new_ip: *const u8,
        new_port: u16,
    ) -> i32;
}

// ============================================================================
// Netfilter / nftables UAPI constants (include/uapi/linux/netfilter/nf_tables.h)
// ============================================================================

pub const NFNL_SUBSYS_NFTABLES: u8 = 10;
pub const NFNL_MSG_BATCH_BEGIN: u16 = 16;
pub const NFNL_MSG_BATCH_END: u16 = 17;

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLM_F_MULTI: u16 = 0x02;
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLA_F_NESTED: u16 = 0x8000;

pub const NFT_MSG_NEWTABLE: u8 = 0;
pub const NFT_MSG_GETTABLE: u8 = 1;
pub const NFT_MSG_DELTABLE: u8 = 2;
pub const NFT_MSG_NEWCHAIN: u8 = 3;
pub const NFT_MSG_GETCHAIN: u8 = 4;
pub const NFT_MSG_DELCHAIN: u8 = 5;
pub const NFT_MSG_NEWRULE: u8 = 6;
pub const NFT_MSG_GETRULE: u8 = 7;
pub const NFT_MSG_DELRULE: u8 = 8;
pub const NFT_MSG_NEWSET: u8 = 9;
pub const NFT_MSG_GETSET: u8 = 10;
pub const NFT_MSG_DELSET: u8 = 11;
pub const NFT_MSG_NEWSETELEM: u8 = 12;
pub const NFT_MSG_GETSETELEM: u8 = 13;
pub const NFT_MSG_DELSETELEM: u8 = 14;
pub const NFT_MSG_NEWGEN: u8 = 15;
pub const NFT_MSG_GETGEN: u8 = 16;
pub const NFT_MSG_GETOBJ: u8 = 19;
pub const NFT_MSG_GETFLOWTABLE: u8 = 23;
pub const NFT_MSG_DESTROYTABLE: u8 = 26;
pub const NFT_MSG_DESTROYCHAIN: u8 = 27;
pub const NFT_MSG_DESTROYRULE: u8 = 28;
pub const NFT_MSG_DESTROYSET: u8 = 29;
pub const NFT_MSG_DESTROYSETELEM: u8 = 30;

// List / Data / Verdict attributes
pub const NFTA_LIST_ELEM: u16 = 1;
pub const NFTA_DATA_VALUE: u16 = 1;
pub const NFTA_DATA_VERDICT: u16 = 2;
pub const NFTA_VERDICT_CODE: u16 = 1;
pub const NFTA_VERDICT_CHAIN: u16 = 2;
pub const NFTA_VERDICT_CHAIN_ID: u16 = 3;

// Table attributes
pub const NFTA_TABLE_NAME: u16 = 1;
pub const NFTA_TABLE_FLAGS: u16 = 2;
pub const NFTA_TABLE_USE: u16 = 3;
pub const NFTA_TABLE_HANDLE: u16 = 4;
pub const NFTA_TABLE_USERDATA: u16 = 6;

// Chain attributes
pub const NFTA_CHAIN_TABLE: u16 = 1;
pub const NFTA_CHAIN_HANDLE: u16 = 2;
pub const NFTA_CHAIN_NAME: u16 = 3;
pub const NFTA_CHAIN_HOOK: u16 = 4;
pub const NFTA_CHAIN_POLICY: u16 = 5;
pub const NFTA_CHAIN_USE: u16 = 6;
pub const NFTA_CHAIN_TYPE: u16 = 7;
pub const NFTA_CHAIN_FLAGS: u16 = 10;
pub const NFTA_CHAIN_ID: u16 = 11;

pub const NFTA_HOOK_HOOKNUM: u16 = 1;
pub const NFTA_HOOK_PRIORITY: u16 = 2;

// Rule attributes
pub const NFTA_RULE_TABLE: u16 = 1;
pub const NFTA_RULE_CHAIN: u16 = 2;
pub const NFTA_RULE_HANDLE: u16 = 3;
pub const NFTA_RULE_EXPRESSIONS: u16 = 4;
pub const NFTA_RULE_USERDATA: u16 = 7;
pub const NFTA_RULE_CHAIN_ID: u16 = 11;

pub const NFTA_EXPR_NAME: u16 = 1;
pub const NFTA_EXPR_DATA: u16 = 2;

// Set attributes
pub const NFTA_SET_TABLE: u16 = 1;
pub const NFTA_SET_NAME: u16 = 2;
pub const NFTA_SET_FLAGS: u16 = 3;
pub const NFTA_SET_KEY_TYPE: u16 = 4;
pub const NFTA_SET_KEY_LEN: u16 = 5;
pub const NFTA_SET_DATA_TYPE: u16 = 6;
pub const NFTA_SET_DATA_LEN: u16 = 7;
pub const NFTA_SET_DESC: u16 = 9;
pub const NFTA_SET_ID: u16 = 10;
pub const NFTA_SET_USERDATA: u16 = 13;
pub const NFTA_SET_HANDLE: u16 = 16;

pub const NFT_SET_INTERVAL: u32 = 0x04;

// Set element attributes
pub const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
pub const NFTA_SET_ELEM_LIST_SET: u16 = 2;
pub const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
pub const NFTA_SET_ELEM_LIST_SET_ID: u16 = 4;

pub const NFTA_SET_ELEM_KEY: u16 = 1;
pub const NFTA_SET_ELEM_DATA: u16 = 2;
pub const NFTA_SET_ELEM_FLAGS: u16 = 3;
pub const NFTA_SET_ELEM_KEY_END: u16 = 10;

pub const NFT_SET_ELEM_INTERVAL_END: u32 = 0x01;

// Generation attributes
pub const NFTA_GEN_ID: u16 = 1;
pub const NFTA_GEN_PROC_PID: u16 = 2;
pub const NFTA_GEN_PROC_NAME: u16 = 3;

// Verdicts (negative values are nftables control verdicts)
pub const NFT_CONTINUE: i32 = -1;
pub const NFT_BREAK: i32 = -2;
pub const NFT_JUMP: i32 = -3;
pub const NFT_GOTO: i32 = -4;
pub const NFT_RETURN: i32 = -5;

// Meta keys
pub const NFT_META_LEN: u32 = 0;
pub const NFT_META_PROTOCOL: u32 = 1;
pub const NFT_META_MARK: u32 = 3;
pub const NFT_META_IIF: u32 = 4;
pub const NFT_META_OIF: u32 = 5;
pub const NFT_META_IIFNAME: u32 = 6;
pub const NFT_META_OIFNAME: u32 = 7;
pub const NFT_META_NFPROTO: u32 = 15;
pub const NFT_META_L4PROTO: u32 = 16;

// Payload bases
pub const NFT_PAYLOAD_LL_HEADER: u32 = 0;
pub const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
pub const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;

// Cmp / Range ops
pub const NFT_CMP_EQ: u32 = 0;
pub const NFT_CMP_NEQ: u32 = 1;
pub const NFT_CMP_LT: u32 = 2;
pub const NFT_CMP_LTE: u32 = 3;
pub const NFT_CMP_GT: u32 = 4;
pub const NFT_CMP_GTE: u32 = 5;

// Bitwise ops
pub const NFT_BITWISE_BOOL: u32 = 0;
pub const NFT_BITWISE_LSHIFT: u32 = 1;
pub const NFT_BITWISE_RSHIFT: u32 = 2;

// CT keys & state bits (host byte order in Linux nft_ct.c)
pub const NFT_CT_STATE: u32 = 0;
pub const NFT_CT_L3PROTOCOL: u32 = 7;
pub const NFT_CT_PROTOCOL: u32 = 10;

pub const NF_CT_STATE_INVALID_BIT: u32 = 1 << 0;
pub const NF_CT_STATE_ESTABLISHED_BIT: u32 = 1 << 1;
pub const NF_CT_STATE_RELATED_BIT: u32 = 1 << 2;
pub const NF_CT_STATE_NEW_BIT: u32 = 1 << 3;
pub const NF_CT_STATE_UNTRACKED_BIT: u32 = 1 << 6;

// Limit types & flags
pub const NFT_LIMIT_PKT_BYTES: u32 = 1;
pub const NFT_LIMIT_F_INV: u32 = 1;

// Lookup flags
pub const NFT_LOOKUP_F_INV: u32 = 1;

// NAT types
pub const NFT_NAT_SNAT: u32 = 0;

// ============================================================================
// Netlink attribute parsing helpers
// ============================================================================

pub struct NlaIter<'a> {
    buf: &'a [u8],
}

impl<'a> NlaIter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
}

impl<'a> Iterator for NlaIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.len() < 4 {
            return None;
        }
        let len = usize::from(u16::from_ne_bytes([self.buf[0], self.buf[1]]));
        let ty = u16::from_ne_bytes([self.buf[2], self.buf[3]]) & 0x3fff;
        if len < 4 || len > self.buf.len() {
            self.buf = &[];
            return None;
        }
        let val = &self.buf[4..len];
        let step = (len + 3) & !3;
        self.buf = &self.buf[step.min(self.buf.len())..];
        Some((ty, val))
    }
}

pub fn nla_be32(val: &[u8]) -> Option<u32> {
    val.get(..4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn nla_be64(val: &[u8]) -> Option<u64> {
    val.get(..8)
        .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

pub fn nla_str(val: &[u8]) -> String {
    let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
    String::from(core::str::from_utf8(&val[..end]).unwrap_or(""))
}

pub fn parse_data_value(nested: &[u8]) -> Option<Vec<u8>> {
    for (ty, val) in NlaIter::new(nested) {
        if ty == NFTA_DATA_VALUE {
            return Some(Vec::from(val));
        }
    }
    None
}

// ============================================================================
// Ruleset & Compiled Expression VM
// ============================================================================

#[cfg(not(test))]
fn now_ns() -> u64 {
    monotonic_ns()
}

#[cfg(test)]
fn now_ns() -> u64 {
    0
}

#[cfg(not(test))]
pub struct BucketLock(SpinLock<Bucket>);

#[cfg(not(test))]
impl BucketLock {
    fn try_new(b: Bucket) -> hk_mod::err::ModResult<Self> {
        Ok(Self(SpinLock::try_new(b, 41)?))
    }

    fn with_locked<R>(&self, f: impl FnOnce(&mut Bucket) -> R) -> R {
        let mut g = self.0.lock();
        f(&mut g)
    }
}

#[cfg(test)]
pub struct BucketLock(std::sync::Mutex<Bucket>);

#[cfg(test)]
impl BucketLock {
    fn try_new(b: Bucket) -> hk_mod::err::ModResult<Self> {
        Ok(Self(std::sync::Mutex::new(b)))
    }

    fn with_locked<R>(&self, f: impl FnOnce(&mut Bucket) -> R) -> R {
        let mut g = self.0.lock().expect("bucket lock poisoned");
        f(&mut g)
    }
}

/// Token-bucket state for a `limit` expression (zero heap allocations).
pub struct LimitState {
    pub rate: u64,
    pub unit_ns: u64,
    pub burst: u64,
    pub is_bytes: bool,
    pub invert: bool,
    pub bucket: BucketLock,
}

pub struct Bucket {
    pub tokens: u64,
    pub last_ns: u64,
}

impl LimitState {
    pub fn try_new(
        rate: u64,
        unit_secs: u64,
        burst: u32,
        is_bytes: bool,
        invert: bool,
    ) -> hk_mod::err::ModResult<Arc<Self>> {
        let rate = rate.max(1);
        let unit_ns = unit_secs.max(1).saturating_mul(1_000_000_000);
        let burst = if burst == 0 {
            if is_bytes { rate } else { 5 }
        } else {
            u64::from(burst)
        };
        let cap = burst.max(rate);
        hk_mod::try_arc(Self {
            rate,
            unit_ns,
            burst: cap,
            is_bytes,
            invert,
            bucket: BucketLock::try_new(Bucket {
                tokens: cap.saturating_mul(1_000_000),
                last_ns: now_ns(),
            })?,
        })
    }

    /// Evaluate token bucket; returns `true` if packet passes the limit check.
    pub fn check(&self, pkt_len: usize) -> bool {
        let now = now_ns();
        let cost = if self.is_bytes { pkt_len as u64 } else { 1 }.saturating_mul(1_000_000);
        let max_tokens = self.burst.saturating_mul(1_000_000);
        let allowed = self.bucket.with_locked(|b| {
            let elapsed = now.saturating_sub(b.last_ns);
            if elapsed > 0 {
                // Refill = elapsed * rate * 1_000_000 / unit_ns using u128 to prevent overflow.
                let add = ((u128::from(elapsed) * u128::from(self.rate) * 1_000_000u128)
                    / u128::from(self.unit_ns)) as u64;
                if add > 0 {
                    b.tokens = b.tokens.saturating_add(add).min(max_tokens);
                    b.last_ns = now;
                }
            }
            if b.tokens >= cost {
                b.tokens -= cost;
                true
            } else {
                false
            }
        });
        if self.invert { !allowed } else { allowed }
    }
}

pub struct CounterState {
    pub packets: AtomicU64,
    pub bytes: AtomicU64,
}

impl CounterState {
    pub fn try_new(packets: u64, bytes: u64) -> hk_mod::err::ModResult<Arc<Self>> {
        hk_mod::try_arc(Self {
            packets: AtomicU64::new(packets),
            bytes: AtomicU64::new(bytes),
        })
    }
}

#[derive(Clone)]
pub enum Expr {
    MetaLoad {
        dreg: u32,
        key: u32,
    },
    MetaStore {
        sreg: u32,
        key: u32,
    },
    Payload {
        dreg: u32,
        base: u32,
        offset: u32,
        len: u32,
    },
    Cmp {
        sreg: u32,
        op: u32,
        data: Vec<u8>,
    },
    Range {
        sreg: u32,
        op: u32,
        from: Vec<u8>,
        to: Vec<u8>,
    },
    Bitwise {
        sreg: u32,
        dreg: u32,
        len: u32,
        op: u32,
        mask: Vec<u8>,
        xor: Vec<u8>,
        shift: u32,
    },
    Byteorder {
        sreg: u32,
        dreg: u32,
        len: u32,
        size: u32,
    },
    CtLoad {
        dreg: u32,
        key: u32,
    },
    Lookup {
        set_name: String,
        sreg: u32,
        dreg: Option<u32>,
        invert: bool,
    },
    Limit(Arc<LimitState>),
    Counter(Arc<CounterState>),
    ImmediateData {
        dreg: u32,
        data: Vec<u8>,
    },
    ImmediateVerdict {
        verdict: i32,
        chain: Option<String>,
    },
    Masq,
    Nat {
        nat_type: u32,
        reg_addr: u32,
        reg_proto: u32,
    },
    Noop,
}

#[derive(Clone)]
pub struct RawExpr {
    pub name: String,
    pub data: Vec<u8>,
    pub compiled: Expr,
}

#[derive(Clone)]
pub struct Rule {
    pub handle: u64,
    pub exprs: Vec<RawExpr>,
    pub userdata: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct SetElem {
    pub key: Vec<u8>,
    pub key_end: Option<Vec<u8>>,
    pub data: Option<Vec<u8>>,
    pub flags: u32,
}

#[derive(Clone)]
pub struct NftSet {
    pub name: String,
    pub handle: u64,
    pub flags: u32,
    pub key_type: u32,
    pub key_len: u32,
    pub data_type: Option<u32>,
    pub data_len: Option<u32>,
    pub desc: Option<Vec<u8>>,
    pub userdata: Option<Vec<u8>>,
    pub elems: Vec<SetElem>,
}

impl NftSet {
    /// Look up `key` in this set (exact hash match or half-open interval match).
    pub fn lookup(&self, key: &[u8]) -> Option<Option<&[u8]>> {
        if self.flags & NFT_SET_INTERVAL != 0 {
            // Handle explicit `[key, key_end)` elements first if present.
            for e in &self.elems {
                if let Some(end) = &e.key_end
                    && key >= e.key.as_slice()
                    && key < end.as_slice()
                {
                    return Some(e.data.as_deref());
                }
            }
            // Standard Linux nftables interval encoding: sorted elements with
            // `NFT_SET_ELEM_INTERVAL_END` marking half-open range end boundaries.
            let mut best: Option<&SetElem> = None;
            for e in &self.elems {
                if e.key_end.is_some() {
                    continue;
                }
                if e.key.as_slice() <= key
                    && best.is_none_or(|b| e.key.as_slice() >= b.key.as_slice())
                {
                    best = Some(e);
                }
            }
            if let Some(b) = best
                && (b.flags & NFT_SET_ELEM_INTERVAL_END) == 0
            {
                return Some(b.data.as_deref());
            }
            None
        } else {
            self.elems
                .iter()
                .find(|e| e.key.as_slice() == key)
                .map(|e| e.data.as_deref())
        }
    }
}

#[derive(Clone, Copy)]
pub struct ChainHook {
    pub hooknum: u32,
    pub priority: i32,
}

#[derive(Clone)]
pub struct Chain {
    pub name: String,
    pub handle: u64,
    pub chain_type: Option<String>,
    pub hook: Option<ChainHook>,
    pub policy: u32,
    pub flags: u32,
    pub rules: Vec<Rule>,
}

#[derive(Clone)]
pub struct Table {
    pub family: u8,
    pub name: String,
    pub handle: u64,
    pub flags: u32,
    pub userdata: Option<Vec<u8>>,
    pub chains: Vec<Chain>,
    pub sets: Vec<NftSet>,
}

#[derive(Clone, Default)]
pub struct NetnsRuleset {
    pub tables: Vec<Table>,
    pub next_handle: u64,
    pub next_anon_set: u64,
}

impl NetnsRuleset {
    pub fn alloc_handle(&mut self) -> u64 {
        self.next_handle += 1;
        self.next_handle
    }

    pub fn alloc_anon_set_name(&mut self, tmpl: &str) -> String {
        let id = self.next_anon_set;
        self.next_anon_set += 1;
        if let Some((pre, post)) = tmpl.split_once("%d") {
            alloc::format!("{pre}{id}{post}")
        } else {
            alloc::format!("__set{id}")
        }
    }
}

/// Convert an nftables register index (`NFT_REG_1..4` or `NFT_REG32_00..15`) to
/// its byte offset inside the 64-byte register bank.
#[inline]
pub fn reg_byte_offset(reg: u32) -> Option<usize> {
    if (1..=4).contains(&reg) {
        Some(((reg - 1) * 16) as usize)
    } else if (8..=23).contains(&reg) {
        Some(((reg - 8) * 4) as usize)
    } else {
        None
    }
}

fn l4_info(pf: u8, pkt: &[u8]) -> (u8, usize) {
    match pf {
        HK_NFPROTO_IPV4 => {
            if pkt.len() < 20 {
                return (0, 0);
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            (pkt[9], ihl)
        }
        HK_NFPROTO_IPV6 => {
            if pkt.len() < 40 {
                return (0, 0);
            }
            (pkt[6], 40)
        }
        _ => (0, 0),
    }
}

fn ct_state_to_bits(ct_state: u8) -> u32 {
    match ct_state {
        HK_NF_CT_NEW => NF_CT_STATE_NEW_BIT,
        HK_NF_CT_ESTABLISHED => NF_CT_STATE_ESTABLISHED_BIT,
        HK_NF_CT_RELATED => NF_CT_STATE_RELATED_BIT,
        HK_NF_CT_INVALID => NF_CT_STATE_INVALID_BIT,
        _ => NF_CT_STATE_UNTRACKED_BIT,
    }
}

fn write_ifname(dev: *const HkNetDev, dst: &mut [u8; 16]) {
    dst.fill(0);
    if dev.is_null() {
        return;
    }
    // SAFETY: `dev` is live during the Netfilter hook invocation.
    let len = unsafe { hk_mod::drv_abi::hk_netdev_name(dev, dst.as_mut_ptr(), 15) };
    let n = len.min(15);
    dst[n] = 0;
}

/// Evaluate one chain against a packet; returns `NF_ACCEPT`, `NF_DROP`, or
/// `NFT_RETURN` (internal).
pub fn eval_chain(
    table: &Table,
    chain: &Chain,
    st: &HkNfHookState,
    raw_skb: *mut HkSkb,
    depth: u8,
) -> i32 {
    if depth > 8 {
        return HK_NF_DROP as i32;
    }
    // SAFETY: borrow `raw_skb` without taking drop ownership.
    let mut skb = core::mem::ManuallyDrop::new(unsafe { Skb::from_raw(raw_skb) });
    let total_len = skb.len();
    let pull_len = 64.min(total_len);
    let _ = skb.may_pull(pull_len);
    let pkt = skb.head();
    let (l4_proto, th_off) = l4_info(st.pf, pkt);

    for rule in &chain.rules {
        let mut regs = [0u8; 64];
        let mut verdict = NFT_CONTINUE;

        for re in &rule.exprs {
            match &re.compiled {
                Expr::MetaLoad { dreg, key } => {
                    let Some(off) = reg_byte_offset(*dreg) else {
                        verdict = NFT_BREAK;
                        break;
                    };
                    match *key {
                        NFT_META_LEN => {
                            let v = (total_len as u32).to_ne_bytes();
                            regs[off..off + 4].copy_from_slice(&v);
                        }
                        NFT_META_PROTOCOL => {
                            let proto: u16 = if st.pf == HK_NFPROTO_IPV6 {
                                0x86dd
                            } else {
                                0x0800
                            };
                            regs[off..off + 4].fill(0);
                            regs[off..off + 2].copy_from_slice(&proto.to_be_bytes());
                        }
                        NFT_META_MARK => {
                            // SAFETY: `raw_skb` is live.
                            let m = unsafe { skb_mark(raw_skb) };
                            regs[off..off + 4].copy_from_slice(&m.to_ne_bytes());
                        }
                        NFT_META_IIF => {
                            regs[off..off + 4].copy_from_slice(&st.in_ifindex.to_ne_bytes());
                        }
                        NFT_META_OIF => {
                            regs[off..off + 4].copy_from_slice(&st.out_ifindex.to_ne_bytes());
                        }
                        NFT_META_IIFNAME => {
                            if off + 16 <= regs.len() {
                                let mut name = [0u8; 16];
                                write_ifname(st.in_dev, &mut name);
                                regs[off..off + 16].copy_from_slice(&name);
                            }
                        }
                        NFT_META_OIFNAME => {
                            if off + 16 <= regs.len() {
                                let mut name = [0u8; 16];
                                write_ifname(st.out_dev, &mut name);
                                regs[off..off + 16].copy_from_slice(&name);
                            }
                        }
                        NFT_META_NFPROTO => {
                            regs[off..off + 4].fill(0);
                            regs[off] = st.pf;
                        }
                        NFT_META_L4PROTO => {
                            regs[off..off + 4].fill(0);
                            regs[off] = l4_proto;
                        }
                        _ => {
                            verdict = NFT_BREAK;
                            break;
                        }
                    }
                }
                Expr::MetaStore { sreg, key } => {
                    if *key == NFT_META_MARK
                        && let Some(off) = reg_byte_offset(*sreg)
                    {
                        let m = u32::from_ne_bytes([
                            regs[off],
                            regs[off + 1],
                            regs[off + 2],
                            regs[off + 3],
                        ]);
                        // SAFETY: `raw_skb` is live.
                        unsafe { skb_set_mark(raw_skb, m) };
                    }
                }
                Expr::Payload {
                    dreg,
                    base,
                    offset,
                    len,
                } => {
                    let Some(reg_off) = reg_byte_offset(*dreg) else {
                        verdict = NFT_BREAK;
                        break;
                    };
                    let base_off = match *base {
                        NFT_PAYLOAD_NETWORK_HEADER | NFT_PAYLOAD_LL_HEADER => 0usize,
                        NFT_PAYLOAD_TRANSPORT_HEADER => th_off,
                        _ => {
                            verdict = NFT_BREAK;
                            break;
                        }
                    };
                    let start = base_off.saturating_add(*offset as usize);
                    let n = *len as usize;
                    if n == 0 || reg_off + n > regs.len() || start + n > pkt.len() {
                        verdict = NFT_BREAK;
                        break;
                    }
                    // Zero the 4-byte-aligned register words before loading sub-word fields.
                    let clear_end = (reg_off + ((n + 3) & !3)).min(regs.len());
                    regs[reg_off..clear_end].fill(0);
                    regs[reg_off..reg_off + n].copy_from_slice(&pkt[start..start + n]);
                }
                Expr::Cmp { sreg, op, data } => {
                    let Some(off) = reg_byte_offset(*sreg) else {
                        verdict = NFT_BREAK;
                        break;
                    };
                    if off + data.len() > regs.len() {
                        verdict = NFT_BREAK;
                        break;
                    }
                    let lhs = &regs[off..off + data.len()];
                    let rhs = data.as_slice();
                    let ok = match *op {
                        NFT_CMP_EQ => lhs == rhs,
                        NFT_CMP_NEQ => lhs != rhs,
                        NFT_CMP_LT => lhs < rhs,
                        NFT_CMP_LTE => lhs <= rhs,
                        NFT_CMP_GT => lhs > rhs,
                        NFT_CMP_GTE => lhs >= rhs,
                        _ => false,
                    };
                    if !ok {
                        verdict = NFT_BREAK;
                        break;
                    }
                }
                Expr::Range { sreg, op, from, to } => {
                    let Some(off) = reg_byte_offset(*sreg) else {
                        verdict = NFT_BREAK;
                        break;
                    };
                    let n = from.len();
                    if n != to.len() || off + n > regs.len() {
                        verdict = NFT_BREAK;
                        break;
                    }
                    let lhs = &regs[off..off + n];
                    let in_range = lhs >= from.as_slice() && lhs <= to.as_slice();
                    let ok = if *op == NFT_CMP_NEQ {
                        !in_range
                    } else {
                        in_range
                    };
                    if !ok {
                        verdict = NFT_BREAK;
                        break;
                    }
                }
                Expr::Bitwise {
                    sreg,
                    dreg,
                    len,
                    op,
                    mask,
                    xor,
                    shift,
                } => {
                    let (Some(so), Some(doff)) = (reg_byte_offset(*sreg), reg_byte_offset(*dreg))
                    else {
                        verdict = NFT_BREAK;
                        break;
                    };
                    let n = *len as usize;
                    if so + n > regs.len() || doff + n > regs.len() {
                        verdict = NFT_BREAK;
                        break;
                    }
                    let mut tmp = [0u8; 64];
                    tmp[..n].copy_from_slice(&regs[so..so + n]);
                    match *op {
                        NFT_BITWISE_BOOL => {
                            for (i, byte) in tmp.iter_mut().enumerate().take(n) {
                                let m = mask.get(i).copied().unwrap_or(0xff);
                                let x = xor.get(i).copied().unwrap_or(0);
                                *byte = (*byte & m) ^ x;
                            }
                        }
                        NFT_BITWISE_LSHIFT if n == 4 => {
                            let v = u32::from_ne_bytes([tmp[0], tmp[1], tmp[2], tmp[3]])
                                .wrapping_shl(*shift);
                            tmp[..4].copy_from_slice(&v.to_ne_bytes());
                        }
                        NFT_BITWISE_RSHIFT if n == 4 => {
                            let v = u32::from_ne_bytes([tmp[0], tmp[1], tmp[2], tmp[3]])
                                .wrapping_shr(*shift);
                            tmp[..4].copy_from_slice(&v.to_ne_bytes());
                        }
                        _ => {}
                    }
                    regs[doff..doff + n].copy_from_slice(&tmp[..n]);
                }
                Expr::Byteorder {
                    sreg,
                    dreg,
                    len,
                    size,
                } => {
                    let (Some(so), Some(doff)) = (reg_byte_offset(*sreg), reg_byte_offset(*dreg))
                    else {
                        verdict = NFT_BREAK;
                        break;
                    };
                    let n = *len as usize;
                    if so + n > regs.len() || doff + n > regs.len() {
                        verdict = NFT_BREAK;
                        break;
                    }
                    let mut tmp = [0u8; 64];
                    tmp[..n].copy_from_slice(&regs[so..so + n]);
                    match *size {
                        2 => {
                            for chunk in tmp[..n].as_chunks_mut::<2>().0 {
                                chunk.reverse();
                            }
                        }
                        4 => {
                            for chunk in tmp[..n].as_chunks_mut::<4>().0 {
                                chunk.reverse();
                            }
                        }
                        8 => {
                            for chunk in tmp[..n].as_chunks_mut::<8>().0 {
                                chunk.reverse();
                            }
                        }
                        _ => {}
                    }
                    regs[doff..doff + n].copy_from_slice(&tmp[..n]);
                }
                Expr::CtLoad { dreg, key } => {
                    let Some(off) = reg_byte_offset(*dreg) else {
                        verdict = NFT_BREAK;
                        break;
                    };
                    match *key {
                        NFT_CT_STATE => {
                            // SAFETY: `raw_skb` is live.
                            let bits = ct_state_to_bits(unsafe { skb_ct_state(raw_skb) });
                            regs[off..off + 4].copy_from_slice(&bits.to_ne_bytes());
                        }
                        NFT_CT_L3PROTOCOL => {
                            regs[off..off + 4].fill(0);
                            regs[off] = st.pf;
                        }
                        NFT_CT_PROTOCOL => {
                            regs[off..off + 4].fill(0);
                            regs[off] = l4_proto;
                        }
                        _ => {
                            regs[off..off + 4].fill(0);
                        }
                    }
                }
                Expr::Lookup {
                    set_name,
                    sreg,
                    dreg,
                    invert,
                } => {
                    let Some(so) = reg_byte_offset(*sreg) else {
                        verdict = NFT_BREAK;
                        break;
                    };
                    let Some(set) = table.sets.iter().find(|s| &s.name == set_name) else {
                        verdict = NFT_BREAK;
                        break;
                    };
                    let klen = set.key_len as usize;
                    if so + klen > regs.len() {
                        verdict = NFT_BREAK;
                        break;
                    }
                    let found = set.lookup(&regs[so..so + klen]);
                    let matched = found.is_some() ^ *invert;
                    if !matched {
                        verdict = NFT_BREAK;
                        break;
                    }
                    if let (Some(dr), Some(Some(val))) = (*dreg, found)
                        && let Some(doff) = reg_byte_offset(dr)
                        && doff + val.len() <= regs.len()
                    {
                        regs[doff..doff + val.len()].copy_from_slice(val);
                    }
                }
                Expr::Limit(lim) => {
                    if !lim.check(total_len) {
                        verdict = NFT_BREAK;
                        break;
                    }
                }
                Expr::Counter(c) => {
                    c.packets.fetch_add(1, Ordering::Relaxed);
                    c.bytes.fetch_add(total_len as u64, Ordering::Relaxed);
                }
                Expr::ImmediateData { dreg, data } => {
                    if let Some(off) = reg_byte_offset(*dreg)
                        && off + data.len() <= regs.len()
                    {
                        regs[off..off + data.len()].copy_from_slice(data);
                    }
                }
                Expr::ImmediateVerdict {
                    verdict: v,
                    chain: target,
                } => match *v {
                    NFT_JUMP => {
                        if let Some(cname) = target
                            && let Some(sub) = table.chains.iter().find(|c| &c.name == cname)
                        {
                            let sub_v = eval_chain(table, sub, st, raw_skb, depth + 1);
                            if sub_v != NFT_RETURN && sub_v != NFT_CONTINUE {
                                return sub_v;
                            }
                        }
                    }
                    NFT_GOTO => {
                        if let Some(cname) = target
                            && let Some(sub) = table.chains.iter().find(|c| &c.name == cname)
                        {
                            return eval_chain(table, sub, st, raw_skb, depth + 1);
                        }
                        return NFT_RETURN;
                    }
                    other => {
                        verdict = other;
                        break;
                    }
                },
                Expr::Masq => {
                    if st.pf == HK_NFPROTO_IPV4
                        && !st.out_dev.is_null()
                        && let Some(ip4) = {
                            // SAFETY: `st.out_dev` is live during hook.
                            unsafe { netdev_primary_ipv4(st.out_dev) }
                        }
                    {
                        // SAFETY: `raw_skb` is live and `ip4` is 4 bytes.
                        let _ = unsafe {
                            hk_ct_apply_nat4(st.netns_id, raw_skb, true, ip4.as_ptr(), 0)
                        };
                    }
                }
                Expr::Nat {
                    nat_type,
                    reg_addr,
                    reg_proto,
                } => {
                    if st.pf == HK_NFPROTO_IPV4
                        && let Some(aoff) = reg_byte_offset(*reg_addr)
                    {
                        let mut ip4 = [0u8; 4];
                        ip4.copy_from_slice(&regs[aoff..aoff + 4]);
                        let port = if *reg_proto != 0
                            && let Some(poff) = reg_byte_offset(*reg_proto)
                        {
                            u16::from_be_bytes([regs[poff], regs[poff + 1]])
                        } else {
                            0
                        };
                        let is_snat = *nat_type == NFT_NAT_SNAT;
                        // SAFETY: `raw_skb` is live and `ip4` is 4 bytes.
                        let _ = unsafe {
                            hk_ct_apply_nat4(st.netns_id, raw_skb, is_snat, ip4.as_ptr(), port)
                        };
                    }
                }
                Expr::Noop => {}
            }
        }

        match verdict {
            NFT_CONTINUE | NFT_BREAK => {}
            NFT_RETURN => return NFT_RETURN,
            v if v == HK_NF_ACCEPT as i32 => return HK_NF_ACCEPT as i32,
            v if v == HK_NF_DROP as i32 => return HK_NF_DROP as i32,
            _ => {}
        }
    }

    if chain.hook.is_some() {
        chain.policy as i32
    } else {
        NFT_RETURN
    }
}

/// Evaluate all base chains matching `(pf, hook)` in `ruleset` sorted by priority.
pub fn eval_hook(ruleset: &NetnsRuleset, st: &HkNfHookState, raw_skb: *mut HkSkb) -> u32 {
    // Collect matching `(priority, table_idx, chain_idx)` on stack (zero alloc).
    let mut matched: [(i32, usize, usize); 32] = [(0, 0, 0); 32];
    let mut count = 0usize;
    for (ti, tbl) in ruleset.tables.iter().enumerate() {
        if tbl.family != st.pf && tbl.family != HK_NFPROTO_INET {
            continue;
        }
        for (ci, ch) in tbl.chains.iter().enumerate() {
            if let Some(h) = ch.hook
                && h.hooknum == u32::from(st.hook)
                && count < matched.len()
            {
                matched[count] = (h.priority, ti, ci);
                count += 1;
            }
        }
    }
    if count == 0 {
        return HK_NF_ACCEPT;
    }
    // Insertion sort by priority (tiny array, zero allocation).
    for i in 1..count {
        let cur = matched[i];
        let mut j = i;
        while j > 0 && matched[j - 1].0 > cur.0 {
            matched[j] = matched[j - 1];
            j -= 1;
        }
        matched[j] = cur;
    }
    for &(_, ti, ci) in &matched[..count] {
        let tbl = &ruleset.tables[ti];
        let ch = &tbl.chains[ci];
        let v = eval_chain(tbl, ch, st, raw_skb, 0);
        if v == HK_NF_DROP as i32 {
            return HK_NF_DROP;
        }
    }
    HK_NF_ACCEPT
}
