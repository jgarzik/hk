//! Loadable `nf_tables.ko` transactional netfilter ruleset & VM module.
//!
//! Handles `NFNL_SUBSYS_NFTABLES` (subsystem 10) batches and queries from
//! userspace `nft(8)`, compiles rule expressions into an allocation-free
//! register VM, and evaluates per-netns base chains across IPv4/IPv6/inet
//! Netfilter hooks.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(dead_code))]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

use hk_mod::drv_abi::{
    HK_NF_ACCEPT, HK_NF_INET_FORWARD, HK_NF_INET_LOCAL_IN, HK_NF_INET_LOCAL_OUT,
    HK_NF_INET_POST_ROUTING, HK_NF_INET_PRE_ROUTING, HK_NFPROTO_INET, HkNfHookState, HkNlSock,
    HkSkb,
};
use hk_mod::err::{EEXIST, EINVAL, ENOENT, ENOMEM, ModResult};
use hk_mod::net_ext::{NfHookReg, nfnl_register_subsys, nfnl_unregister_subsys, nl_unicast};
use hk_mod::sync::{SleepMutex, SpinLock};
use hk_mod::{ModuleSlot, define_module, try_arc};

mod types;

use types::*;

// ============================================================================
// Netlink message encoding helpers
// ============================================================================

struct NlMsgBuilder {
    buf: Vec<u8>,
}

impl NlMsgBuilder {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn begin_msg(
        &mut self,
        msg_type: u16,
        flags: u16,
        seq: u32,
        pid: u32,
        family: u8,
        res_id: u16,
    ) -> usize {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u32.to_ne_bytes());
        self.buf.extend_from_slice(&msg_type.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&seq.to_ne_bytes());
        self.buf.extend_from_slice(&pid.to_ne_bytes());
        // `struct nfgenmsg`: nfgen_family (u8), version (u8 = 0), res_id (be16)
        self.buf.push(family);
        self.buf.push(0);
        self.buf.extend_from_slice(&res_id.to_be_bytes());
        start
    }

    fn end_msg(&mut self, start: usize) {
        let len = (self.buf.len() - start) as u32;
        self.buf[start..start + 4].copy_from_slice(&len.to_ne_bytes());
        let aligned = (self.buf.len() + 3) & !3;
        self.buf.resize(aligned, 0);
    }

    fn put_attr(&mut self, ty: u16, val: &[u8]) {
        let raw_len = (4 + val.len()) as u16;
        self.buf.extend_from_slice(&raw_len.to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(val);
        let aligned = (self.buf.len() + 3) & !3;
        self.buf.resize(aligned, 0);
    }

    fn put_str(&mut self, ty: u16, s: &str) {
        let raw_len = (4 + s.len() + 1) as u16;
        self.buf.extend_from_slice(&raw_len.to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        let aligned = (self.buf.len() + 3) & !3;
        self.buf.resize(aligned, 0);
    }

    fn put_be32(&mut self, ty: u16, v: u32) {
        self.put_attr(ty, &v.to_be_bytes());
    }

    fn put_be64(&mut self, ty: u16, v: u64) {
        self.put_attr(ty, &v.to_be_bytes());
    }

    fn nest_start(&mut self, ty: u16) -> usize {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
        start
    }

    fn nest_end(&mut self, start: usize) {
        let len = (self.buf.len() - start) as u16;
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
        let aligned = (self.buf.len() + 3) & !3;
        self.buf.resize(aligned, 0);
    }

    fn push_done(&mut self, seq: u32, pid: u32) {
        let start = self.buf.len();
        self.buf.extend_from_slice(&20u32.to_ne_bytes());
        self.buf.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        self.buf.extend_from_slice(&NLM_F_MULTI.to_ne_bytes());
        self.buf.extend_from_slice(&seq.to_ne_bytes());
        self.buf.extend_from_slice(&pid.to_ne_bytes());
        self.buf.extend_from_slice(&0i32.to_ne_bytes());
        let _ = start;
    }

    fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

fn send_ack(nl_sock: *const HkNlSock, req_hdr: &[u8], pid: u32, err: i32) {
    if req_hdr.len() < 16 {
        return;
    }
    let seq = u32::from_ne_bytes([req_hdr[8], req_hdr[9], req_hdr[10], req_hdr[11]]);
    let mut msg = Vec::new();
    let total = 36u32;
    if msg.try_reserve_exact(total as usize).is_err() {
        return;
    }
    msg.extend_from_slice(&total.to_ne_bytes());
    msg.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&pid.to_ne_bytes());
    msg.extend_from_slice(&err.to_ne_bytes());
    msg.extend_from_slice(&req_hdr[..16]);
    // SAFETY: `nl_sock` is live during `nfnl_handler`.
    let _ = unsafe { nl_unicast(nl_sock, &msg) };
}

// ============================================================================
// Expression parser (compiles netlink NFTA_EXPR_* into `Expr`)
// ============================================================================

fn compile_expr(
    name: &str,
    data: &[u8],
    set_ids: &BTreeMap<u32, String>,
    chain_ids: &BTreeMap<u32, String>,
) -> ModResult<Expr> {
    match name {
        "meta" => {
            let (mut dreg, mut sreg, mut key) = (None, None, 0u32);
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => dreg = nla_be32(val),
                    2 => key = nla_be32(val).unwrap_or(0),
                    3 => sreg = nla_be32(val),
                    _ => {}
                }
            }
            if let Some(d) = dreg {
                Ok(Expr::MetaLoad { dreg: d, key })
            } else if let Some(s) = sreg {
                Ok(Expr::MetaStore { sreg: s, key })
            } else {
                Ok(Expr::Noop)
            }
        }
        "payload" => {
            let (mut dreg, mut base, mut offset, mut len) = (0u32, 0u32, 0u32, 0u32);
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => dreg = nla_be32(val).unwrap_or(0),
                    2 => base = nla_be32(val).unwrap_or(0),
                    3 => offset = nla_be32(val).unwrap_or(0),
                    4 => len = nla_be32(val).unwrap_or(0),
                    _ => {}
                }
            }
            Ok(Expr::Payload {
                dreg,
                base,
                offset,
                len,
            })
        }
        "cmp" => {
            let (mut sreg, mut op, mut cmp_data) = (0u32, 0u32, Vec::new());
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => sreg = nla_be32(val).unwrap_or(0),
                    2 => op = nla_be32(val).unwrap_or(0),
                    3 => cmp_data = parse_data_value(val).unwrap_or_default(),
                    _ => {}
                }
            }
            Ok(Expr::Cmp {
                sreg,
                op,
                data: cmp_data,
            })
        }
        "range" => {
            let (mut sreg, mut op, mut from, mut to) = (0u32, 0u32, Vec::new(), Vec::new());
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => sreg = nla_be32(val).unwrap_or(0),
                    2 => op = nla_be32(val).unwrap_or(0),
                    3 => from = parse_data_value(val).unwrap_or_default(),
                    4 => to = parse_data_value(val).unwrap_or_default(),
                    _ => {}
                }
            }
            Ok(Expr::Range { sreg, op, from, to })
        }
        "bitwise" => {
            let (mut sreg, mut dreg, mut len, mut op) = (0u32, 0u32, 0u32, NFT_BITWISE_BOOL);
            let (mut mask, mut xor, mut shift) = (Vec::new(), Vec::new(), 0u32);
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => sreg = nla_be32(val).unwrap_or(0),
                    2 => dreg = nla_be32(val).unwrap_or(0),
                    3 => len = nla_be32(val).unwrap_or(0),
                    4 => mask = parse_data_value(val).unwrap_or_default(),
                    5 => xor = parse_data_value(val).unwrap_or_default(),
                    6 => op = nla_be32(val).unwrap_or(NFT_BITWISE_BOOL),
                    7 => {
                        if let Some(d) = parse_data_value(val)
                            && d.len() >= 4
                        {
                            shift = u32::from_ne_bytes([d[0], d[1], d[2], d[3]]);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Expr::Bitwise {
                sreg,
                dreg,
                len,
                op,
                mask,
                xor,
                shift,
            })
        }
        "byteorder" => {
            let (mut sreg, mut dreg, mut len, mut size) = (0, 0, 0, 0);
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => sreg = nla_be32(val).unwrap_or(0),
                    2 => dreg = nla_be32(val).unwrap_or(0),
                    4 => len = nla_be32(val).unwrap_or(0),
                    5 => size = nla_be32(val).unwrap_or(0),
                    _ => {}
                }
            }
            Ok(Expr::Byteorder {
                sreg,
                dreg,
                len,
                size,
            })
        }
        "ct" => {
            let (mut dreg, mut key) = (0u32, 0u32);
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => dreg = nla_be32(val).unwrap_or(0),
                    2 => key = nla_be32(val).unwrap_or(0),
                    _ => {}
                }
            }
            Ok(Expr::CtLoad { dreg, key })
        }
        "lookup" => {
            let (mut set_name, mut set_id, mut sreg, mut dreg, mut flags) =
                (String::new(), None, 0u32, None, 0u32);
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => set_name = nla_str(val),
                    2 => sreg = nla_be32(val).unwrap_or(0),
                    3 => dreg = nla_be32(val),
                    4 => set_id = nla_be32(val),
                    5 => flags = nla_be32(val).unwrap_or(0),
                    _ => {}
                }
            }
            if let Some(id) = set_id
                && let Some(resolved) = set_ids.get(&id)
            {
                set_name = resolved.clone();
            }
            Ok(Expr::Lookup {
                set_name,
                sreg,
                dreg,
                invert: flags & NFT_LOOKUP_F_INV != 0,
            })
        }
        "limit" => {
            let (mut rate, mut unit, mut burst, mut ltype, mut flags) =
                (1u64, 1u64, 0u32, 0u32, 0u32);
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => rate = nla_be64(val).unwrap_or(1),
                    2 => unit = nla_be64(val).unwrap_or(1),
                    3 => burst = nla_be32(val).unwrap_or(0),
                    4 => ltype = nla_be32(val).unwrap_or(0),
                    5 => flags = nla_be32(val).unwrap_or(0),
                    _ => {}
                }
            }
            let lim = LimitState::try_new(
                rate,
                unit,
                burst,
                ltype == NFT_LIMIT_PKT_BYTES,
                flags & NFT_LIMIT_F_INV != 0,
            )?;
            Ok(Expr::Limit(lim))
        }
        "counter" => {
            let (mut bytes, mut packets) = (0u64, 0u64);
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => bytes = nla_be64(val).unwrap_or(0),
                    2 => packets = nla_be64(val).unwrap_or(0),
                    _ => {}
                }
            }
            Ok(Expr::Counter(CounterState::try_new(packets, bytes)?))
        }
        "immediate" => {
            let mut dreg = 0u32;
            let mut imm_data: Option<Vec<u8>> = None;
            let mut verdict: Option<(i32, Option<String>)> = None;
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => dreg = nla_be32(val).unwrap_or(0),
                    2 => {
                        for (dty, dval) in NlaIter::new(val) {
                            match dty {
                                NFTA_DATA_VALUE => imm_data = Some(Vec::from(dval)),
                                NFTA_DATA_VERDICT => {
                                    let mut code = NFT_CONTINUE;
                                    let mut ch: Option<String> = None;
                                    let mut ch_id: Option<u32> = None;
                                    for (vty, vval) in NlaIter::new(dval) {
                                        match vty {
                                            NFTA_VERDICT_CODE => {
                                                code = nla_be32(vval).unwrap_or(0) as i32;
                                            }
                                            NFTA_VERDICT_CHAIN => ch = Some(nla_str(vval)),
                                            NFTA_VERDICT_CHAIN_ID => ch_id = nla_be32(vval),
                                            _ => {}
                                        }
                                    }
                                    if let Some(id) = ch_id
                                        && let Some(resolved) = chain_ids.get(&id)
                                    {
                                        ch = Some(resolved.clone());
                                    }
                                    verdict = Some((code, ch));
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some((v, chain)) = verdict {
                Ok(Expr::ImmediateVerdict { verdict: v, chain })
            } else if let Some(d) = imm_data {
                Ok(Expr::ImmediateData { dreg, data: d })
            } else {
                Ok(Expr::Noop)
            }
        }
        "masq" => Ok(Expr::Masq),
        "nat" => {
            let (mut nat_type, mut reg_addr, mut reg_proto) = (NFT_NAT_SNAT, 0u32, 0u32);
            for (ty, val) in NlaIter::new(data) {
                match ty {
                    1 => nat_type = nla_be32(val).unwrap_or(NFT_NAT_SNAT),
                    3 => reg_addr = nla_be32(val).unwrap_or(0),
                    5 => reg_proto = nla_be32(val).unwrap_or(0),
                    _ => {}
                }
            }
            Ok(Expr::Nat {
                nat_type,
                reg_addr,
                reg_proto,
            })
        }
        _ => Ok(Expr::Noop),
    }
}

/// Rewrite `NFTA_LOOKUP_SET_ID` (and any `"__set%d"` placeholder in
/// `NFTA_LOOKUP_SET`) to the resolved set name so `nft list ruleset` sees the
/// actual set name.
fn patch_expr_data(name: &str, raw: &[u8], set_ids: &BTreeMap<u32, String>) -> Vec<u8> {
    if name != "lookup" {
        return Vec::from(raw);
    }
    let resolved = NlaIter::new(raw)
        .find(|(ty, _)| *ty == 4)
        .and_then(|(_, val)| nla_be32(val))
        .and_then(|id| set_ids.get(&id));
    let mut b = NlMsgBuilder::new();
    let mut emitted_name = false;
    for (ty, val) in NlaIter::new(raw) {
        if ty == 1 {
            if let Some(n) = resolved {
                b.put_str(1, n);
            } else {
                b.put_attr(1, val);
            }
            emitted_name = true;
        } else if ty == 4 {
            // Strip transaction-local SET_ID when dumping back to userspace.
        } else {
            b.put_attr(ty, val);
        }
    }
    if !emitted_name && let Some(n) = resolved {
        b.put_str(1, n);
    }
    b.into_vec()
}

// ============================================================================
// Per-netns state & lock-free snapshot dispatch
// ============================================================================

const MAX_NETNS_SLOTS: usize = 64;

struct NetnsSlot {
    netns_id: u64,
    ruleset: Arc<NetnsRuleset>,
}

struct NftGlobal {
    /// Serializes netlink writes/batches (sleeping mutex, thread context only).
    commit_lock: SleepMutex<()>,
    /// Fixed-capacity snapshot array read by packet hooks under brief SpinLock
    /// (cloning an `Arc` performs zero heap allocation).
    snapshots: SpinLock<Vec<Option<NetnsSlot>>>,
    /// Number of netns slots with at least one table (atomic packet fast-path).
    active_rulesets: AtomicU32,
    genid: AtomicU32,
    _hooks: Vec<NfHookReg>,
}

impl NftGlobal {
    fn get_snapshot(&self, netns_id: u64) -> Option<Arc<NetnsRuleset>> {
        if self.active_rulesets.load(Ordering::Acquire) == 0 {
            return None;
        }
        let g = self.snapshots.lock();
        g.iter()
            .flatten()
            .find(|s| s.netns_id == netns_id)
            .map(|s| Arc::clone(&s.ruleset))
    }

    fn set_snapshot(&self, netns_id: u64, rs: Arc<NetnsRuleset>) -> ModResult<()> {
        let old = {
            let mut g = self.snapshots.lock();
            let old = if let Some(slot) = g.iter_mut().flatten().find(|s| s.netns_id == netns_id) {
                Some(core::mem::replace(&mut slot.ruleset, rs))
            } else if let Some(empty) = g.iter_mut().find(|s| s.is_none()) {
                *empty = Some(NetnsSlot {
                    netns_id,
                    ruleset: rs,
                });
                None
            } else {
                return Err(ENOMEM);
            };
            let active = g
                .iter()
                .flatten()
                .filter(|s| !s.ruleset.tables.is_empty())
                .count() as u32;
            self.active_rulesets.store(active, Ordering::Release);
            old
        };
        drop(old);
        Ok(())
    }
}

static STATE: ModuleSlot<NftGlobal> = ModuleSlot::new();

// ============================================================================
// Transactional mutation application on staged `NetnsRuleset`
// ============================================================================

fn apply_mutation(
    rs: &mut NetnsRuleset,
    cmd: u8,
    flags: u16,
    family: u8,
    attrs: &[u8],
    set_ids: &mut BTreeMap<u32, String>,
    chain_ids: &mut BTreeMap<u32, String>,
) -> ModResult<()> {
    match cmd {
        NFT_MSG_NEWTABLE => {
            let (mut name, mut tflags, mut userdata) = (String::new(), 0u32, None);
            for (ty, val) in NlaIter::new(attrs) {
                match ty {
                    NFTA_TABLE_NAME => name = nla_str(val),
                    NFTA_TABLE_FLAGS => tflags = nla_be32(val).unwrap_or(0),
                    NFTA_TABLE_USERDATA => userdata = Some(Vec::from(val)),
                    _ => {}
                }
            }
            if name.is_empty() {
                return Err(EINVAL);
            }
            if let Some(existing) = rs
                .tables
                .iter_mut()
                .find(|t| t.family == family && t.name == name)
            {
                if flags & NLM_F_EXCL != 0 {
                    return Err(EEXIST);
                }
                existing.flags = tflags;
                return Ok(());
            }
            let handle = rs.alloc_handle();
            rs.tables.push(Table {
                family,
                name,
                handle,
                flags: tflags,
                userdata,
                chains: Vec::new(),
                sets: Vec::new(),
            });
            Ok(())
        }
        NFT_MSG_DELTABLE | NFT_MSG_DESTROYTABLE => {
            let (mut name, mut handle) = (String::new(), 0u64);
            for (ty, val) in NlaIter::new(attrs) {
                match ty {
                    NFTA_TABLE_NAME => name = nla_str(val),
                    NFTA_TABLE_HANDLE => handle = nla_be64(val).unwrap_or(0),
                    _ => {}
                }
            }
            if name.is_empty() && handle == 0 {
                // Flush ruleset (`nft flush ruleset`)
                if family == 0 {
                    rs.tables.clear();
                } else {
                    rs.tables.retain(|t| t.family != family);
                }
                return Ok(());
            }
            let pos = rs.tables.iter().position(|t| {
                t.family == family
                    && ((!name.is_empty() && t.name == name) || (handle != 0 && t.handle == handle))
            });
            match pos {
                Some(i) => {
                    rs.tables.remove(i);
                    Ok(())
                }
                None if cmd == NFT_MSG_DESTROYTABLE => Ok(()),
                None => Err(ENOENT),
            }
        }
        NFT_MSG_NEWCHAIN => {
            let (mut tname, mut cname, mut ctype, mut hook, mut policy, mut cflags, mut cid) = (
                String::new(),
                String::new(),
                None,
                None,
                HK_NF_ACCEPT,
                0u32,
                None,
            );
            for (ty, val) in NlaIter::new(attrs) {
                match ty {
                    NFTA_CHAIN_TABLE => tname = nla_str(val),
                    NFTA_CHAIN_NAME => cname = nla_str(val),
                    NFTA_CHAIN_TYPE => ctype = Some(nla_str(val)),
                    NFTA_CHAIN_POLICY => policy = nla_be32(val).unwrap_or(HK_NF_ACCEPT),
                    NFTA_CHAIN_FLAGS => cflags = nla_be32(val).unwrap_or(0),
                    NFTA_CHAIN_ID => cid = nla_be32(val),
                    NFTA_CHAIN_HOOK => {
                        let (mut hnum, mut prio) = (0u32, 0i32);
                        for (hty, hval) in NlaIter::new(val) {
                            match hty {
                                NFTA_HOOK_HOOKNUM => hnum = nla_be32(hval).unwrap_or(0),
                                NFTA_HOOK_PRIORITY => prio = nla_be32(hval).unwrap_or(0) as i32,
                                _ => {}
                            }
                        }
                        hook = Some(ChainHook {
                            hooknum: hnum,
                            priority: prio,
                        });
                    }
                    _ => {}
                }
            }
            let handle = rs.alloc_handle();
            let tbl = rs
                .tables
                .iter_mut()
                .find(|t| t.family == family && t.name == tname)
                .ok_or(ENOENT)?;
            if let Some(id) = cid {
                chain_ids.insert(id, cname.clone());
            }
            if let Some(existing) = tbl.chains.iter_mut().find(|c| c.name == cname) {
                if flags & NLM_F_EXCL != 0 {
                    return Err(EEXIST);
                }
                existing.policy = policy;
                if hook.is_some() {
                    existing.hook = hook;
                }
                return Ok(());
            }
            tbl.chains.push(Chain {
                name: cname,
                handle,
                chain_type: ctype,
                hook,
                policy,
                flags: cflags,
                rules: Vec::new(),
            });
            Ok(())
        }
        NFT_MSG_DELCHAIN | NFT_MSG_DESTROYCHAIN => {
            let (mut tname, mut cname, mut handle) = (String::new(), String::new(), 0u64);
            for (ty, val) in NlaIter::new(attrs) {
                match ty {
                    NFTA_CHAIN_TABLE => tname = nla_str(val),
                    NFTA_CHAIN_NAME => cname = nla_str(val),
                    NFTA_CHAIN_HANDLE => handle = nla_be64(val).unwrap_or(0),
                    _ => {}
                }
            }
            let Some(tbl) = rs
                .tables
                .iter_mut()
                .find(|t| t.family == family && t.name == tname)
            else {
                return if cmd == NFT_MSG_DESTROYCHAIN {
                    Ok(())
                } else {
                    Err(ENOENT)
                };
            };
            let pos = tbl.chains.iter().position(|c| {
                (!cname.is_empty() && c.name == cname) || (handle != 0 && c.handle == handle)
            });
            match pos {
                Some(i) => {
                    tbl.chains.remove(i);
                    Ok(())
                }
                None if cmd == NFT_MSG_DESTROYCHAIN => Ok(()),
                None => Err(ENOENT),
            }
        }
        NFT_MSG_NEWSET => {
            let (mut tname, mut sname, mut sflags, mut ktype, mut klen) =
                (String::new(), String::new(), 0u32, 0u32, 0u32);
            let (mut dtype, mut dlen, mut desc, mut userdata, mut sid) =
                (None, None, None, None, None);
            for (ty, val) in NlaIter::new(attrs) {
                match ty {
                    NFTA_SET_TABLE => tname = nla_str(val),
                    NFTA_SET_NAME => sname = nla_str(val),
                    NFTA_SET_FLAGS => sflags = nla_be32(val).unwrap_or(0),
                    NFTA_SET_KEY_TYPE => ktype = nla_be32(val).unwrap_or(0),
                    NFTA_SET_KEY_LEN => klen = nla_be32(val).unwrap_or(0),
                    NFTA_SET_DATA_TYPE => dtype = nla_be32(val),
                    NFTA_SET_DATA_LEN => dlen = nla_be32(val),
                    NFTA_SET_DESC => desc = Some(Vec::from(val)),
                    NFTA_SET_USERDATA => userdata = Some(Vec::from(val)),
                    NFTA_SET_ID => sid = nla_be32(val),
                    _ => {}
                }
            }
            let actual_name = if sname.contains("%d") || sname.is_empty() {
                rs.alloc_anon_set_name(&sname)
            } else {
                sname
            };
            if let Some(id) = sid {
                set_ids.insert(id, actual_name.clone());
            }
            let handle = rs.alloc_handle();
            let tbl = rs
                .tables
                .iter_mut()
                .find(|t| t.family == family && t.name == tname)
                .ok_or(ENOENT)?;
            if tbl.sets.iter().any(|s| s.name == actual_name) {
                if flags & NLM_F_EXCL != 0 {
                    return Err(EEXIST);
                }
                return Ok(());
            }
            tbl.sets.push(NftSet {
                name: actual_name,
                handle,
                flags: sflags,
                key_type: ktype,
                key_len: klen,
                data_type: dtype,
                data_len: dlen,
                desc,
                userdata,
                elems: Vec::new(),
            });
            Ok(())
        }
        NFT_MSG_DELSET | NFT_MSG_DESTROYSET => {
            let (mut tname, mut sname) = (String::new(), String::new());
            for (ty, val) in NlaIter::new(attrs) {
                match ty {
                    NFTA_SET_TABLE => tname = nla_str(val),
                    NFTA_SET_NAME => sname = nla_str(val),
                    _ => {}
                }
            }
            let Some(tbl) = rs
                .tables
                .iter_mut()
                .find(|t| t.family == family && t.name == tname)
            else {
                return if cmd == NFT_MSG_DESTROYSET {
                    Ok(())
                } else {
                    Err(ENOENT)
                };
            };
            if let Some(pos) = tbl.sets.iter().position(|s| s.name == sname) {
                tbl.sets.remove(pos);
                Ok(())
            } else if cmd == NFT_MSG_DESTROYSET {
                Ok(())
            } else {
                Err(ENOENT)
            }
        }
        NFT_MSG_NEWSETELEM | NFT_MSG_DELSETELEM | NFT_MSG_DESTROYSETELEM => {
            let (mut tname, mut sname, mut sid) = (String::new(), String::new(), None);
            let mut elems_raw: Option<&[u8]> = None;
            for (ty, val) in NlaIter::new(attrs) {
                match ty {
                    NFTA_SET_ELEM_LIST_TABLE => tname = nla_str(val),
                    NFTA_SET_ELEM_LIST_SET => sname = nla_str(val),
                    NFTA_SET_ELEM_LIST_SET_ID => sid = nla_be32(val),
                    NFTA_SET_ELEM_LIST_ELEMENTS => elems_raw = Some(val),
                    _ => {}
                }
            }
            if let Some(id) = sid
                && let Some(resolved) = set_ids.get(&id)
            {
                sname = resolved.clone();
            }
            let tbl = rs
                .tables
                .iter_mut()
                .find(|t| t.family == family && t.name == tname)
                .ok_or(ENOENT)?;
            let set = tbl
                .sets
                .iter_mut()
                .find(|s| s.name == sname)
                .ok_or(ENOENT)?;

            if let Some(elist) = elems_raw {
                for (_, eval) in NlaIter::new(elist) {
                    let (mut key, mut key_end, mut data, mut eflags) = (None, None, None, 0u32);
                    for (aty, aval) in NlaIter::new(eval) {
                        match aty {
                            NFTA_SET_ELEM_KEY => key = parse_data_value(aval),
                            NFTA_SET_ELEM_KEY_END => key_end = parse_data_value(aval),
                            NFTA_SET_ELEM_DATA => data = parse_data_value(aval),
                            NFTA_SET_ELEM_FLAGS => eflags = nla_be32(aval).unwrap_or(0),
                            _ => {}
                        }
                    }
                    let Some(k) = key else {
                        continue;
                    };
                    if cmd == NFT_MSG_NEWSETELEM {
                        set.elems.push(SetElem {
                            key: k,
                            key_end,
                            data,
                            flags: eflags,
                        });
                    } else {
                        set.elems.retain(|e| e.key != k);
                    }
                }
            } else if cmd != NFT_MSG_NEWSETELEM {
                set.elems.clear();
            }
            Ok(())
        }
        NFT_MSG_NEWRULE => {
            let (mut tname, mut cname, mut cid, mut userdata) =
                (String::new(), String::new(), None, None);
            let mut exprs_raw: Option<&[u8]> = None;
            for (ty, val) in NlaIter::new(attrs) {
                match ty {
                    NFTA_RULE_TABLE => tname = nla_str(val),
                    NFTA_RULE_CHAIN => cname = nla_str(val),
                    NFTA_RULE_CHAIN_ID => cid = nla_be32(val),
                    NFTA_RULE_EXPRESSIONS => exprs_raw = Some(val),
                    NFTA_RULE_USERDATA => userdata = Some(Vec::from(val)),
                    _ => {}
                }
            }
            if let Some(id) = cid
                && let Some(resolved) = chain_ids.get(&id)
            {
                cname = resolved.clone();
            }
            let mut exprs = Vec::new();
            if let Some(eraw) = exprs_raw {
                for (_, eval) in NlaIter::new(eraw) {
                    let (mut ename, mut edata) = (String::new(), &[][..]);
                    for (aty, aval) in NlaIter::new(eval) {
                        match aty {
                            NFTA_EXPR_NAME => ename = nla_str(aval),
                            NFTA_EXPR_DATA => edata = aval,
                            _ => {}
                        }
                    }
                    let compiled = compile_expr(&ename, edata, set_ids, chain_ids)?;
                    let patched = patch_expr_data(&ename, edata, set_ids);
                    exprs.push(RawExpr {
                        name: ename,
                        data: patched,
                        compiled,
                    });
                }
            }
            let handle = rs.alloc_handle();
            let tbl = rs
                .tables
                .iter_mut()
                .find(|t| t.family == family && t.name == tname)
                .ok_or(ENOENT)?;
            let ch = tbl
                .chains
                .iter_mut()
                .find(|c| c.name == cname)
                .ok_or(ENOENT)?;
            ch.rules.push(Rule {
                handle,
                exprs,
                userdata,
            });
            Ok(())
        }
        NFT_MSG_DELRULE | NFT_MSG_DESTROYRULE => {
            let (mut tname, mut cname, mut handle) = (String::new(), String::new(), 0u64);
            for (ty, val) in NlaIter::new(attrs) {
                match ty {
                    NFTA_RULE_TABLE => tname = nla_str(val),
                    NFTA_RULE_CHAIN => cname = nla_str(val),
                    NFTA_RULE_HANDLE => handle = nla_be64(val).unwrap_or(0),
                    _ => {}
                }
            }
            let Some(tbl) = rs
                .tables
                .iter_mut()
                .find(|t| t.family == family && t.name == tname)
            else {
                return if cmd == NFT_MSG_DESTROYRULE {
                    Ok(())
                } else {
                    Err(ENOENT)
                };
            };
            if cname.is_empty() {
                for ch in &mut tbl.chains {
                    ch.rules.clear();
                }
                return Ok(());
            }
            let Some(ch) = tbl.chains.iter_mut().find(|c| c.name == cname) else {
                return if cmd == NFT_MSG_DESTROYRULE {
                    Ok(())
                } else {
                    Err(ENOENT)
                };
            };
            if handle == 0 {
                ch.rules.clear();
                Ok(())
            } else if let Some(pos) = ch.rules.iter().position(|r| r.handle == handle) {
                ch.rules.remove(pos);
                Ok(())
            } else if cmd == NFT_MSG_DESTROYRULE {
                Ok(())
            } else {
                Err(ENOENT)
            }
        }
        _ => Ok(()),
    }
}

// ============================================================================
// Dump / GET query replies (`nft list ruleset`, `nft` cache sync)
// ============================================================================

struct GetReq<'a> {
    nl_sock: *const HkNlSock,
    netns_id: u64,
    portid: u32,
    seq: u32,
    cmd: u8,
    flags: u16,
    family: u8,
    attrs: &'a [u8],
}

fn handle_get(st: &NftGlobal, req: &GetReq<'_>) -> i32 {
    let empty = NetnsRuleset::default();
    let snap = st.get_snapshot(req.netns_id);
    let rs: &NetnsRuleset = snap.as_deref().unwrap_or(&empty);
    let (nl_sock, portid, seq, cmd, flags, family, attrs) = (
        req.nl_sock,
        req.portid,
        req.seq,
        req.cmd,
        req.flags,
        req.family,
        req.attrs,
    );
    let genid = st.genid.load(Ordering::Acquire) as u16;
    let is_dump = (flags & NLM_F_DUMP) == NLM_F_DUMP;
    let mut b = NlMsgBuilder::new();

    match cmd {
        NFT_MSG_GETGEN => {
            let m = b.begin_msg(
                (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | u16::from(NFT_MSG_NEWGEN),
                0,
                seq,
                portid,
                0,
                genid,
            );
            b.put_be32(NFTA_GEN_ID, st.genid.load(Ordering::Acquire));
            b.put_be32(NFTA_GEN_PROC_PID, portid);
            b.put_str(NFTA_GEN_PROC_NAME, "nft");
            b.end_msg(m);
        }
        NFT_MSG_GETTABLE => {
            let filter_name = NlaIter::new(attrs)
                .find(|(t, _)| *t == NFTA_TABLE_NAME)
                .map(|(_, v)| nla_str(v));
            let mut found = false;
            for tbl in &rs.tables {
                if family != 0 && tbl.family != family {
                    continue;
                }
                if let Some(ref f) = filter_name
                    && &tbl.name != f
                {
                    continue;
                }
                found = true;
                let m = b.begin_msg(
                    (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | u16::from(NFT_MSG_NEWTABLE),
                    if is_dump { NLM_F_MULTI } else { 0 },
                    seq,
                    portid,
                    tbl.family,
                    genid,
                );
                b.put_str(NFTA_TABLE_NAME, &tbl.name);
                b.put_be32(NFTA_TABLE_FLAGS, tbl.flags);
                b.put_be32(NFTA_TABLE_USE, (tbl.chains.len() + tbl.sets.len()) as u32);
                b.put_be64(NFTA_TABLE_HANDLE, tbl.handle);
                if let Some(ref ud) = tbl.userdata {
                    b.put_attr(NFTA_TABLE_USERDATA, ud);
                }
                b.end_msg(m);
            }
            if !is_dump && !found {
                return ENOENT;
            }
            if is_dump {
                b.push_done(seq, portid);
            }
        }
        NFT_MSG_GETCHAIN => {
            let filter_tbl = NlaIter::new(attrs)
                .find(|(t, _)| *t == NFTA_CHAIN_TABLE)
                .map(|(_, v)| nla_str(v));
            let filter_ch = NlaIter::new(attrs)
                .find(|(t, _)| *t == NFTA_CHAIN_NAME)
                .map(|(_, v)| nla_str(v));
            let mut found = false;
            for tbl in &rs.tables {
                if family != 0 && tbl.family != family {
                    continue;
                }
                if let Some(ref f) = filter_tbl
                    && &tbl.name != f
                {
                    continue;
                }
                for ch in &tbl.chains {
                    if let Some(ref fc) = filter_ch
                        && &ch.name != fc
                    {
                        continue;
                    }
                    found = true;
                    let m = b.begin_msg(
                        (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | u16::from(NFT_MSG_NEWCHAIN),
                        if is_dump { NLM_F_MULTI } else { 0 },
                        seq,
                        portid,
                        tbl.family,
                        genid,
                    );
                    b.put_str(NFTA_CHAIN_TABLE, &tbl.name);
                    b.put_be64(NFTA_CHAIN_HANDLE, ch.handle);
                    b.put_str(NFTA_CHAIN_NAME, &ch.name);
                    if let Some(h) = ch.hook {
                        let hk = b.nest_start(NFTA_CHAIN_HOOK);
                        b.put_be32(NFTA_HOOK_HOOKNUM, h.hooknum);
                        b.put_be32(NFTA_HOOK_PRIORITY, h.priority as u32);
                        b.nest_end(hk);
                        b.put_be32(NFTA_CHAIN_POLICY, ch.policy);
                    }
                    b.put_be32(NFTA_CHAIN_USE, ch.rules.len() as u32);
                    if let Some(ref ct) = ch.chain_type {
                        b.put_str(NFTA_CHAIN_TYPE, ct);
                    }
                    if ch.flags != 0 {
                        b.put_be32(NFTA_CHAIN_FLAGS, ch.flags);
                    }
                    b.end_msg(m);
                }
            }
            if !is_dump && !found {
                return ENOENT;
            }
            if is_dump {
                b.push_done(seq, portid);
            }
        }
        NFT_MSG_GETSET => {
            let filter_tbl = NlaIter::new(attrs)
                .find(|(t, _)| *t == NFTA_SET_TABLE)
                .map(|(_, v)| nla_str(v));
            let filter_set = NlaIter::new(attrs)
                .find(|(t, _)| *t == NFTA_SET_NAME)
                .map(|(_, v)| nla_str(v));
            let mut found = false;
            for tbl in &rs.tables {
                if family != 0 && tbl.family != family {
                    continue;
                }
                if let Some(ref ft) = filter_tbl
                    && &tbl.name != ft
                {
                    continue;
                }
                for set in &tbl.sets {
                    if let Some(ref fs) = filter_set
                        && &set.name != fs
                    {
                        continue;
                    }
                    found = true;
                    let m = b.begin_msg(
                        (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | u16::from(NFT_MSG_NEWSET),
                        if is_dump { NLM_F_MULTI } else { 0 },
                        seq,
                        portid,
                        tbl.family,
                        genid,
                    );
                    b.put_str(NFTA_SET_TABLE, &tbl.name);
                    b.put_str(NFTA_SET_NAME, &set.name);
                    b.put_be32(NFTA_SET_FLAGS, set.flags);
                    b.put_be32(NFTA_SET_KEY_TYPE, set.key_type);
                    b.put_be32(NFTA_SET_KEY_LEN, set.key_len);
                    if let Some(dt) = set.data_type {
                        b.put_be32(NFTA_SET_DATA_TYPE, dt);
                    }
                    if let Some(dl) = set.data_len {
                        b.put_be32(NFTA_SET_DATA_LEN, dl);
                    }
                    if let Some(ref desc) = set.desc {
                        b.put_attr(NFTA_SET_DESC | NLA_F_NESTED, desc);
                    }
                    if let Some(ref ud) = set.userdata {
                        b.put_attr(NFTA_SET_USERDATA, ud);
                    }
                    b.put_be64(NFTA_SET_HANDLE, set.handle);
                    b.end_msg(m);
                }
            }
            if !is_dump && !found {
                return ENOENT;
            }
            if is_dump {
                b.push_done(seq, portid);
            }
        }
        NFT_MSG_GETSETELEM => {
            let filter_tbl = NlaIter::new(attrs)
                .find(|(t, _)| *t == NFTA_SET_ELEM_LIST_TABLE)
                .map(|(_, v)| nla_str(v));
            let filter_set = NlaIter::new(attrs)
                .find(|(t, _)| *t == NFTA_SET_ELEM_LIST_SET)
                .map(|(_, v)| nla_str(v));
            for tbl in &rs.tables {
                if family != 0 && tbl.family != family {
                    continue;
                }
                if let Some(ref ft) = filter_tbl
                    && &tbl.name != ft
                {
                    continue;
                }
                for set in &tbl.sets {
                    if let Some(ref fs) = filter_set
                        && &set.name != fs
                    {
                        continue;
                    }
                    let m = b.begin_msg(
                        (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | u16::from(NFT_MSG_NEWSETELEM),
                        if is_dump { NLM_F_MULTI } else { 0 },
                        seq,
                        portid,
                        tbl.family,
                        genid,
                    );
                    b.put_str(NFTA_SET_ELEM_LIST_TABLE, &tbl.name);
                    b.put_str(NFTA_SET_ELEM_LIST_SET, &set.name);
                    let list = b.nest_start(NFTA_SET_ELEM_LIST_ELEMENTS);
                    for e in &set.elems {
                        let el = b.nest_start(NFTA_LIST_ELEM);
                        let k = b.nest_start(NFTA_SET_ELEM_KEY);
                        b.put_attr(NFTA_DATA_VALUE, &e.key);
                        b.nest_end(k);
                        if let Some(ref ke) = e.key_end {
                            let ken = b.nest_start(NFTA_SET_ELEM_KEY_END);
                            b.put_attr(NFTA_DATA_VALUE, ke);
                            b.nest_end(ken);
                        }
                        if let Some(ref d) = e.data {
                            let dn = b.nest_start(NFTA_SET_ELEM_DATA);
                            b.put_attr(NFTA_DATA_VALUE, d);
                            b.nest_end(dn);
                        }
                        if e.flags != 0 {
                            b.put_be32(NFTA_SET_ELEM_FLAGS, e.flags);
                        }
                        b.nest_end(el);
                    }
                    b.nest_end(list);
                    b.end_msg(m);
                }
            }
            if is_dump {
                b.push_done(seq, portid);
            }
        }
        NFT_MSG_GETRULE => {
            let filter_tbl = NlaIter::new(attrs)
                .find(|(t, _)| *t == NFTA_RULE_TABLE)
                .map(|(_, v)| nla_str(v));
            let filter_ch = NlaIter::new(attrs)
                .find(|(t, _)| *t == NFTA_RULE_CHAIN)
                .map(|(_, v)| nla_str(v));
            for tbl in &rs.tables {
                if family != 0 && tbl.family != family {
                    continue;
                }
                if let Some(ref ft) = filter_tbl
                    && &tbl.name != ft
                {
                    continue;
                }
                for ch in &tbl.chains {
                    if let Some(ref fc) = filter_ch
                        && &ch.name != fc
                    {
                        continue;
                    }
                    for rule in &ch.rules {
                        let m = b.begin_msg(
                            (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | u16::from(NFT_MSG_NEWRULE),
                            if is_dump { NLM_F_MULTI } else { 0 },
                            seq,
                            portid,
                            tbl.family,
                            genid,
                        );
                        b.put_str(NFTA_RULE_TABLE, &tbl.name);
                        b.put_str(NFTA_RULE_CHAIN, &ch.name);
                        b.put_be64(NFTA_RULE_HANDLE, rule.handle);
                        let elist = b.nest_start(NFTA_RULE_EXPRESSIONS);
                        for re in &rule.exprs {
                            let el = b.nest_start(NFTA_LIST_ELEM);
                            b.put_str(NFTA_EXPR_NAME, &re.name);
                            if let Expr::Counter(ref c) = re.compiled {
                                let ed = b.nest_start(NFTA_EXPR_DATA);
                                b.put_be64(1, c.bytes.load(Ordering::Relaxed));
                                b.put_be64(2, c.packets.load(Ordering::Relaxed));
                                b.nest_end(ed);
                            } else {
                                b.put_attr(NFTA_EXPR_DATA | NLA_F_NESTED, &re.data);
                            }
                            b.nest_end(el);
                        }
                        b.nest_end(elist);
                        if let Some(ref ud) = rule.userdata {
                            b.put_attr(NFTA_RULE_USERDATA, ud);
                        }
                        b.end_msg(m);
                    }
                }
            }
            if is_dump {
                b.push_done(seq, portid);
            }
        }
        NFT_MSG_GETOBJ | NFT_MSG_GETFLOWTABLE => {
            if is_dump {
                b.push_done(seq, portid);
            }
        }
        _ => {
            if is_dump {
                b.push_done(seq, portid);
            }
        }
    }

    let payload = b.into_vec();
    if !payload.is_empty() {
        // SAFETY: `nl_sock` is live during `nfnl_handler`.
        let _ = unsafe { nl_unicast(nl_sock, &payload) };
    }
    0
}

// ============================================================================
// `NETLINK_NETFILTER` subsystem callback (`NFNL_SUBSYS_NFTABLES = 10`)
// ============================================================================

extern "C" fn nft_nfnl_rcv(
    _ctx: *mut c_void,
    nl_sock: *const HkNlSock,
    netns_id: u64,
    portid: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    if data.is_null() || len < 16 {
        return EINVAL;
    }
    // SAFETY: kernel passes valid readable netlink buffer `data[..len]`.
    let buf = unsafe { core::slice::from_raw_parts(data, len) };

    let first_ty = u16::from_ne_bytes([buf[4], buf[5]]);
    let first_flags = u16::from_ne_bytes([buf[6], buf[7]]);
    let first_seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);

    // Single non-batch message (e.g., GETGEN, GETTABLE, GETCHAIN, GETRULE, GETSET, GETSETELEM).
    if first_ty != NFNL_MSG_BATCH_BEGIN {
        let req = GetReq {
            nl_sock,
            netns_id,
            portid,
            seq: first_seq,
            cmd: (first_ty & 0xff) as u8,
            flags: first_flags,
            family: buf.get(16).copied().unwrap_or(0),
            attrs: buf.get(20..).unwrap_or(&[]),
        };
        let rc = STATE.with(|st| handle_get(st, &req)).unwrap_or(ENOENT);
        if rc == 0 && (first_flags & NLM_F_ACK != 0) && (first_flags & NLM_F_DUMP != NLM_F_DUMP) {
            send_ack(nl_sock, &buf[..16], portid, 0);
        }
        return rc;
    }

    // Transactional batch: stage all mutations onto a cloned NetnsRuleset,
    // commit atomically on BATCH_END, or roll back on any error.
    let commit_res = STATE.with(|st| {
        let _guard = st.commit_lock.lock();
        let mut staged = st
            .get_snapshot(netns_id)
            .map(|a| (*a).clone())
            .unwrap_or_default();
        let mut set_ids: BTreeMap<u32, String> = BTreeMap::new();
        let mut chain_ids: BTreeMap<u32, String> = BTreeMap::new();
        let mut acks: Vec<[u8; 16]> = Vec::new();

        let mut off = 0usize;
        while off + 16 <= buf.len() {
            let mlen =
                u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            if mlen < 16 || off + mlen > buf.len() {
                break;
            }
            let msg = &buf[off..off + mlen];
            let mty = u16::from_ne_bytes([msg[4], msg[5]]);
            let mflags = u16::from_ne_bytes([msg[6], msg[7]]);
            let step = (mlen + 3) & !3;
            off = (off + step).min(buf.len());

            if mty == NFNL_MSG_BATCH_BEGIN {
                continue;
            }
            if mty == NFNL_MSG_BATCH_END {
                break;
            }
            if (mty >> 8) as u8 != NFNL_SUBSYS_NFTABLES {
                continue;
            }
            let cmd = (mty & 0xff) as u8;
            let family = msg.get(16).copied().unwrap_or(0);
            let attrs = msg.get(20..).unwrap_or(&[]);

            if let Err(e) = apply_mutation(
                &mut staged,
                cmd,
                mflags,
                family,
                attrs,
                &mut set_ids,
                &mut chain_ids,
            ) {
                send_ack(nl_sock, &msg[..16], portid, e);
                return 0;
            }

            if mflags & NLM_F_ACK != 0 {
                let mut hdr = [0u8; 16];
                hdr.copy_from_slice(&msg[..16]);
                acks.push(hdr);
            }
        }

        let Ok(arc_rs) = try_arc(staged) else {
            return ENOMEM;
        };
        if let Err(e) = st.set_snapshot(netns_id, arc_rs) {
            return e;
        }
        st.genid.fetch_add(1, Ordering::AcqRel);
        for hdr in &acks {
            send_ack(nl_sock, hdr, portid, 0);
        }
        0
    });

    commit_res.unwrap_or(ENOENT)
}

// ============================================================================
// Netfilter packet hook entry point
// ============================================================================

extern "C" fn nft_packet_hook(
    _ctx: *mut c_void,
    raw_skb: *mut HkSkb,
    state: *const HkNfHookState,
) -> u32 {
    if raw_skb.is_null() || state.is_null() {
        return HK_NF_ACCEPT;
    }
    // SAFETY: kernel passes valid borrowed `state`.
    let st = unsafe { *state };
    let snap = STATE.with(|g| g.get_snapshot(st.netns_id)).flatten();
    let Some(rs) = snap else {
        return HK_NF_ACCEPT;
    };
    eval_hook(&rs, &st, raw_skb)
}

// ============================================================================
// Module init / exit
// ============================================================================

struct NftReg;

impl Drop for NftReg {
    fn drop(&mut self) {
        nfnl_unregister_subsys(NFNL_SUBSYS_NFTABLES);
        STATE.clear();
    }
}

fn nft_init() -> ModResult<NftReg> {
    let commit_lock = SleepMutex::try_new((), 40)?;
    let mut slots = Vec::new();
    slots
        .try_reserve_exact(MAX_NETNS_SLOTS)
        .map_err(|_| ENOMEM)?;
    for _ in 0..MAX_NETNS_SLOTS {
        slots.push(None);
    }
    let snapshots = SpinLock::try_new(slots, 42)?;

    let mut hooks = Vec::new();
    hooks.try_reserve_exact(5).map_err(|_| ENOMEM)?;
    for h in [
        HK_NF_INET_PRE_ROUTING,
        HK_NF_INET_LOCAL_IN,
        HK_NF_INET_FORWARD,
        HK_NF_INET_LOCAL_OUT,
        HK_NF_INET_POST_ROUTING,
    ] {
        // SAFETY: `nft_packet_hook` stays valid until `STATE.clear()` drops `hooks`.
        hooks.push(unsafe {
            NfHookReg::register(
                HK_NFPROTO_INET,
                h,
                0,
                nft_packet_hook,
                core::ptr::null_mut(),
            )
        }?);
    }

    STATE.store(NftGlobal {
        commit_lock,
        snapshots,
        active_rulesets: AtomicU32::new(0),
        genid: AtomicU32::new(1),
        _hooks: hooks,
    });

    // SAFETY: `nft_nfnl_rcv` stays valid until `NftReg::drop` unregisters it.
    let reg =
        unsafe { nfnl_register_subsys(NFNL_SUBSYS_NFTABLES, nft_nfnl_rcv, core::ptr::null_mut()) };
    if let Err(e) = reg {
        STATE.clear();
        return Err(e);
    }
    Ok(NftReg)
}

define_module! {
    name: "nf_tables",
    license: "MIT",
    description: "Loadable nftables packet filtering and NAT engine",
    alias: "nfnetlink-subsys-10",
    state: NftReg,
    init: nft_init,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn interval_set_lookup_matches_points_and_ranges() {
        let set = NftSet {
            name: String::from("__set0"),
            handle: 1,
            flags: NFT_SET_INTERVAL,
            key_type: 13,
            key_len: 2,
            data_type: None,
            data_len: None,
            desc: None,
            userdata: None,
            elems: vec![
                SetElem {
                    key: 2379u16.to_be_bytes().to_vec(),
                    key_end: None,
                    data: None,
                    flags: 0,
                },
                SetElem {
                    key: 2381u16.to_be_bytes().to_vec(),
                    key_end: None,
                    data: None,
                    flags: NFT_SET_ELEM_INTERVAL_END,
                },
                SetElem {
                    key: 9500u16.to_be_bytes().to_vec(),
                    key_end: None,
                    data: None,
                    flags: 0,
                },
                SetElem {
                    key: 9503u16.to_be_bytes().to_vec(),
                    key_end: None,
                    data: None,
                    flags: NFT_SET_ELEM_INTERVAL_END,
                },
            ],
        };
        assert!(set.lookup(&2378u16.to_be_bytes()).is_none());
        assert!(set.lookup(&2379u16.to_be_bytes()).is_some());
        assert!(set.lookup(&2380u16.to_be_bytes()).is_some());
        assert!(set.lookup(&2381u16.to_be_bytes()).is_none());
        assert!(set.lookup(&9499u16.to_be_bytes()).is_none());
        assert!(set.lookup(&9500u16.to_be_bytes()).is_some());
        assert!(set.lookup(&9502u16.to_be_bytes()).is_some());
        assert!(set.lookup(&9503u16.to_be_bytes()).is_none());
    }

    #[test]
    fn reg_offsets_cover_128_and_32_bit_regs() {
        assert_eq!(reg_byte_offset(1), Some(0));
        assert_eq!(reg_byte_offset(2), Some(16));
        assert_eq!(reg_byte_offset(4), Some(48));
        assert_eq!(reg_byte_offset(8), Some(0));
        assert_eq!(reg_byte_offset(9), Some(4));
        assert_eq!(reg_byte_offset(23), Some(60));
        assert_eq!(reg_byte_offset(0), None);
    }

    #[test]
    fn lookup_resolves_set_id_over_placeholder_in_either_order() {
        let mut set_ids = BTreeMap::new();
        set_ids.insert(7u32, String::from("__set0"));
        let chain_ids = BTreeMap::new();

        // Case 1: NFTA_LOOKUP_SET ("__set%d") BEFORE NFTA_LOOKUP_SET_ID (7)
        let mut b1 = NlMsgBuilder::new();
        b1.put_str(1, "__set%d");
        b1.put_be32(2, 1);
        b1.put_be32(4, 7);
        let raw1 = b1.into_vec();
        let patched1 = patch_expr_data("lookup", &raw1, &set_ids);
        let patched_name1 = NlaIter::new(&patched1)
            .find(|(t, _)| *t == 1)
            .map(|(_, v)| nla_str(v));
        assert_eq!(patched_name1.as_deref(), Some("__set0"));
        assert!(!NlaIter::new(&patched1).any(|(t, _)| t == 4));

        // Case 2: NFTA_LOOKUP_SET_ID (7) BEFORE NFTA_LOOKUP_SET ("__set%d")
        let mut b2 = NlMsgBuilder::new();
        b2.put_be32(4, 7);
        b2.put_str(1, "__set%d");
        b2.put_be32(2, 1);
        let raw2 = b2.into_vec();
        let compiled2 = compile_expr("lookup", &raw2, &set_ids, &chain_ids).unwrap();
        match compiled2 {
            Expr::Lookup { set_name, .. } => assert_eq!(set_name, "__set0"),
            _ => panic!("expected Expr::Lookup"),
        }
        let patched2 = patch_expr_data("lookup", &raw2, &set_ids);
        let patched_name2 = NlaIter::new(&patched2)
            .find(|(t, _)| *t == 1)
            .map(|(_, v)| nla_str(v));
        assert_eq!(patched_name2.as_deref(), Some("__set0"));
    }

    #[test]
    fn uapi_attr_numbers_match_linux_nf_tables_h() {
        assert_eq!(NFTA_TABLE_USERDATA, 6);
        assert_eq!(NFTA_SET_HANDLE, 16);
    }

    #[test]
    fn newsetelem_resolves_set_id_before_placeholder_name() {
        let mut rs = NetnsRuleset::default();
        let mut set_ids = BTreeMap::new();
        let mut chain_ids = BTreeMap::new();

        let mut tb = NlMsgBuilder::new();
        tb.put_str(NFTA_TABLE_NAME, "cloud");
        apply_mutation(
            &mut rs,
            NFT_MSG_NEWTABLE,
            0,
            HK_NFPROTO_INET,
            &tb.into_vec(),
            &mut set_ids,
            &mut chain_ids,
        )
        .unwrap();

        let mut sb = NlMsgBuilder::new();
        sb.put_str(NFTA_SET_TABLE, "cloud");
        sb.put_str(NFTA_SET_NAME, "__set%d");
        sb.put_be32(NFTA_SET_KEY_LEN, 2);
        sb.put_be32(NFTA_SET_ID, 3);
        apply_mutation(
            &mut rs,
            NFT_MSG_NEWSET,
            0,
            HK_NFPROTO_INET,
            &sb.into_vec(),
            &mut set_ids,
            &mut chain_ids,
        )
        .unwrap();

        // Put SET_ID before placeholder SET name "__set%d".
        let mut eb = NlMsgBuilder::new();
        eb.put_str(NFTA_SET_ELEM_LIST_TABLE, "cloud");
        eb.put_be32(NFTA_SET_ELEM_LIST_SET_ID, 3);
        eb.put_str(NFTA_SET_ELEM_LIST_SET, "__set%d");
        let list = eb.nest_start(NFTA_SET_ELEM_LIST_ELEMENTS);
        let el = eb.nest_start(NFTA_LIST_ELEM);
        let k = eb.nest_start(NFTA_SET_ELEM_KEY);
        eb.put_attr(NFTA_DATA_VALUE, &8443u16.to_be_bytes());
        eb.nest_end(k);
        eb.nest_end(el);
        eb.nest_end(list);
        apply_mutation(
            &mut rs,
            NFT_MSG_NEWSETELEM,
            0,
            HK_NFPROTO_INET,
            &eb.into_vec(),
            &mut set_ids,
            &mut chain_ids,
        )
        .unwrap();

        assert!(
            rs.tables[0].sets[0]
                .lookup(&8443u16.to_be_bytes())
                .is_some()
        );
    }

    #[test]
    fn newsetelem_accepts_numbered_nested_element_types() {
        let mut rs = NetnsRuleset::default();
        let mut set_ids = BTreeMap::new();
        let mut chain_ids = BTreeMap::new();

        let mut tb = NlMsgBuilder::new();
        tb.put_str(NFTA_TABLE_NAME, "cloud");
        apply_mutation(
            &mut rs,
            NFT_MSG_NEWTABLE,
            0,
            HK_NFPROTO_INET,
            &tb.into_vec(),
            &mut set_ids,
            &mut chain_ids,
        )
        .unwrap();

        let mut sb = NlMsgBuilder::new();
        sb.put_str(NFTA_SET_TABLE, "cloud");
        sb.put_str(NFTA_SET_NAME, "ports");
        sb.put_be32(NFTA_SET_KEY_LEN, 2);
        apply_mutation(
            &mut rs,
            NFT_MSG_NEWSET,
            0,
            HK_NFPROTO_INET,
            &sb.into_vec(),
            &mut set_ids,
            &mut chain_ids,
        )
        .unwrap();

        // libnftnl tags each element inside NFTA_SET_ELEM_LIST_ELEMENTS with
        // sequential indices 1, 2, 3, 4 rather than constant NFTA_LIST_ELEM=1.
        let mut eb = NlMsgBuilder::new();
        eb.put_str(NFTA_SET_ELEM_LIST_TABLE, "cloud");
        eb.put_str(NFTA_SET_ELEM_LIST_SET, "ports");
        let list = eb.nest_start(NFTA_SET_ELEM_LIST_ELEMENTS);
        for (idx, port) in [80u16, 443, 6443, 8443].iter().enumerate() {
            let el = eb.nest_start((idx + 1) as u16);
            let k = eb.nest_start(NFTA_SET_ELEM_KEY);
            eb.put_attr(NFTA_DATA_VALUE, &port.to_be_bytes());
            eb.nest_end(k);
            eb.nest_end(el);
        }
        eb.nest_end(list);
        apply_mutation(
            &mut rs,
            NFT_MSG_NEWSETELEM,
            0,
            HK_NFPROTO_INET,
            &eb.into_vec(),
            &mut set_ids,
            &mut chain_ids,
        )
        .unwrap();

        for port in [80u16, 443, 6443, 8443] {
            assert!(
                rs.tables[0].sets[0].lookup(&port.to_be_bytes()).is_some(),
                "missing port {port}"
            );
        }
    }
}
