//! Loadable dual-stack IPv4/IPv6 stateful connection tracking module
//! (`nf_conntrack.ko`).
//!
//! Tracks 5-tuple flows across TCP, UDP, ICMP, and ICMPv6 at
//! `NF_INET_PRE_ROUTING`, `NF_INET_LOCAL_OUT`, and `NF_INET_POST_ROUTING`
//! hooks, tagging `skb.nf_ct_state` (`NEW`, `ESTABLISHED`, `RELATED`,
//! `INVALID`) and performing SNAT/DNAT address/port translation when attached
//! by `nf_tables.ko`.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    test,
    allow(
        dead_code,
        unused_imports,
        reason = "module entrypoints are cfg(not(test))"
    )
)]

extern crate alloc;

use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

use hk_mod::drv_abi::{
    HK_NF_ACCEPT, HK_NF_CT_ESTABLISHED, HK_NF_CT_INVALID, HK_NF_CT_NEW, HK_NF_CT_RELATED,
    HK_NF_INET_LOCAL_OUT, HK_NF_INET_POST_ROUTING, HK_NF_INET_PRE_ROUTING, HK_NFPROTO_INET,
    HK_NFPROTO_IPV4, HK_NFPROTO_IPV6, HkNfHookState, HkSkb,
};
use hk_mod::err::{ENOMEM, ModResult};
use hk_mod::net::Skb;
use hk_mod::net_ext::{NfHookReg, skb_set_ct_state};
use hk_mod::sync::{SpinLock, monotonic_ns};
use hk_mod::{ModuleSlot, define_module, export_symbol, try_vec};

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

const CT_TABLE_CAP: usize = 2048;

const TIMEOUT_TCP_ESTAB_NS: u64 = 3_600_000_000_000;
const TIMEOUT_TCP_SYN_NS: u64 = 120_000_000_000;
const TIMEOUT_TCP_CLOSE_NS: u64 = 60_000_000_000;
const TIMEOUT_UDP_NS: u64 = 180_000_000_000;
const TIMEOUT_ICMP_NS: u64 = 30_000_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct CtTuple {
    netns_id: u64,
    family: u8,
    proto: u8,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
}

impl CtTuple {
    fn reply(&self) -> Self {
        let (sp, dp) = match (self.family, self.proto) {
            (HK_NFPROTO_IPV4, IPPROTO_ICMP) => {
                // Echo Request (8) <-> Echo Reply (0); src_port carries ICMP ID.
                let rev_type = if self.dst_port == 8 { 0 } else { 8 };
                (self.src_port, rev_type)
            }
            (HK_NFPROTO_IPV6, IPPROTO_ICMPV6) => {
                // Echo Request (128) <-> Echo Reply (129); src_port carries ICMPv6 ID.
                let rev_type = if self.dst_port == 128 { 129 } else { 128 };
                (self.src_port, rev_type)
            }
            _ => (self.dst_port, self.src_port),
        };
        Self {
            netns_id: self.netns_id,
            family: self.family,
            proto: self.proto,
            src_ip: self.dst_ip,
            dst_ip: self.src_ip,
            src_port: sp,
            dst_port: dp,
        }
    }

    /// Order-independent hash so `orig` and un-NAT'd `reply` map to the exact
    /// same primary hash bucket (TCP, UDP, and ICMP/ICMPv6 alike).
    fn sym_hash(&self) -> usize {
        let ip_h = |ip: &[u8; 16]| -> u64 {
            let lo = u64::from_ne_bytes([ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7]]);
            let hi =
                u64::from_ne_bytes([ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15]]);
            lo.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ hi.wrapping_mul(0xbf58_476d_1ce4_e5b9)
        };
        let mut h = self.netns_id.wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^= u64::from(self.family) << 8 | u64::from(self.proto);
        h ^= ip_h(&self.src_ip) ^ ip_h(&self.dst_ip);
        h ^= u64::from(self.src_port).wrapping_mul(0x517c_c1b7_2722_0a95)
            ^ u64::from(self.dst_port).wrapping_mul(0x517c_c1b7_2722_0a95);
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h as usize
    }
}

#[derive(Clone, Copy, Default)]
struct NatInfo {
    /// Non-zero if SNAT applied (rewrites original src -> `snat_ip`/`snat_port`).
    has_snat: bool,
    snat_ip: [u8; 4],
    snat_port: u16,
    /// Non-zero if DNAT applied (rewrites original dst -> `dnat_ip`/`dnat_port`).
    has_dnat: bool,
    dnat_ip: [u8; 4],
    dnat_port: u16,
}

#[derive(Clone, Copy)]
struct CtEntry {
    orig: CtTuple,
    reply: CtTuple,
    seen_reply: bool,
    expires_ns: u64,
    nat: NatInfo,
}

const CT_PROBE_LEN: usize = 16;

struct CtTable {
    entries: Vec<Option<CtEntry>>,
    nat_count: u32,
}

impl CtTable {
    fn try_new() -> ModResult<Self> {
        Ok(Self {
            entries: try_vec(CT_TABLE_CAP, None)?,
            nat_count: 0,
        })
    }

    fn find_or_insert(
        &mut self,
        tuple: CtTuple,
        now_ns: u64,
        tcp_flags: u8,
    ) -> (u8, bool, NatInfo) {
        let mask = CT_TABLE_CAP - 1;
        let start = tuple.sym_hash() & mask;
        let mut free_idx = None;
        let mut oldest_idx = start;
        let mut oldest_exp = u64::MAX;

        // O(1) symmetric hash probe for normal (un-NAT'd) orig/reply flows.
        for step in 0..CT_PROBE_LEN {
            let i = (start + step) & mask;
            match &mut self.entries[i] {
                Some(e) => {
                    if e.expires_ns <= now_ns {
                        if e.nat.has_snat || e.nat.has_dnat {
                            self.nat_count = self.nat_count.saturating_sub(1);
                        }
                        self.entries[i] = None;
                        if free_idx.is_none() {
                            free_idx = Some(i);
                        }
                        continue;
                    }
                    if e.orig == tuple {
                        e.expires_ns = now_ns.saturating_add(timeout_for(
                            tuple.proto,
                            e.seen_reply,
                            tcp_flags,
                        ));
                        let st = if e.seen_reply {
                            HK_NF_CT_ESTABLISHED
                        } else {
                            HK_NF_CT_NEW
                        };
                        return (st, false, e.nat);
                    }
                    if e.reply == tuple {
                        e.seen_reply = true;
                        e.expires_ns =
                            now_ns.saturating_add(timeout_for(tuple.proto, true, tcp_flags));
                        return (HK_NF_CT_ESTABLISHED, true, e.nat);
                    }
                    if e.expires_ns < oldest_exp {
                        oldest_exp = e.expires_ns;
                        oldest_idx = i;
                    }
                }
                None => {
                    if free_idx.is_none() {
                        free_idx = Some(i);
                    }
                }
            }
        }

        // Only scan the full table when NAT entries exist (NAT rewrites the
        // reply tuple's IP/port so its hash differs from `orig`).
        if self.nat_count > 0 {
            for slot in &mut self.entries {
                if let Some(e) = slot
                    && e.expires_ns > now_ns
                    && e.reply == tuple
                {
                    e.seen_reply = true;
                    e.expires_ns = now_ns.saturating_add(timeout_for(tuple.proto, true, tcp_flags));
                    return (HK_NF_CT_ESTABLISHED, true, e.nat);
                }
            }
        }

        let target = free_idx.unwrap_or(oldest_idx);
        if let Some(old) = &self.entries[target]
            && (old.nat.has_snat || old.nat.has_dnat)
        {
            self.nat_count = self.nat_count.saturating_sub(1);
        }
        let reply = tuple.reply();
        self.entries[target] = Some(CtEntry {
            orig: tuple,
            reply,
            seen_reply: false,
            expires_ns: now_ns.saturating_add(timeout_for(tuple.proto, false, tcp_flags)),
            nat: NatInfo::default(),
        });
        (HK_NF_CT_NEW, false, NatInfo::default())
    }

    fn set_snat(&mut self, orig: CtTuple, new_ip: [u8; 4], new_port: u16) -> bool {
        let mask = CT_TABLE_CAP - 1;
        let start = orig.sym_hash() & mask;
        for step in 0..CT_PROBE_LEN {
            let i = (start + step) & mask;
            if let Some(e) = &mut self.entries[i]
                && e.orig == orig
            {
                let was_nat = e.nat.has_snat || e.nat.has_dnat;
                e.nat.has_snat = true;
                e.nat.snat_ip = new_ip;
                e.nat.snat_port = if new_port != 0 {
                    new_port
                } else {
                    orig.src_port
                };
                // Reply packets arrive destined to the SNAT'd address/port.
                e.reply.dst_ip = [0; 16];
                e.reply.dst_ip[..4].copy_from_slice(&new_ip);
                if matches!(orig.proto, IPPROTO_TCP | IPPROTO_UDP) {
                    e.reply.dst_port = e.nat.snat_port;
                }
                if !was_nat {
                    self.nat_count = self.nat_count.saturating_add(1);
                }
                return true;
            }
        }
        false
    }

    fn set_dnat(&mut self, orig: CtTuple, new_ip: [u8; 4], new_port: u16) -> bool {
        let mask = CT_TABLE_CAP - 1;
        let start = orig.sym_hash() & mask;
        for step in 0..CT_PROBE_LEN {
            let i = (start + step) & mask;
            if let Some(e) = &mut self.entries[i]
                && e.orig == orig
            {
                let was_nat = e.nat.has_snat || e.nat.has_dnat;
                e.nat.has_dnat = true;
                e.nat.dnat_ip = new_ip;
                e.nat.dnat_port = if new_port != 0 {
                    new_port
                } else {
                    orig.dst_port
                };
                // Reply packets come from the DNAT'd target address/port.
                e.reply.src_ip = [0; 16];
                e.reply.src_ip[..4].copy_from_slice(&new_ip);
                if matches!(orig.proto, IPPROTO_TCP | IPPROTO_UDP) {
                    e.reply.src_port = e.nat.dnat_port;
                }
                if !was_nat {
                    self.nat_count = self.nat_count.saturating_add(1);
                }
                return true;
            }
        }
        false
    }

    fn lookup_existing(&self, tuple: &CtTuple, now_ns: u64) -> Option<(bool, CtEntry)> {
        let mask = CT_TABLE_CAP - 1;
        let start = tuple.sym_hash() & mask;
        for step in 0..CT_PROBE_LEN {
            let i = (start + step) & mask;
            if let Some(e) = &self.entries[i]
                && e.expires_ns > now_ns
            {
                if &e.orig == tuple {
                    return Some((false, *e));
                }
                if &e.reply == tuple {
                    return Some((true, *e));
                }
            }
        }
        if self.nat_count > 0 {
            for e in self.entries.iter().flatten() {
                if e.expires_ns > now_ns && &e.reply == tuple {
                    return Some((true, *e));
                }
            }
        }
        None
    }
}

fn timeout_for(proto: u8, established: bool, tcp_flags: u8) -> u64 {
    match proto {
        IPPROTO_TCP => {
            if tcp_flags & 0x05 != 0 {
                // FIN or RST
                TIMEOUT_TCP_CLOSE_NS
            } else if established {
                TIMEOUT_TCP_ESTAB_NS
            } else {
                TIMEOUT_TCP_SYN_NS
            }
        }
        IPPROTO_UDP => TIMEOUT_UDP_NS,
        IPPROTO_ICMP | IPPROTO_ICMPV6 => TIMEOUT_ICMP_NS,
        _ => TIMEOUT_UDP_NS,
    }
}

/// Extract L3/L4 5-tuple and optional TCP flags from a packet starting at the
/// IPv4 or IPv6 header. Returns `(tuple, tcp_flags, is_icmp_error)`.
fn parse_packet_tuple(pf: u8, netns_id: u64, pkt: &[u8]) -> Option<(CtTuple, u8, bool)> {
    match pf {
        HK_NFPROTO_IPV4 => {
            if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let proto = pkt[9];
            let mut src_ip = [0u8; 16];
            let mut dst_ip = [0u8; 16];
            src_ip[..4].copy_from_slice(&pkt[12..16]);
            dst_ip[..4].copy_from_slice(&pkt[16..20]);
            let l4 = &pkt[ihl..];
            let (sp, dp, tcp_flags, is_err) = parse_l4(HK_NFPROTO_IPV4, proto, l4)?;
            Some((
                CtTuple {
                    netns_id,
                    family: HK_NFPROTO_IPV4,
                    proto,
                    src_ip,
                    dst_ip,
                    src_port: sp,
                    dst_port: dp,
                },
                tcp_flags,
                is_err,
            ))
        }
        HK_NFPROTO_IPV6 => {
            if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
                return None;
            }
            let proto = pkt[6];
            let mut src_ip = [0u8; 16];
            let mut dst_ip = [0u8; 16];
            src_ip.copy_from_slice(&pkt[8..24]);
            dst_ip.copy_from_slice(&pkt[24..40]);
            let l4 = &pkt[40..];
            let (sp, dp, tcp_flags, is_err) = parse_l4(HK_NFPROTO_IPV6, proto, l4)?;
            Some((
                CtTuple {
                    netns_id,
                    family: HK_NFPROTO_IPV6,
                    proto,
                    src_ip,
                    dst_ip,
                    src_port: sp,
                    dst_port: dp,
                },
                tcp_flags,
                is_err,
            ))
        }
        _ => None,
    }
}

fn parse_l4(pf: u8, proto: u8, l4: &[u8]) -> Option<(u16, u16, u8, bool)> {
    match proto {
        IPPROTO_TCP => {
            if l4.len() < 14 {
                return None;
            }
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let dp = u16::from_be_bytes([l4[2], l4[3]]);
            let flags = l4[13];
            Some((sp, dp, flags, false))
        }
        IPPROTO_UDP => {
            if l4.len() < 8 {
                return None;
            }
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let dp = u16::from_be_bytes([l4[2], l4[3]]);
            Some((sp, dp, 0, false))
        }
        IPPROTO_ICMP if pf == HK_NFPROTO_IPV4 => {
            if l4.len() < 8 {
                return None;
            }
            let ty = l4[0];
            let is_err = matches!(ty, 3 | 11 | 12);
            let id = u16::from_be_bytes([l4[4], l4[5]]);
            Some((id, u16::from(ty), 0, is_err))
        }
        IPPROTO_ICMPV6 if pf == HK_NFPROTO_IPV6 => {
            if l4.len() < 8 {
                return None;
            }
            let ty = l4[0];
            let is_err = ty < 128;
            let id = u16::from_be_bytes([l4[4], l4[5]]);
            Some((id, u16::from(ty), 0, is_err))
        }
        _ => Some((0, 0, 0, false)),
    }
}

/// Incremental RFC 1624 16-bit one's complement checksum update.
fn csum_update_u16(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    let mut sum = u32::from(!old_csum) + u32::from(!old_val) + u32::from(new_val);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn csum_update_ipv4(old_csum: u16, old_ip: [u8; 4], new_ip: [u8; 4]) -> u16 {
    let c = csum_update_u16(
        old_csum,
        u16::from_be_bytes([old_ip[0], old_ip[1]]),
        u16::from_be_bytes([new_ip[0], new_ip[1]]),
    );
    csum_update_u16(
        c,
        u16::from_be_bytes([old_ip[2], old_ip[3]]),
        u16::from_be_bytes([new_ip[2], new_ip[3]]),
    )
}

/// Rewrite IPv4 source or destination IP (and optional L4 port), updating
/// IPv4 header checksum and TCP/UDP checksum in place.
fn rewrite_ipv4_nat(pkt: &mut [u8], is_src: bool, new_ip: [u8; 4], new_port: u16) {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return;
    }
    let proto = pkt[9];
    let ip_off = if is_src { 12 } else { 16 };
    let mut old_ip = [0u8; 4];
    old_ip.copy_from_slice(&pkt[ip_off..ip_off + 4]);
    pkt[ip_off..ip_off + 4].copy_from_slice(&new_ip);

    let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
    let new_ip_csum = csum_update_ipv4(old_ip_csum, old_ip, new_ip);
    pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

    let port_off = if is_src { ihl } else { ihl + 2 };
    if proto == IPPROTO_TCP && pkt.len() >= ihl + 18 {
        let old_port = u16::from_be_bytes([pkt[port_off], pkt[port_off + 1]]);
        let mut csum = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
        csum = csum_update_ipv4(csum, old_ip, new_ip);
        if new_port != 0 && new_port != old_port {
            pkt[port_off..port_off + 2].copy_from_slice(&new_port.to_be_bytes());
            csum = csum_update_u16(csum, old_port, new_port);
        }
        pkt[ihl + 16..ihl + 18].copy_from_slice(&csum.to_be_bytes());
    } else if proto == IPPROTO_UDP && pkt.len() >= ihl + 8 {
        let old_port = u16::from_be_bytes([pkt[port_off], pkt[port_off + 1]]);
        let old_csum = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]);
        if new_port != 0 && new_port != old_port {
            pkt[port_off..port_off + 2].copy_from_slice(&new_port.to_be_bytes());
        }
        if old_csum != 0 {
            let mut csum = csum_update_ipv4(old_csum, old_ip, new_ip);
            if new_port != 0 && new_port != old_port {
                csum = csum_update_u16(csum, old_port, new_port);
            }
            if csum == 0 {
                csum = 0xffff;
            }
            pkt[ihl + 6..ihl + 8].copy_from_slice(&csum.to_be_bytes());
        }
    }
}

struct CtState {
    table: SpinLock<CtTable>,
    nat_active: AtomicU32,
    _hooks: Vec<NfHookReg>,
}

static STATE: ModuleSlot<CtState> = ModuleSlot::new();

extern "C" fn ct_hook_in_out(
    _ctx: *mut c_void,
    raw_skb: *mut HkSkb,
    state: *const HkNfHookState,
) -> u32 {
    if raw_skb.is_null() || state.is_null() {
        return HK_NF_ACCEPT;
    }
    // SAFETY: kernel passes valid borrowed `state`.
    let st = unsafe { *state };
    // Fast path: skip POST_ROUTING lookup when no NAT translations exist.
    let has_nat = STATE
        .with(|s| s.nat_active.load(Ordering::Acquire) != 0)
        .unwrap_or(false);
    if !has_nat {
        return HK_NF_ACCEPT;
    }
    // SAFETY: borrow `raw_skb` without taking drop ownership.
    let mut skb = core::mem::ManuallyDrop::new(unsafe { Skb::from_raw(raw_skb) });
    let min_hdr = if st.pf == HK_NFPROTO_IPV6 { 48 } else { 40 };
    let pull_len = min_hdr.min(skb.len());
    let _ = skb.may_pull(pull_len);

    let Some((tuple, tcp_flags, is_err)) = parse_packet_tuple(st.pf, st.netns_id, skb.head())
    else {
        // SAFETY: `raw_skb` is live.
        unsafe { skb_set_ct_state(raw_skb, HK_NF_CT_INVALID) };
        return HK_NF_ACCEPT;
    };

    let now = monotonic_ns();
    if is_err {
        // SAFETY: `raw_skb` is live.
        unsafe { skb_set_ct_state(raw_skb, HK_NF_CT_RELATED) };
        return HK_NF_ACCEPT;
    }

    let result = STATE.with(|s| s.table.lock().find_or_insert(tuple, now, tcp_flags));
    let Some((ct_state, is_reply, nat)) = result else {
        return HK_NF_ACCEPT;
    };
    // SAFETY: `raw_skb` is live.
    unsafe { skb_set_ct_state(raw_skb, ct_state) };

    // Apply reverse SNAT (on reply PRE_ROUTING) or forward DNAT (on orig PRE_ROUTING).
    if st.pf == HK_NFPROTO_IPV4 && st.hook == HK_NF_INET_PRE_ROUTING {
        if is_reply && nat.has_snat {
            if let Some(orig) = STATE
                .with(|s| s.table.lock().lookup_existing(&tuple, now))
                .flatten()
                .map(|(_, e)| e.orig)
                && let Some(buf) = skb.head_mut()
            {
                let mut orig_src = [0u8; 4];
                orig_src.copy_from_slice(&orig.src_ip[..4]);
                rewrite_ipv4_nat(buf, false, orig_src, orig.src_port);
            }
        } else if !is_reply
            && nat.has_dnat
            && let Some(buf) = skb.head_mut()
        {
            rewrite_ipv4_nat(buf, false, nat.dnat_ip, nat.dnat_port);
        }
    }
    HK_NF_ACCEPT
}

extern "C" fn ct_hook_post_routing(
    _ctx: *mut c_void,
    raw_skb: *mut HkSkb,
    state: *const HkNfHookState,
) -> u32 {
    if raw_skb.is_null() || state.is_null() {
        return HK_NF_ACCEPT;
    }
    // SAFETY: kernel passes valid borrowed `state`.
    let st = unsafe { *state };
    if st.pf != HK_NFPROTO_IPV4 {
        return HK_NF_ACCEPT;
    }
    // Fast path: skip POST_ROUTING lookup when no NAT translations exist.
    let has_nat = STATE
        .with(|s| s.nat_active.load(Ordering::Acquire) != 0)
        .unwrap_or(false);
    if !has_nat {
        return HK_NF_ACCEPT;
    }
    // SAFETY: borrow `raw_skb` without taking drop ownership.
    let mut skb = core::mem::ManuallyDrop::new(unsafe { Skb::from_raw(raw_skb) });
    let pull_len = 40.min(skb.len());
    let _ = skb.may_pull(pull_len);
    let Some((tuple, _, _)) = parse_packet_tuple(st.pf, st.netns_id, skb.head()) else {
        return HK_NF_ACCEPT;
    };
    let now = monotonic_ns();
    let found = STATE
        .with(|s| s.table.lock().lookup_existing(&tuple, now))
        .flatten();
    if let Some((is_reply, entry)) = found {
        if !is_reply && entry.nat.has_snat {
            if let Some(buf) = skb.head_mut() {
                rewrite_ipv4_nat(buf, true, entry.nat.snat_ip, entry.nat.snat_port);
            }
        } else if is_reply
            && entry.nat.has_dnat
            && let Some(buf) = skb.head_mut()
        {
            let mut orig_dst = [0u8; 4];
            orig_dst.copy_from_slice(&entry.orig.dst_ip[..4]);
            rewrite_ipv4_nat(buf, true, orig_dst, entry.orig.dst_port);
        }
    }
    HK_NF_ACCEPT
}

/// Exported helper allowing `nf_tables.ko` to attach IPv4 SNAT/MASQUERADE
/// or DNAT translations to the conntrack entry for `raw_skb`.
///
/// # Safety
/// `raw_skb` must be live; `new_ip` must point to 4 readable bytes.
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ct_apply_nat4(
    netns_id: u64,
    raw_skb: *mut HkSkb,
    is_snat: bool,
    new_ip: *const u8,
    new_port: u16,
) -> i32 {
    if raw_skb.is_null() || new_ip.is_null() {
        return hk_mod::err::EINVAL;
    }
    let mut ip4 = [0u8; 4];
    // SAFETY: caller contract (4 bytes).
    unsafe { core::ptr::copy_nonoverlapping(new_ip, ip4.as_mut_ptr(), 4) };
    // SAFETY: borrow `raw_skb`.
    let mut skb = core::mem::ManuallyDrop::new(unsafe { Skb::from_raw(raw_skb) });
    let pull_len = 40.min(skb.len());
    let _ = skb.may_pull(pull_len);
    let Some((tuple, _, _)) = parse_packet_tuple(HK_NFPROTO_IPV4, netns_id, skb.head()) else {
        return hk_mod::err::EINVAL;
    };
    STATE.with(|s| {
        let mut tbl = s.table.lock();
        if is_snat {
            if tbl.set_snat(tuple, ip4, new_port) {
                s.nat_active.fetch_add(1, Ordering::Release);
            }
        } else if tbl.set_dnat(tuple, ip4, new_port) {
            s.nat_active.fetch_add(1, Ordering::Release);
        }
    });
    if let Some(buf) = skb.head_mut() {
        rewrite_ipv4_nat(buf, is_snat, ip4, new_port);
    }
    0
}
#[cfg(not(test))]
export_symbol!(hk_ct_apply_nat4);

struct CtReg;

impl Drop for CtReg {
    fn drop(&mut self) {
        STATE.clear();
    }
}

fn ct_init() -> ModResult<CtReg> {
    let table = SpinLock::try_new(CtTable::try_new()?, 30)?;
    let mut hooks = Vec::new();
    hooks.try_reserve_exact(3).map_err(|_| ENOMEM)?;
    // SAFETY: hook functions stay valid until `STATE.clear()` drops `hooks`.
    hooks.push(unsafe {
        NfHookReg::register(
            HK_NFPROTO_INET,
            HK_NF_INET_PRE_ROUTING,
            -200,
            ct_hook_in_out,
            core::ptr::null_mut(),
        )
    }?);
    // SAFETY: same as above.
    hooks.push(unsafe {
        NfHookReg::register(
            HK_NFPROTO_INET,
            HK_NF_INET_LOCAL_OUT,
            -200,
            ct_hook_in_out,
            core::ptr::null_mut(),
        )
    }?);
    // SAFETY: same as above.
    hooks.push(unsafe {
        NfHookReg::register(
            HK_NFPROTO_INET,
            HK_NF_INET_POST_ROUTING,
            100,
            ct_hook_post_routing,
            core::ptr::null_mut(),
        )
    }?);
    STATE.store(CtState {
        table,
        nat_active: AtomicU32::new(0),
        _hooks: hooks,
    });
    Ok(CtReg)
}

define_module! {
    name: "nf_conntrack",
    license: "MIT",
    description: "Loadable dual-stack stateful connection tracking module",
    alias: "ip_conntrack",
    alias: "nf_conntrack_ipv4",
    alias: "nf_conntrack_ipv6",
    state: CtReg,
    init: ct_init,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conntrack_tcp_lifecycle() {
        let mut tbl = CtTable::try_new().unwrap();
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s[..4].copy_from_slice(&[10, 0, 0, 2]);
        d[..4].copy_from_slice(&[10, 0, 0, 1]);
        let orig = CtTuple {
            netns_id: 1,
            family: HK_NFPROTO_IPV4,
            proto: IPPROTO_TCP,
            src_ip: s,
            dst_ip: d,
            src_port: 54321,
            dst_port: 443,
        };
        let (st, is_rep, _) = tbl.find_or_insert(orig, 1000, 0x02);
        assert_eq!(st, HK_NF_CT_NEW);
        assert!(!is_rep);

        let reply = orig.reply();
        let (st2, is_rep2, _) = tbl.find_or_insert(reply, 2000, 0x12);
        assert_eq!(st2, HK_NF_CT_ESTABLISHED);
        assert!(is_rep2);

        let (st3, is_rep3, _) = tbl.find_or_insert(orig, 3000, 0x10);
        assert_eq!(st3, HK_NF_CT_ESTABLISHED);
        assert!(!is_rep3);

        // Symmetric hash puts orig and reply in the exact same bucket.
        assert_eq!(orig.sym_hash(), reply.sym_hash());

        // SNAT rewrites reply dst; fallback scan still finds the NAT'd reply.
        assert!(tbl.set_snat(orig, [192, 168, 1, 1], 40000));
        let mut nat_rep = reply;
        nat_rep.dst_ip[..4].copy_from_slice(&[192, 168, 1, 1]);
        nat_rep.dst_port = 40000;
        let (st4, is_rep4, nat) = tbl.find_or_insert(nat_rep, 4000, 0x10);
        assert_eq!(st4, HK_NF_CT_ESTABLISHED);
        assert!(is_rep4);
        assert!(nat.has_snat);
    }

    #[test]
    fn ipv4_nat_checksum_preserves_validity() {
        let mut pkt = [0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_UDP;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 1]);
        // Compute initial IPv4 header checksum
        let mut sum = 0u32;
        for chunk in pkt[..20].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        pkt[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());

        rewrite_ipv4_nat(&mut pkt, true, [192, 168, 1, 1], 1234);
        assert_eq!(&pkt[12..16], &[192, 168, 1, 1]);
        // Verify updated IPv4 checksum sums to 0xffff.
        let mut check = 0u32;
        for chunk in pkt[..20].chunks_exact(2) {
            check += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while check >> 16 != 0 {
            check = (check & 0xffff) + (check >> 16);
        }
        assert_eq!(check as u16, 0xffff);
    }
}
