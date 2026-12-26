//! IPv6 Neighbor Discovery Protocol (RFC 4861, RFC 4862; Linux `net/ipv6/ndisc.c`).
//!
//! Plugs into `net::core::neigh` as `ND_TBL` (`AF_INET6`, 16-byte keys) with
//! `ND_OPS`, reusing the generic NUD state machine, per-entry timers,
//! bounded unresolved queues, and GC.
//!
//! Handles Neighbor Solicitation (135), Neighbor Advertisement (136),
//! Router Solicitation (133), Router Advertisement / SLAAC (134), Redirect
//! (137), and Duplicate Address Detection (DAD). Any RTNL mutations triggered
//! from the receive path (RA prefix/router configuration) are deferred to
//! `SYSTEM_WQ` so softnet never takes RTNL.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::Ordering::Relaxed;

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::neigh::{
    self, HASH_RND, Key, Lladdr, NeighOps, NeighTable, Neighbour, nud, upd,
};
use crate::net::csum::{csum, finish};
use crate::net::device::{NetDevice, flags as dev_flags};
use crate::net::ethernet::{ETH_ALEN, EtherType, eth_header};
use crate::net::inet6::devconf::{self, ci};
use crate::net::inet6::fib::{Fib6Config, IP6_RT_PRIO_ADDRCONF, rtf};
use crate::net::inet6::icmpv6::{Icmp6Hdr, ty as icmp6_ty};
use crate::net::inet6::ifaddr::{
    IFA_F_DADFAILED, IFA_F_NODAD, IFA_F_TENTATIVE, IFAPROT_KERNEL_RA, Inet6Ifaddr, if_flags,
    inet6_insert_ifa, ipv6_chk_addr, ipv6_dev_get_saddr,
};
use crate::net::inet6::ipv6::{
    self, IPV6_HLEN, IPV6_MIN_MTU, Ipv6Addr, Ipv6Hdr, NEXTHDR_ICMP, mc_map, pseudo_header_checksum,
};
use crate::net::mib::*;
use crate::net::skb::SkBuff;
use crate::net::uapi::{NLM_F_CREATE, NLM_F_REPLACE, RT_TABLE_MAIN, RouteType};
use crate::sync::IrqSpinlock;
use crate::task::workqueue::{DelayedWork, SYSTEM_WQ, Work};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

/// ND option types (RFC 4861 section 4.6).
const ND_OPT_SOURCE_LL_ADDR: u8 = 1;
const ND_OPT_TARGET_LL_ADDR: u8 = 2;
const ND_OPT_PREFIX_INFO: u8 = 3;
const ND_OPT_MTU: u8 = 5;
/// Options are this many bytes long, or a multiple
const ND_OPT_UNIT: usize = 8;

/// RA protocol identifier (`RTPROT_RA`, Linux `include/uapi/linux/rtnetlink.h`).
const RTPROT_RA: u8 = 9;

/// ND Neighbor Advertisement flag bits in `icmp6_data[0]`.
const NA_FLAG_ROUTER: u8 = 0x80;
const NA_FLAG_SOLICITED: u8 = 0x40;
const NA_FLAG_OVERRIDE: u8 = 0x20;

/// Prefix Information Option flags.
const PIO_FLAG_ONLINK: u8 = 0x80;
const PIO_FLAG_AUTOCONF: u8 = 0x40;

/// ND neighbour table operations (Linux `nd_tbl`).
pub static ND_OPS: NeighOps = NeighOps {
    family: 10,
    key_len: 16,
    key: |dev, key| if dev.is_loopback() { [0; 16] } else { *key },
    construct: ndisc_constructor,
    hash: ndisc_hash,
    solicit: ndisc_solicit,
    output: ipv6::ip6_finish_output,
    error_report: ipv6::ip6_link_failure,
    parms: |dev| &dev.in6_dev().nd_parms,
    dev_list: |dev| &dev.neighbours6,
    proxy_redo: |_| {},
    proxy_timer: |_| nd_tbl().proxy_process(),
};

static ND_TBL: spin::Once<NeighTable> = spin::Once::new();

pub fn nd_tbl() -> &'static NeighTable {
    ND_TBL.get().expect("ndisc: used before ndisc_init")
}

pub fn nd_tbl_get() -> Option<&'static NeighTable> {
    ND_TBL.get()
}

/// Create and start the global IPv6 Neighbour Discovery table (called from `net::init()`).
pub fn ndisc_init() {
    ND_TBL.call_once(|| NeighTable::new(&ND_OPS)).start();
}

/// Initialize the ND table without starting periodic GC work (for host unit
/// tests that exercise netdev event notifications).
#[cfg(test)]
pub(crate) fn ndisc_init_for_test() -> &'static NeighTable {
    ND_TBL.call_once(|| NeighTable::new(&ND_OPS))
}

fn ndisc_constructor(dev: &NetDevice, key: &Key) -> (u8, Option<Lladdr>) {
    let addr = Ipv6Addr::from_bytes(*key);
    let silent = dev_flags::IFF_NOARP | dev_flags::IFF_LOOPBACK;
    if addr.is_multicast() {
        return (RouteType::Multicast as u8, Some(mc_map(addr)));
    }
    if dev.admin_flags() & silent != 0 {
        return (RouteType::Unicast as u8, Some(dev.mac()));
    }
    (RouteType::Unicast as u8, None)
}

fn ndisc_hash(key: &Key, dev: &NetDevice, rnd: &[u32; HASH_RND]) -> u32 {
    let mut h = (core::ptr::from_ref(dev).addr() as u32) ^ rnd[0];
    for (i, chunk) in key.as_chunks::<4>().0.iter().enumerate() {
        let w = u32::from_ne_bytes(*chunk);
        h = h
            .wrapping_mul(0x9e37_79b1)
            .wrapping_add(w ^ rnd[i % HASH_RND]);
    }
    h
}

fn ndisc_solicit(n: &Neighbour, dst_mac: Option<Lladdr>, hint: Option<Key>) {
    let target = n.key6();
    let Some(net) = n.dev.net() else {
        return;
    };
    let saddr = hint
        .map(Ipv6Addr::from_bytes)
        .filter(|a| !a.is_unspecified() && ipv6_chk_addr(&net, *a, Some(&n.dev), true))
        .or_else(|| ipv6_dev_get_saddr(&net, Some(&n.dev), target))
        .unwrap_or(Ipv6Addr::UNSPECIFIED);

    let (daddr, mac) = match dst_mac {
        Some(m) => (target, m),
        None => {
            let sol = target.solicited_node_multicast();
            (sol, mc_map(sol))
        }
    };
    ndisc_send_ns(&net, &n.dev, target, daddr, saddr, mac);
}

/// Transmit an IPv6 packet (`skb` starts at `Ipv6Hdr`) to `nexthop` on `dev`.
pub fn output(
    dev: &Arc<NetDevice>,
    nexthop: Ipv6Addr,
    skb: Box<SkBuff>,
) -> Result<(), KernelError> {
    if dev.is_loopback() || dev.admin_flags() & dev_flags::IFF_NOARP != 0 {
        return ipv6::ip6_finish_output(skb, dev.mac());
    }
    if nexthop.is_multicast() {
        return ipv6::ip6_finish_output(skb, mc_map(nexthop));
    }
    let tbl = nd_tbl();
    let n = tbl.create(dev, &neigh::key6(nexthop), false)?;
    if skb.dst_pending_confirm {
        tbl.confirm(&n);
    }
    tbl.output(&n, skb)
}

/// Transmit a raw ICMPv6 ND frame (hop_limit = 255) directly over Ethernet on `dev`.
fn send_nd_frame(
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    saddr: Ipv6Addr,
    daddr: Ipv6Addr,
    dst_mac: Lladdr,
    icmp_payload: &[u8],
    icmp_type: u8,
) {
    let total = IPV6_HLEN + icmp_payload.len();
    let Some(mut skb) = SkBuff::alloc_tx(total, Gfp::ATOMIC) else {
        return;
    };
    let Some(buf) = skb.put(total) else {
        return;
    };
    let hdr = Ipv6Hdr::build(
        saddr,
        daddr,
        icmp_payload.len() as u16,
        NEXTHDR_ICMP,
        255,
        0,
        0,
    );
    buf[..IPV6_HLEN].copy_from_slice(crate::util::pod::IntoBytes::as_bytes(&hdr));
    buf[IPV6_HLEN..].copy_from_slice(icmp_payload);

    let init = pseudo_header_checksum(saddr, daddr, NEXTHDR_ICMP, icmp_payload.len() as u32);
    let ck = finish(init, csum(&buf[IPV6_HLEN..]));
    buf[IPV6_HLEN + 2..IPV6_HLEN + 4].copy_from_slice(&ck.to_be_bytes());

    if eth_header(&mut skb, &dst_mac, &dev.mac(), EtherType::Ipv6).is_none() {
        return;
    }
    skb.dev = Some(Arc::clone(dev));
    net.mib.icmp6_out_count(icmp_type);
    net.mib
        .ip6
        .upd_po(IPSTATS_MIB_OUTPKTS, IPSTATS_MIB_OUTOCTETS, total);
    let _ = crate::net::core::dev::dev_queue_xmit(skb);
}

/// Send Neighbor Solicitation (RFC 4861 section 4.3).
pub fn ndisc_send_ns(
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    target: Ipv6Addr,
    daddr: Ipv6Addr,
    saddr: Ipv6Addr,
    dst_mac: Lladdr,
) {
    let include_sllao = !saddr.is_unspecified();
    let mut msg = [0u8; 32];
    msg[0] = icmp6_ty::NEIGHBOR_SOLICITATION;
    msg[8..24].copy_from_slice(&target.octets());
    let len = if include_sllao {
        msg[24] = ND_OPT_SOURCE_LL_ADDR;
        msg[25] = 1; // length in units of 8 octets
        msg[26..32].copy_from_slice(&dev.mac());
        32
    } else {
        24
    };
    send_nd_frame(
        net,
        dev,
        saddr,
        daddr,
        dst_mac,
        &msg[..len],
        icmp6_ty::NEIGHBOR_SOLICITATION,
    );
}

/// Send Neighbor Advertisement (RFC 4861 section 4.4); `flags` combines `NA_FLAG_*`.
pub fn ndisc_send_na(
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    daddr: Ipv6Addr,
    dst_mac: Lladdr,
    target: Ipv6Addr,
    flags: u8,
) {
    let saddr = ipv6_dev_get_saddr(net, Some(dev), daddr).unwrap_or(target);
    let mut msg = [0u8; 32];
    msg[0] = icmp6_ty::NEIGHBOR_ADVERTISEMENT;
    msg[4] = flags;
    msg[8..24].copy_from_slice(&target.octets());
    msg[24] = ND_OPT_TARGET_LL_ADDR;
    msg[25] = 1;
    msg[26..32].copy_from_slice(&dev.mac());
    send_nd_frame(
        net,
        dev,
        saddr,
        daddr,
        dst_mac,
        &msg,
        icmp6_ty::NEIGHBOR_ADVERTISEMENT,
    );
}

/// Send Neighbor Advertisement via the normal neighbour output path
/// (`ndisc::output`), resolving `daddr` if it is not yet in the ND cache.
/// Used for unicast Neighbor Solicitations that omit SLLAO (RFC 4861 7.2.4).
fn ndisc_send_na_routed(
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    daddr: Ipv6Addr,
    target: Ipv6Addr,
    flags: u8,
) {
    let saddr = ipv6_dev_get_saddr(net, Some(dev), daddr).unwrap_or(target);
    let mut msg = [0u8; 32];
    msg[0] = icmp6_ty::NEIGHBOR_ADVERTISEMENT;
    msg[4] = flags;
    msg[8..24].copy_from_slice(&target.octets());
    msg[24] = ND_OPT_TARGET_LL_ADDR;
    msg[25] = 1;
    msg[26..32].copy_from_slice(&dev.mac());

    let total = IPV6_HLEN + msg.len();
    let Some(mut skb) = SkBuff::alloc_tx(total, Gfp::ATOMIC) else {
        return;
    };
    let Some(buf) = skb.put(total) else {
        return;
    };
    let hdr = Ipv6Hdr::build(saddr, daddr, msg.len() as u16, NEXTHDR_ICMP, 255, 0, 0);
    buf[..IPV6_HLEN].copy_from_slice(crate::util::pod::IntoBytes::as_bytes(&hdr));
    buf[IPV6_HLEN..].copy_from_slice(&msg);

    let init = pseudo_header_checksum(saddr, daddr, NEXTHDR_ICMP, msg.len() as u32);
    let ck = finish(init, csum(&buf[IPV6_HLEN..]));
    buf[IPV6_HLEN + 2..IPV6_HLEN + 4].copy_from_slice(&ck.to_be_bytes());

    skb.dev = Some(Arc::clone(dev));
    net.mib.icmp6_out_count(icmp6_ty::NEIGHBOR_ADVERTISEMENT);
    net.mib
        .ip6
        .upd_po(IPSTATS_MIB_OUTPKTS, IPSTATS_MIB_OUTOCTETS, total);
    let _ = output(dev, daddr, skb);
}

/// Send Router Solicitation to `ff02::2` (RFC 4861 section 4.1).
pub fn ndisc_send_rs(net: &NetNamespace, dev: &Arc<NetDevice>) {
    let saddr = ipv6_dev_get_saddr(net, Some(dev), Ipv6Addr::ALL_ROUTERS_LINK_LOCAL)
        .unwrap_or(Ipv6Addr::UNSPECIFIED);
    let mut msg = [0u8; 16];
    msg[0] = icmp6_ty::ROUTER_SOLICITATION;
    let len = if !saddr.is_unspecified() {
        msg[8] = ND_OPT_SOURCE_LL_ADDR;
        msg[9] = 1;
        msg[10..16].copy_from_slice(&dev.mac());
        16
    } else {
        8
    };
    let dst = Ipv6Addr::ALL_ROUTERS_LINK_LOCAL;
    send_nd_frame(
        net,
        dev,
        saddr,
        dst,
        mc_map(dst),
        &msg[..len],
        icmp6_ty::ROUTER_SOLICITATION,
    );
    dev.in6_dev().set_if_flag(if_flags::RS_SENT);
}

/// A source or target link-layer address option as it came (Linux
/// nd_opt_hdr)
#[derive(Clone, Copy)]
struct LlOpt {
    /// What follows its type and length
    mac: Lladdr,
    /// Its length, bytes
    len: usize,
}

impl LlOpt {
    /// Of an option at least `ND_OPT_UNIT` long
    fn new(opt: &[u8]) -> Self {
        let mut mac = [0u8; ETH_ALEN];
        mac.copy_from_slice(&opt[2..2 + ETH_ALEN]);
        Self {
            mac,
            len: opt.len(),
        }
    }

    /// The address, if the option is as long as one for an Ethernet
    /// address is (Linux ndisc_opt_addr_data)
    fn addr(self) -> Option<Lladdr> {
        (self.len == ND_OPT_UNIT).then_some(self.mac)
    }
}

/// Parsed ND options relevant to NS/NA/RA/Redirect; of the link-layer
/// address options the first of its type (Linux ndisc_parse_options)
#[derive(Default)]
struct NdOpts {
    sllao: Option<LlOpt>,
    tllao: Option<LlOpt>,
    mtu: Option<u32>,
    prefixes: Vec<Pio>,
}

#[derive(Clone, Copy)]
struct Pio {
    prefix: Ipv6Addr,
    prefix_len: u8,
    onlink: bool,
    autoconf: bool,
    valid_lft: u32,
    prefered_lft: u32,
}

fn parse_nd_opts(mut b: &[u8]) -> Option<NdOpts> {
    let mut out = NdOpts::default();
    while !b.is_empty() {
        if b.len() < 2 {
            return None;
        }
        let opt_type = b[0];
        let opt_len = usize::from(b[1]) * ND_OPT_UNIT;
        if opt_len == 0 || opt_len > b.len() {
            return None;
        }
        let body = &b[..opt_len];
        match opt_type {
            ND_OPT_SOURCE_LL_ADDR => {
                out.sllao.get_or_insert(LlOpt::new(body));
            }
            ND_OPT_TARGET_LL_ADDR => {
                out.tllao.get_or_insert(LlOpt::new(body));
            }
            ND_OPT_MTU if opt_len >= 8 => {
                out.mtu = Some(u32::from_be_bytes([body[4], body[5], body[6], body[7]]));
            }
            ND_OPT_PREFIX_INFO
                if opt_len >= 32
                    && out.prefixes.len() < 64
                    && out.prefixes.try_reserve(1).is_ok() =>
            {
                let mut pfx = [0u8; 16];
                pfx.copy_from_slice(&body[16..32]);
                let flags = body[3];
                out.prefixes.push(Pio {
                    prefix: Ipv6Addr::from_bytes(pfx),
                    prefix_len: body[2],
                    onlink: flags & PIO_FLAG_ONLINK != 0,
                    autoconf: flags & PIO_FLAG_AUTOCONF != 0,
                    valid_lft: u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
                    prefered_lft: u32::from_be_bytes([body[8], body[9], body[10], body[11]]),
                });
            }
            _ => {}
        }
        b = &b[opt_len..];
    }
    Some(out)
}

/// Process an incoming ICMPv6 ND packet (`skb` starts at `Icmp6Hdr`).
pub fn ndisc_rcv(
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    saddr: Ipv6Addr,
    daddr: Ipv6Addr,
    hop_limit: u8,
    hdr: Icmp6Hdr,
    skb: Box<SkBuff>,
) {
    // RFC 4861: all ND messages MUST have hop_limit == 255 and icmp6_code == 0.
    if hop_limit != 255 || hdr.icmp6_code != 0 {
        return;
    }
    let len = skb.len();
    let Ok(mut raw) = crate::util::kmem::try_vec(len, 0u8) else {
        return;
    };
    if !skb.view().copy_bits(0, &mut raw) {
        return;
    }

    match hdr.icmp6_type {
        icmp6_ty::NEIGHBOR_SOLICITATION => recv_ns(net, dev, saddr, daddr, &raw),
        icmp6_ty::NEIGHBOR_ADVERTISEMENT => recv_na(dev, daddr, &raw),
        icmp6_ty::ROUTER_ADVERTISEMENT => recv_ra(dev, saddr, &raw),
        icmp6_ty::REDIRECT => recv_redirect(dev, saddr, &raw),
        _ => {}
    }
}

/// Another node has the tentative address `ifa`: it stays tentative,
/// never to be used, and says why (Linux addrconf_dad_failure,
/// addrconf_dad_stop for a permanent address)
fn dad_failure(ifa: &Inet6Ifaddr) {
    ifa.set_flag(IFA_F_DADFAILED);
}

/// A neighbour solicitation (Linux ndisc_recv_ns; RFC 4861 7.1.1 for
/// what makes one valid)
fn recv_ns(net: &NetNamespace, dev: &Arc<NetDevice>, saddr: Ipv6Addr, daddr: Ipv6Addr, raw: &[u8]) {
    if raw.len() < 24 {
        return;
    }
    let mut tbytes = [0u8; 16];
    tbytes.copy_from_slice(&raw[8..24]);
    let target = Ipv6Addr::from_bytes(tbytes);
    if target.is_multicast() {
        return;
    }
    // Duplicate address detection asks the target's solicited-node
    // group
    let is_dad = saddr.is_unspecified();
    if is_dad && !daddr.is_solicited_node_multicast() {
        return;
    }
    let Some(opts) = parse_nd_opts(&raw[24..]) else {
        return;
    };
    // The sender's link-layer address is one of the device's kind, and
    // the unspecified address has none
    let lladdr = match opts.sllao.map(LlOpt::addr) {
        None => None,
        Some(Some(ll)) if !is_dad => Some(ll),
        Some(_) => return,
    };

    // Update neighbor cache for sender when SLLAO is present.
    if let Some(ll) = lladdr
        && let Ok(n) = nd_tbl().create(dev, &neigh::key6(saddr), false)
    {
        let _ = nd_tbl().update(
            &n,
            Some(ll),
            nud::STALE,
            upd::WEAK_OVERRIDE | upd::OVERRIDE,
            0,
        );
    }

    let Some(ifa) = dev.in6_dev().find_addr(target) else {
        return;
    };
    if ifa.is_tentative() {
        if is_dad {
            // Another node is detecting duplicates of it too
            dad_failure(&ifa);
        }
        return;
    }

    let rflag = if devconf::forwarding(dev) {
        NA_FLAG_ROUTER
    } else {
        0
    };
    if is_dad {
        // Defend our non-tentative address with an unsolicited NA to ff02::1.
        let dst = Ipv6Addr::ALL_NODES_LINK_LOCAL;
        ndisc_send_na(net, dev, dst, mc_map(dst), target, rflag | NA_FLAG_OVERRIDE);
    } else if let Some(ll) = lladdr {
        ndisc_send_na(
            net,
            dev,
            saddr,
            ll,
            target,
            rflag | NA_FLAG_SOLICITED | NA_FLAG_OVERRIDE,
        );
    } else {
        // Unicast NS without SLLAO (RFC 4861 7.2.4): reply via normal neighbour
        // output so the solicitor's MAC is resolved if not yet cached.
        ndisc_send_na_routed(
            net,
            dev,
            saddr,
            target,
            rflag | NA_FLAG_SOLICITED | NA_FLAG_OVERRIDE,
        );
    }
}

fn recv_na(dev: &Arc<NetDevice>, daddr: Ipv6Addr, raw: &[u8]) {
    if raw.len() < 24 {
        return;
    }
    let flags = raw[4];
    let is_router = flags & NA_FLAG_ROUTER != 0;
    let is_solicited = flags & NA_FLAG_SOLICITED != 0;
    let is_override = flags & NA_FLAG_OVERRIDE != 0;
    // RFC 4861 7.1.2: Solicited NA must not have a multicast destination.
    if daddr.is_multicast() && is_solicited {
        return;
    }
    let mut tbytes = [0u8; 16];
    tbytes.copy_from_slice(&raw[8..24]);
    let target = Ipv6Addr::from_bytes(tbytes);
    if target.is_multicast() {
        return;
    }
    let Some(opts) = parse_nd_opts(&raw[24..]) else {
        return;
    };
    let tllao = opts.tllao.map(|o| o.mac);

    // If we hold this address in tentative state, receiving an NA means DAD failed.
    if let Some(ifa) = dev.in6_dev().find_addr(target)
        && ifa.is_tentative()
    {
        dad_failure(&ifa);
        return;
    }

    if !is_solicited && dev.in6_dev().cnf.get(ci::DROP_UNSOLICITED_NA) != 0 {
        return;
    }

    let mut uflags = upd::OVERRIDE_ISROUTER;
    if is_override {
        uflags |= upd::OVERRIDE;
    }
    if is_router {
        uflags |= upd::ISROUTER;
    }
    let new_state = if is_solicited {
        nud::REACHABLE
    } else {
        nud::STALE
    };

    let key = neigh::key6(target);
    let n = if let Some(existing) = nd_tbl().lookup(dev, &key) {
        Some(existing)
    } else if dev.in6_dev().cnf.get(ci::ACCEPT_UNTRACKED_NA) > 0 && tllao.is_some() {
        nd_tbl().create(dev, &key, false).ok()
    } else {
        None
    };
    if let Some(n) = n {
        let _ = nd_tbl().update(&n, tllao, new_state, uflags, 0);
    }
}

fn recv_ra(dev: &Arc<NetDevice>, saddr: Ipv6Addr, raw: &[u8]) {
    if raw.len() < 16 || !saddr.is_link_local() || !devconf::accept_ra(dev) {
        return;
    }
    let Some(opts) = parse_nd_opts(&raw[16..]) else {
        return;
    };

    let cur_hop_limit = raw[4];
    let rt_lifetime = u16::from_be_bytes([raw[6], raw[7]]);
    dev.in6_dev().set_if_flag(if_flags::RA_RCVD);

    if cur_hop_limit != 0
        && i32::from(cur_hop_limit) >= dev.in6_dev().cnf.get(ci::ACCEPT_RA_MIN_HOP_LIMIT)
    {
        dev.in6_dev()
            .cnf
            .set(ci::HOPLIMIT, i32::from(cur_hop_limit));
    }
    if let Some(mtu) = opts.mtu
        && dev.in6_dev().cnf.get(ci::ACCEPT_RA_MTU) != 0
        && mtu >= IPV6_MIN_MTU
        && mtu <= dev.mtu()
    {
        dev.in6_dev().cnf.set(ci::MTU6, mtu as i32);
    }
    if let Some(ll) = opts.sllao
        && let Ok(n) = nd_tbl().create(dev, &neigh::key6(saddr), false)
    {
        let _ = nd_tbl().update(
            &n,
            Some(ll.mac),
            nud::STALE,
            upd::WEAK_OVERRIDE | upd::OVERRIDE | upd::OVERRIDE_ISROUTER | upd::ISROUTER,
            0,
        );
    }

    // Defer RTNL route + SLAAC address mutations to SYSTEM_WQ (never take RTNL in softnet).
    let Some(net_arc) = dev.net() else {
        return;
    };
    let dev_weak = Arc::downgrade(dev);
    let net_weak = Arc::downgrade(&net_arc);
    let prefixes = opts.prefixes;
    let work = try_arc(IrqSpinlock::new(Work::new(move || {
        apply_ra_rtnl(&net_weak, &dev_weak, saddr, rt_lifetime, &prefixes);
    })));
    if let Ok(w) = work {
        SYSTEM_WQ.queue_work(w);
    }
}

fn apply_ra_rtnl(
    net_weak: &Weak<NetNamespace>,
    dev_weak: &Weak<NetDevice>,
    router: Ipv6Addr,
    rt_lifetime: u16,
    prefixes: &[Pio],
) {
    let (Some(net), Some(dev)) = (net_weak.upgrade(), dev_weak.upgrade()) else {
        return;
    };
    let rtnl = crate::net::rtnl::lock();
    if !dev.is_up() || dev.is_gone() || !devconf::accept_ra(&dev) {
        return;
    }
    let now = crate::time::monotonic_ns() / 1_000_000;

    // Default router entry (::/0 via router).
    if dev.in6_dev().cnf.get(ci::ACCEPT_RA_DEFRTR) != 0 {
        let metric = dev.in6_dev().cnf.get(ci::RA_DEFRTR_METRIC).max(1) as u32;
        if rt_lifetime > 0 {
            let cfg = Fib6Config {
                table: RT_TABLE_MAIN,
                dst: Ipv6Addr::UNSPECIFIED,
                dst_len: 0,
                gateway: Some(router),
                dev: Some(Arc::clone(&dev)),
                metric,
                rtype: RouteType::Unicast,
                proto: RTPROT_RA,
                flags: rtf::UP | rtf::GATEWAY | rtf::DEFAULT | rtf::ADDRCONF | rtf::EXPIRES,
                expires_ms: now.saturating_add(u64::from(rt_lifetime) * 1000),
                ..Fib6Config::default()
            };
            let _ = net.fib6.insert(&rtnl, cfg, NLM_F_CREATE | NLM_F_REPLACE);
        } else {
            let _ = net.fib6.delete(
                &rtnl,
                Fib6Config {
                    table: RT_TABLE_MAIN,
                    dst: Ipv6Addr::UNSPECIFIED,
                    dst_len: 0,
                    gateway: Some(router),
                    dev: Some(Arc::clone(&dev)),
                    metric: 0,
                    proto: RTPROT_RA,
                    ..Fib6Config::default()
                },
            );
        }
    }

    // Prefix Information Options: on-link routes and SLAAC addresses.
    if dev.in6_dev().cnf.get(ci::ACCEPT_RA_PINFO) == 0 {
        return;
    }
    for pio in prefixes {
        if pio.prefix.is_link_local() || pio.prefix.is_multicast() || pio.prefix_len > 128 {
            continue;
        }
        if pio.prefered_lft > pio.valid_lft {
            continue;
        }
        if pio.onlink && pio.prefix_len > 0 {
            if pio.valid_lft > 0 {
                let expires_ms = if pio.valid_lft == u32::MAX {
                    0
                } else {
                    now.saturating_add(u64::from(pio.valid_lft) * 1000)
                };
                let cfg = Fib6Config {
                    table: RT_TABLE_MAIN,
                    dst: pio.prefix.prefix(pio.prefix_len),
                    dst_len: pio.prefix_len,
                    dev: Some(Arc::clone(&dev)),
                    metric: IP6_RT_PRIO_ADDRCONF,
                    rtype: RouteType::Unicast,
                    proto: RTPROT_RA,
                    flags: rtf::UP | rtf::ADDRCONF,
                    expires_ms,
                    ..Fib6Config::default()
                };
                let _ = net.fib6.insert(&rtnl, cfg, NLM_F_CREATE | NLM_F_REPLACE);
            } else {
                let _ = net.fib6.delete(
                    &rtnl,
                    Fib6Config {
                        table: RT_TABLE_MAIN,
                        dst: pio.prefix.prefix(pio.prefix_len),
                        dst_len: pio.prefix_len,
                        dev: Some(Arc::clone(&dev)),
                        metric: 0,
                        proto: RTPROT_RA,
                        ..Fib6Config::default()
                    },
                );
            }
        }
        if pio.autoconf && pio.prefix_len == 64 && devconf::autoconf(&dev) && pio.valid_lft > 0 {
            let mac = dev.mac();
            if mac != [0; 6] {
                let addr = Ipv6Addr::slaac_from_prefix(pio.prefix, mac);
                if let Some(existing) = dev.in6_dev().find_addr(addr) {
                    existing.set_lifetime(pio.prefered_lft, pio.valid_lft);
                } else {
                    let ifa = Inet6Ifaddr::new(addr, 64);
                    ifa.set_proto(IFAPROT_KERNEL_RA);
                    ifa.set_lifetime(pio.prefered_lft, pio.valid_lft);
                    if let Ok(added) = inet6_insert_ifa(&rtnl, &net, &dev, ifa) {
                        start_dad(&net, &dev, &added);
                    }
                }
            }
        }
    }
}

fn recv_redirect(dev: &Arc<NetDevice>, saddr: Ipv6Addr, raw: &[u8]) {
    if raw.len() < 40 || !saddr.is_link_local() || dev.in6_dev().cnf.get(ci::ACCEPT_REDIRECTS) == 0
    {
        return;
    }
    let mut target_bytes = [0u8; 16];
    target_bytes.copy_from_slice(&raw[8..24]);
    let target = Ipv6Addr::from_bytes(target_bytes);
    let Some(opts) = parse_nd_opts(&raw[40..]) else {
        return;
    };
    if let Some(ll) = opts.tllao
        && let Ok(n) = nd_tbl().create(dev, &neigh::key6(target), false)
    {
        let _ = nd_tbl().update(
            &n,
            Some(ll.mac),
            nud::STALE,
            upd::WEAK_OVERRIDE | upd::OVERRIDE,
            0,
        );
    }
}

/// Start Router Solicitations on `dev` after link-local DAD completes
/// (RFC 4861 section 6.3.7; Linux `addrconf_dad_completed` -> `addrconf_rs_timer`).
fn start_rs(net: &NetNamespace, dev: &Arc<NetDevice>) {
    if dev.admin_flags() & dev_flags::IFF_LOOPBACK != 0 || !dev.is_up() || !devconf::accept_ra(dev)
    {
        return;
    }
    let idev = dev.in6_dev();
    if idev.if_flags() & if_flags::RA_RCVD != 0 {
        return;
    }
    let cfg_solicits = idev.cnf.get(ci::RTR_SOLICITS);
    // Linux default RTR_SOLICITS = -1 uses RFC 4861 MAX_RTR_SOLICITATIONS (3).
    let max_probes = if cfg_solicits < 0 {
        3u32
    } else {
        cfg_solicits as u32
    };
    if max_probes == 0 {
        return;
    }
    ndisc_send_rs(net, dev);
    if max_probes > 1 {
        schedule_rs_retry(Arc::downgrade(dev), max_probes - 1);
    }
}

fn schedule_rs_retry(dev_weak: alloc::sync::Weak<NetDevice>, remaining: u32) {
    if remaining == 0 {
        return;
    }
    let Some(dev) = dev_weak.upgrade() else {
        return;
    };
    let interval_ms = dev
        .in6_dev()
        .cnf
        .get(ci::RTR_SOLICIT_INTERVAL)
        .clamp(1000, 60_000) as u64;
    let dw = dev_weak.clone();
    if let Ok(w) = try_arc(IrqSpinlock::new(DelayedWork::new(move || {
        let Some(d) = dw.upgrade() else {
            return;
        };
        if !d.is_up() || !devconf::accept_ra(&d) || d.in6_dev().if_flags() & if_flags::RA_RCVD != 0
        {
            return;
        }
        if let Some(n) = d.net() {
            ndisc_send_rs(&n, &d);
            if remaining > 1 {
                schedule_rs_retry(Arc::downgrade(&d), remaining - 1);
            }
        }
    }))) {
        SYSTEM_WQ.queue_delayed_work(w, crate::task::sched::ms_to_ticks(interval_ms));
    }
}

fn dad_completed(net: &NetNamespace, dev: &Arc<NetDevice>, ifa: &Inet6Ifaddr) {
    if ifa.addr.is_link_local() {
        start_rs(net, dev);
    }
}

/// Start Duplicate Address Detection (RFC 4862 section 5.4) on `ifa`.
/// Immediately promotes the address if loopback, `IFF_NOARP`, `IFA_F_NODAD`,
/// `dad_transmits == 0`, or `accept_dad <= 0`. Otherwise marks `IFA_F_TENTATIVE`,
/// transmits a DAD NS to the solicited-node multicast group, and schedules a
/// `DelayedWork` to clear `IFA_F_TENTATIVE` after `retrans_timer` if no
/// conflict arrived.
pub fn start_dad(net: &NetNamespace, dev: &Arc<NetDevice>, ifa: &Arc<Inet6Ifaddr>) {
    let skip_dad = (dev.admin_flags() & (dev_flags::IFF_LOOPBACK | dev_flags::IFF_NOARP) != 0)
        || (ifa.flags() & IFA_F_NODAD != 0)
        || dev.in6_dev().cnf.get(ci::DAD_TRANSMITS) <= 0
        || dev.in6_dev().cnf.get(ci::ACCEPT_DAD) <= 0;

    if skip_dad {
        ifa.clear_flag(IFA_F_TENTATIVE);
        dad_completed(net, dev, ifa);
        return;
    }

    ifa.set_flag(IFA_F_TENTATIVE);
    let sol = ifa.addr.solicited_node_multicast();
    ndisc_send_ns(net, dev, ifa.addr, sol, Ipv6Addr::UNSPECIFIED, mc_map(sol));

    let retrans_ms = dev
        .in6_dev()
        .nd_parms
        .get(crate::net::core::neigh::var::RETRANS_TIME)
        .clamp(50, 5000) as u64;
    let ifa_weak = Arc::downgrade(ifa);
    let dev_weak = Arc::downgrade(dev);
    let work = try_arc(IrqSpinlock::new(DelayedWork::new(move || {
        let Some(ifa) = ifa_weak.upgrade() else {
            return;
        };
        if ifa.is_dadfailed() {
            return;
        }
        ifa.clear_flag(IFA_F_TENTATIVE);
        if let Some(d) = dev_weak.upgrade()
            && let Some(n) = d.net()
        {
            n.dev6_addr_genid.fetch_add(1, Relaxed);
            dad_completed(&n, &d, &ifa);
        }
    })));
    if let Ok(w) = work {
        SYSTEM_WQ.queue_delayed_work(w, crate::task::sched::ms_to_ticks(retrans_ms));
    } else {
        ifa.clear_flag(IFA_F_TENTATIVE);
        dad_completed(net, dev, ifa);
    }
}
