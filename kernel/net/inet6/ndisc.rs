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
use crate::net::core::csum::{csum, finish};
use crate::net::core::device::{NetDevice, flags as dev_flags};
use crate::net::core::neigh::{
    self, HASH_RND, Key, Lladdr, NeighOps, NeighTable, Neighbour, nud, upd,
};
use crate::net::core::rtnl::RtnlGuard;
use crate::net::core::skb::{Ip6Meta, SkBuff};
use crate::net::ethernet::{ETH_ALEN, EtherType, eth_header};
use crate::net::inet6::devconf::{self, ci};
use crate::net::inet6::fib::{Fib6Config, IP6_RT_PRIO_ADDRCONF, rtf};
use crate::net::inet6::icmpv6::{Icmp6Hdr, ty as icmp6_ty};
use crate::net::inet6::ifaddr::{
    IFA_F_NODAD, Inet6Ifaddr, if_flags, inet6_insert_ifa, ipv6_chk_addr, ipv6_dev_get_saddr,
};
use crate::net::inet6::ipv6::{
    self, IPV6_HLEN, IPV6_MIN_MTU, Ipv6Addr, Ipv6Hdr, NEXTHDR_ICMP, mc_map, pseudo_header_checksum,
};
use crate::net::mib::*;
use crate::net::uapi::{NLM_F_CREATE, RT_TABLE_MAIN, RTPROT_KERNEL, RouteType};
use crate::sync::IrqSpinlock;
use crate::task::workqueue::{DelayedWork, SYSTEM_WQ, Work};
use crate::util::error::KernelError;
use crate::util::hash::hash32_ptr;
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

/// Linux ndisc_hashfn: each word of the address times its random word,
/// the first mixed with the device's address (hash32_ptr)
fn ndisc_hash(key: &Key, dev: &NetDevice, rnd: &[u32; HASH_RND]) -> u32 {
    let (words, _) = key.as_chunks::<4>();
    let mut h = 0u32;
    for (i, (chunk, r)) in words.iter().zip(rnd).enumerate() {
        let mut w = u32::from_ne_bytes(*chunk);
        if i == 0 {
            w ^= hash32_ptr(core::ptr::from_ref(dev));
        }
        h = h.wrapping_add(w.wrapping_mul(*r));
    }
    h
}

fn ndisc_solicit(n: &Neighbour, dst_mac: Option<Lladdr>, hint: Option<Key>) {
    let target = n.key6();
    let Some(net) = n.dev.net() else {
        return;
    };
    // The source of the packet that waits, if it is an address of the
    // device in use; else the device's link-local address; with
    // neither nothing is sent: a solicitation from the unspecified
    // address is a duplicate address probe (Linux ndisc_solicit,
    // ndisc_send_ns)
    let Some(saddr) = hint
        .map(Ipv6Addr::from_bytes)
        .filter(|a| ipv6_chk_addr(&net, *a, Some(&n.dev), true))
        .or_else(|| n.dev.in6_dev().lladdr())
    else {
        return;
    };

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

/// Send a Neighbor Advertisement for our address `target` (RFC 4861
/// section 4.4; Linux ndisc_send_na): from that address, with the
/// `NA_FLAG_*` of `flags`, and with the device's link-layer address
/// if `inc_opt`. It goes out as any packet does (`output`): to a
/// group at once, to a neighbour once its address is known.
fn ndisc_send_na(
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    daddr: Ipv6Addr,
    target: Ipv6Addr,
    flags: u8,
    inc_opt: bool,
) {
    let mut msg = [0u8; 32];
    msg[0] = icmp6_ty::NEIGHBOR_ADVERTISEMENT;
    msg[4] = flags;
    msg[8..24].copy_from_slice(&target.octets());
    let len = if inc_opt {
        msg[24] = ND_OPT_TARGET_LL_ADDR;
        msg[25] = 1;
        msg[26..32].copy_from_slice(&dev.mac());
        32
    } else {
        24
    };
    let msg = &msg[..len];

    let total = IPV6_HLEN + len;
    let Some(mut skb) = SkBuff::alloc_tx(total, Gfp::ATOMIC) else {
        return;
    };
    let Some(buf) = skb.put(total) else {
        return;
    };
    let hdr = Ipv6Hdr::build(target, daddr, len as u16, NEXTHDR_ICMP, 255, 0, 0);
    buf[..IPV6_HLEN].copy_from_slice(crate::util::pod::IntoBytes::as_bytes(&hdr));
    buf[IPV6_HLEN..].copy_from_slice(msg);

    let init = pseudo_header_checksum(target, daddr, NEXTHDR_ICMP, len as u32);
    let ck = finish(init, csum(&buf[IPV6_HLEN..]));
    buf[IPV6_HLEN + 2..IPV6_HLEN + 4].copy_from_slice(&ck.to_be_bytes());

    // Its source, for the solicitation that asks where `daddr` is
    // while this waits (Linux ndisc_solicit reads the queued packet)
    skb.set_v6(Ip6Meta {
        saddr: target,
        daddr,
        hop_limit: 255,
        tclass: 0,
    });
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
                    && crate::util::kmem::try_reserve(&mut out.prefixes, 1).is_ok() =>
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
        icmp6_ty::NEIGHBOR_ADVERTISEMENT => recv_na(dev, saddr, daddr, &raw),
        icmp6_ty::ROUTER_ADVERTISEMENT => recv_ra(dev, saddr, &raw),
        icmp6_ty::REDIRECT => recv_redirect(dev, saddr, &raw),
        _ => {}
    }
}

/// Another node has the tentative address `ifa`: it stays tentative,
/// not to be used, and says why (Linux addrconf_dad_failure,
/// addrconf_dad_stop for a permanent address), if its detection still
/// runs
fn dad_failure(ifa: &Inet6Ifaddr) {
    ifa.dad_fail();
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
        // Defend the address before all nodes
        let all = Ipv6Addr::ALL_NODES_LINK_LOCAL;
        ndisc_send_na(net, dev, all, target, rflag | NA_FLAG_OVERRIDE, true);
        return;
    }
    // The sender becomes a neighbour if it says where it is or asked
    // us alone; one that is none gets no answer
    let inc = daddr.is_multicast();
    let key = neigh::key6(saddr);
    let known = nd_tbl().lookup(dev, &key);
    let n = match known {
        None if !inc || lladdr.is_some() => nd_tbl().create(dev, &key, false).ok(),
        n => n,
    };
    let Some(n) = n else {
        return;
    };
    let _ = nd_tbl().update(
        &n,
        lladdr,
        nud::STALE,
        upd::WEAK_OVERRIDE | upd::OVERRIDE,
        0,
    );
    // Who asked a group cannot know better, nor where we are
    let over = if inc { NA_FLAG_OVERRIDE } else { 0 };
    let flags = rflag | NA_FLAG_SOLICITED | over;
    ndisc_send_na(net, dev, saddr, target, flags, inc);
}

/// May an advertisement from `saddr` make an entry for a neighbour
/// this device does not track (Linux accept_untracked_na)? Mode 1:
/// yes; mode 2: if `saddr` is in the prefix of an address of the
/// device.
fn accept_untracked_na(dev: &NetDevice, saddr: Ipv6Addr) -> bool {
    match dev.in6_dev().cnf.get(ci::ACCEPT_UNTRACKED_NA) {
        1 => true,
        2 => dev.in6_dev().chk_prefix(saddr),
        _ => false,
    }
}

/// The entry an advertisement for `target` updates and the state it
/// gives it (Linux ndisc_recv_na, RFC 9131). A tracked neighbour
/// becomes REACHABLE if the advertisement was solicited, else STALE.
/// One that is not tracked, or has failed, is only taken up by a
/// router, from an advertisement with a link-layer address that
/// accept_untracked_na lets in, and as STALE.
fn na_neigh(
    dev: &Arc<NetDevice>,
    saddr: Ipv6Addr,
    target: Ipv6Addr,
    solicited: bool,
    lladdr: bool,
) -> Option<(Arc<Neighbour>, u8)> {
    let key = neigh::key6(target);
    let found = nd_tbl().lookup(dev, &key);
    if let Some(n) = found.as_ref()
        && n.state() & nud::FAILED == 0
    {
        let state = if solicited {
            nud::REACHABLE
        } else {
            nud::STALE
        };
        return Some((Arc::clone(n), state));
    }
    if !lladdr || !devconf::forwarding(dev) || !accept_untracked_na(dev, saddr) {
        return None;
    }
    let n = match found {
        Some(n) => n,
        None => nd_tbl().create(dev, &key, false).ok()?,
    };
    Some((n, nud::STALE))
}

/// Linux ndisc_recv_na
fn recv_na(dev: &Arc<NetDevice>, saddr: Ipv6Addr, daddr: Ipv6Addr, raw: &[u8]) {
    if raw.len() < 24 {
        return;
    }
    let flags = raw[4];
    let is_solicited = flags & NA_FLAG_SOLICITED != 0;
    let mut tbytes = [0u8; 16];
    tbytes.copy_from_slice(&raw[8..24]);
    let target = Ipv6Addr::from_bytes(tbytes);
    // RFC 4861 7.1.2: no multicast target, no solicited advertisement
    // to a multicast destination
    if target.is_multicast() || (daddr.is_multicast() && is_solicited) {
        return;
    }
    // Before all else: it is how a link with a proxy keeps forged ones out
    if !is_solicited && dev.in6_dev().cnf.get(ci::DROP_UNSOLICITED_NA) != 0 {
        return;
    }
    let Some(opts) = parse_nd_opts(&raw[24..]) else {
        return;
    };
    let tllao = match opts.tllao {
        Some(o) => match o.addr() {
            Some(mac) => Some(mac),
            None => return,
        },
        None => None,
    };

    // Our own address: under duplicate address detection it has
    // failed; otherwise the advertisement is another node's mistake,
    // and nothing is learned from it
    if let Some(ifa) = dev.in6_dev().find_addr(target) {
        if ifa.is_tentative() {
            dad_failure(&ifa);
        }
        return;
    }

    let Some((n, state)) = na_neigh(dev, saddr, target, is_solicited, tllao.is_some()) else {
        return;
    };
    let mut uflags = upd::WEAK_OVERRIDE | upd::OVERRIDE_ISROUTER;
    if flags & NA_FLAG_OVERRIDE != 0 {
        uflags |= upd::OVERRIDE;
    }
    if flags & NA_FLAG_ROUTER != 0 {
        uflags |= upd::ISROUTER;
    }
    let _ = nd_tbl().update(&n, tllao, state, uflags, 0);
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
    // A source link-layer address option of another length than the
    // device's addresses ends the work after the default router: no
    // neighbour, prefix or MTU is taken from the message (Linux
    // ndisc_router_discovery: ndisc_opt_addr_data, "goto out")
    let lladdr = opts.sllao.map(LlOpt::addr);
    let cut = lladdr == Some(None);
    if let Some(mtu) = opts.mtu
        && !cut
        && dev.in6_dev().cnf.get(ci::ACCEPT_RA_MTU) != 0
        && mtu >= IPV6_MIN_MTU
        && mtu <= dev.mtu()
    {
        dev.in6_dev().cnf.set(ci::MTU6, mtu as i32);
    }
    if let Some(Some(mac)) = lladdr
        && let Ok(n) = nd_tbl().create(dev, &neigh::key6(saddr), false)
    {
        let _ = nd_tbl().update(
            &n,
            Some(mac),
            nud::STALE,
            upd::WEAK_OVERRIDE | upd::OVERRIDE | upd::OVERRIDE_ISROUTER | upd::ISROUTER,
            0,
        );
    }

    // Routes and addresses change under RTNL, which softnet never
    // takes: a worker applies what the device's queue holds
    let ra = Ra {
        router: saddr,
        rt_lifetime,
        prefixes: if cut { Vec::new() } else { opts.prefixes },
    };
    let idev = dev.in6_dev();
    let Some(work) = idev.ra_work.get() else {
        return;
    };
    if idev.ra_queue.lock().push(ra) {
        SYSTEM_WQ.queue_work(Arc::clone(work));
    }
}

/// Make the work that applies `dev`'s router advertisements (its
/// registration, a task under RTNL): softnet, which may not wait for
/// memory, only queues it (Linux applies an advertisement in the
/// softirq, under no RTNL)
pub fn ra_init(dev: &Arc<NetDevice>) {
    let weak = Arc::downgrade(dev);
    dev.in6_dev().ra_work.call_once(|| {
        crate::util::kalloc::arc_nofail(IrqSpinlock::new(Work::new(move || ra_work(&weak))))
    });
}

/// What a router advertisement says of routes and prefixes
struct Ra {
    router: Ipv6Addr,
    rt_lifetime: u16,
    prefixes: Vec<Pio>,
}

/// The most advertisements a device holds unapplied
const RA_PENDING_MAX: usize = 16;

/// The router advertisements a device has received and not yet
/// applied (`Inet6Dev.ra_queue`): a ring of slots in the device, so
/// taking one in under the lock allocates nothing. The device's one
/// worker applies them in order; a link that sends them faster than
/// that loses the rest.
pub struct RaQueue {
    slots: [Option<Ra>; RA_PENDING_MAX],
    /// The slot of the oldest
    head: usize,
    len: usize,
}

impl RaQueue {
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; RA_PENDING_MAX],
            head: 0,
            len: 0,
        }
    }

    /// Take `ra` in; false if there is no room for it
    fn push(&mut self, ra: Ra) -> bool {
        if self.len == RA_PENDING_MAX {
            return false;
        }
        self.slots[(self.head + self.len) % RA_PENDING_MAX] = Some(ra);
        self.len += 1;
        true
    }

    /// The oldest one pending
    fn pop(&mut self) -> Option<Ra> {
        let ra = self.slots[self.head].take()?;
        self.head = (self.head + 1) % RA_PENDING_MAX;
        self.len -= 1;
        Some(ra)
    }

    /// Forget what is pending (the device leaves its namespace)
    pub(crate) fn clear(&mut self) {
        while self.pop().is_some() {}
    }
}

/// Apply the advertisements `dev` holds, until it holds none; in the
/// namespace it is in by then
fn ra_work(dev: &Weak<NetDevice>) {
    let Some(dev) = dev.upgrade() else {
        return;
    };
    loop {
        let Some(ra) = dev.in6_dev().ra_queue.lock().pop() else {
            return;
        };
        let rtnl = crate::net::core::rtnl::lock();
        if let Some(net) = dev.net() {
            apply_ra(&rtnl, &net, &dev, &ra);
        }
    }
}

/// May an advertised prefix give `dev` one more address (Linux
/// addrconf_prefix_rcv_add_addr: fewer than max_addresses, 0 for no
/// limit)?
fn slaac_room(dev: &NetDevice) -> bool {
    let max = dev.in6_dev().cnf.get(ci::MAX_ADDRESSES);
    let g = crate::sync::rcu::read_lock();
    max == 0 || dev.in6_dev().addrs_rcu(&g).count() < max.max(0) as usize
}

/// The routes and addresses of one router advertisement (Linux
/// ndisc_router_discovery, addrconf_prefix_rcv)
fn apply_ra(rtnl: &RtnlGuard, net: &Arc<NetNamespace>, dev: &Arc<NetDevice>, ra: &Ra) {
    if !dev.is_up() || dev.is_gone() || !devconf::accept_ra(dev) {
        return;
    }
    let (router, rt_lifetime) = (ra.router, ra.rt_lifetime);
    let now = crate::time::monotonic_ms();

    if dev.in6_dev().cnf.get(ci::ACCEPT_RA_DEFRTR) != 0 {
        let cfg = Fib6Config {
            table: RT_TABLE_MAIN,
            gateway: Some(router),
            dev: Some(Arc::clone(dev)),
            metric: dev.in6_dev().cnf.get(ci::RA_DEFRTR_METRIC).max(1) as u32,
            rtype: RouteType::Unicast,
            proto: RTPROT_RA,
            flags: rtf::UP | rtf::GATEWAY | rtf::DEFAULT | rtf::ADDRCONF,
            expires_ms: now.saturating_add(u64::from(rt_lifetime) * 1000),
            ..Fib6Config::default()
        };
        ra_route_set(rtnl, net, cfg, rt_lifetime != 0);
    }
    if dev.in6_dev().cnf.get(ci::ACCEPT_RA_PINFO) != 0 {
        for pio in &ra.prefixes {
            apply_pio(rtnl, net, dev, pio, now);
        }
    }
}

/// One prefix of an advertisement: its on-link route, and the device's
/// address in it (Linux addrconf_prefix_rcv)
fn apply_pio(rtnl: &RtnlGuard, net: &Arc<NetNamespace>, dev: &Arc<NetDevice>, pio: &Pio, now: u64) {
    if pio.prefix.is_link_local()
        || pio.prefix.is_multicast()
        || pio.prefix_len > 128
        || pio.prefered_lft > pio.valid_lft
    {
        return;
    }
    if pio.onlink && pio.prefix_len > 0 {
        let cfg = Fib6Config {
            table: RT_TABLE_MAIN,
            dst: pio.prefix.prefix(pio.prefix_len),
            dst_len: pio.prefix_len,
            dev: Some(Arc::clone(dev)),
            metric: IP6_RT_PRIO_ADDRCONF,
            rtype: RouteType::Unicast,
            proto: RTPROT_KERNEL,
            flags: rtf::UP | rtf::ADDRCONF | rtf::PREFIX_RT,
            expires_ms: match pio.valid_lft {
                u32::MAX => 0,
                lft => now.saturating_add(u64::from(lft) * 1000),
            },
            ..Fib6Config::default()
        };
        ra_route_set(rtnl, net, cfg, pio.valid_lft != 0);
    }
    let mac = dev.mac();
    if !pio.autoconf || pio.prefix_len != 64 || !devconf::autoconf(dev) || mac == [0; 6] {
        return;
    }
    let addr = Ipv6Addr::slaac_from_prefix(pio.prefix, mac);
    if let Some(existing) = dev.in6_dev().find_addr(addr) {
        // Also for a lifetime of 0: it shortens the address's to two
        // hours at most (Linux addrconf_prefix_rcv_add_addr)
        if existing.ra_lifetime(pio.prefered_lft, pio.valid_lft) && !existing.is_tentative() {
            crate::net::inet6::rtnetlink::notify_addr6(
                net,
                dev,
                &existing,
                crate::net::netlink::rtnetlink::RTM_NEWADDR,
                crate::net::netlink::NlInfo::default(),
            );
        }
        return;
    }
    // "Do not allow to create too much of autoconfigured addresses;
    // this would be too easy way to crash kernel" (Linux)
    if pio.valid_lft == 0 || !slaac_room(dev) {
        return;
    }
    let ifa = Inet6Ifaddr::autoconf(addr, 64, pio.prefered_lft, pio.valid_lft);
    if let Ok(added) = inet6_insert_ifa(rtnl, net, dev, ifa) {
        start_dad(net, dev, &added);
    }
}

/// Leave the route a router advertisement speaks of as it says: the
/// one this device has for `cfg`'s prefix and gateway is deleted unless
/// `keep`, else its expiry becomes `cfg`'s; with none, `cfg` is added
/// if `keep`. Another device's or router's route is not touched (Linux
/// ndisc_router_discovery with rt6_get_dflt_router, addrconf_prefix_rcv
/// with addrconf_get_prefix_route).
fn ra_route_set(rtnl: &RtnlGuard, net: &NetNamespace, cfg: Fib6Config, keep: bool) {
    match net.fib6.ra_route(&cfg) {
        Some(e) if keep => e.set_expires(rtnl, cfg.expires_ms),
        Some(e) => net.fib6.del_route(rtnl, &e),
        None if keep => {
            let _ = net.fib6.insert(rtnl, cfg, NLM_F_CREATE);
        }
        None => {}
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
    // Linux rt6_do_redirect: a target link-layer address option of
    // another length than the device's addresses drops the message
    let Some(Some(mac)) = opts.tllao.map(LlOpt::addr) else {
        return;
    };
    if let Ok(n) = nd_tbl().create(dev, &neigh::key6(target), false) {
        let _ = nd_tbl().update(
            &n,
            Some(mac),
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
    let work = DelayedWork::try_new(move || {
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
    });
    if let Ok(w) = work.and_then(|w| try_arc(IrqSpinlock::new(w))) {
        SYSTEM_WQ.queue_delayed_work(w, crate::task::sched::ms_to_ticks(interval_ms));
    }
}

fn dad_completed(net: &NetNamespace, dev: &Arc<NetDevice>, ifa: &Inet6Ifaddr) {
    if ifa.addr.is_link_local() {
        start_rs(net, dev);
    }
}

/// The time of run `run` of duplicate detection on `ifa` is up (Linux
/// addrconf_dad_work with no probe left, under RTNL as there): the
/// address is good only if the device is still up and ready and still
/// has it, and the run is the one under way ([`Inet6Ifaddr::dad_end`]).
/// Going down, which parks or removes the address under RTNL, so ends
/// every run begun before it.
fn dad_timeout(dev: &Arc<NetDevice>, ifa: &Arc<Inet6Ifaddr>, run: u32) {
    let Some(net) = dev.net() else {
        return;
    };
    let rtnl = crate::net::core::rtnl::lock();
    let idev = dev.in6_dev();
    let ready = dev.is_up() && idev.if_flags() & if_flags::READY != 0;
    let listed = idev
        .find_addr(ifa.addr)
        .is_some_and(|a| Arc::ptr_eq(&a, ifa));
    let good = ready && listed && ifa.dad_end(run);
    drop(rtnl);
    if good {
        net.dev6_addr_genid.fetch_add(1, Relaxed);
        dad_completed(&net, dev, ifa);
    }
}

/// Start Duplicate Address Detection (RFC 4862 section 5.4) on `ifa`.
/// Immediately promotes the address if loopback, `IFF_NOARP`, `IFA_F_NODAD`,
/// `dad_transmits == 0`, or `accept_dad <= 0`. Otherwise begins a run
/// ([`Inet6Ifaddr::dad_begin`]: `IFA_F_TENTATIVE`), transmits a DAD NS to the
/// solicited-node multicast group, and schedules a `DelayedWork` that ends
/// the run after `retrans_timer` ([`dad_timeout`]) if nothing ended it before.
pub fn start_dad(net: &NetNamespace, dev: &Arc<NetDevice>, ifa: &Arc<Inet6Ifaddr>) {
    let skip_dad = (dev.admin_flags() & (dev_flags::IFF_LOOPBACK | dev_flags::IFF_NOARP) != 0)
        || (ifa.flags() & IFA_F_NODAD != 0)
        || dev.in6_dev().cnf.get(ci::DAD_TRANSMITS) <= 0
        || dev.in6_dev().cnf.get(ci::ACCEPT_DAD) <= 0;

    if skip_dad {
        ifa.dad_skip();
        dad_completed(net, dev, ifa);
        return;
    }

    let run = ifa.dad_begin();
    let sol = ifa.addr.solicited_node_multicast();
    ndisc_send_ns(net, dev, ifa.addr, sol, Ipv6Addr::UNSPECIFIED, mc_map(sol));

    let retrans_ms = dev
        .in6_dev()
        .nd_parms
        .get(crate::net::core::neigh::var::RETRANS_TIME)
        .clamp(50, 5000) as u64;
    let ifa_weak = Arc::downgrade(ifa);
    let dev_weak = Arc::downgrade(dev);
    let work = DelayedWork::try_new(move || {
        if let (Some(ifa), Some(dev)) = (ifa_weak.upgrade(), dev_weak.upgrade()) {
            dad_timeout(&dev, &ifa, run);
        }
    });
    if let Ok(w) = work.and_then(|w| try_arc(IrqSpinlock::new(w))) {
        SYSTEM_WQ.queue_delayed_work(w, crate::task::sched::ms_to_ticks(retrans_ms));
    } else if ifa.dad_end(run) {
        dad_completed(net, dev, ifa);
    }
}

/// Netdev lifecycle subscriber for the IPv6 Neighbour Discovery table
/// (Linux `ndisc_netdev_event`).
pub fn ndisc_netdev_event(
    _rtnl: &crate::net::core::rtnl::RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    event: crate::net::core::dev::NetdevEvent,
) {
    use crate::net::core::dev::NetdevEvent;
    use crate::net::core::device::flags;
    match event {
        NetdevEvent::ChangeAddr => {
            if let Some(tbl6) = nd_tbl_get() {
                tbl6.changeaddr(dev);
            }
        }
        NetdevEvent::ChangeFlags {
            old_flags,
            new_flags,
        } => {
            if dev.is_up()
                && (old_flags ^ new_flags) & flags::IFF_NOARP != 0
                && let Some(tbl6) = nd_tbl_get()
            {
                tbl6.changeaddr(dev);
            }
        }
        NetdevEvent::ChangeCarrier => {
            if !dev.carrier_ok()
                && net
                    .devconf6_all
                    .get(crate::net::inet6::devconf::ci::NDISC_EVICT_NOCARRIER)
                    != 0
                && dev
                    .in6_dev()
                    .cnf
                    .get(crate::net::inet6::devconf::ci::NDISC_EVICT_NOCARRIER)
                    != 0
                && let Some(tbl6) = nd_tbl_get()
            {
                tbl6.carrier_down(dev);
            }
        }
        // Down and Unregister flush ND entries inside `inet6dev_down` /
        // `inet6dev_destroy` (invoked by `inet6dev_event` and `disable_ipv6`).
        NetdevEvent::Register
        | NetdevEvent::Up
        | NetdevEvent::Down
        | NetdevEvent::Unregister
        | NetdevEvent::ChangeMtu { .. }
        | NetdevEvent::ChangeName
        | NetdevEvent::ChangeFeatures => {}
    }
}

/// Remove device-less proxy NDP entries belonging to `net` on netns exit.
pub fn ndisc_netns_exit(_rtnl: &crate::net::core::rtnl::RtnlGuard, net: &Arc<NetNamespace>) {
    if let Some(tbl6) = nd_tbl_get() {
        tbl6.phash.net_exit(net.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ra(lifetime: u16) -> Ra {
        Ra {
            router: Ipv6Addr::UNSPECIFIED,
            rt_lifetime: lifetime,
            prefixes: Vec::new(),
        }
    }

    #[test]
    fn a_device_holds_a_bounded_number_of_advertisements() {
        let mut q = RaQueue::new();
        let lifetime = |r: Option<Ra>| r.map(|r| usize::from(r.rt_lifetime));
        for n in 0..RA_PENDING_MAX {
            assert!(q.push(ra(n as u16)));
        }
        assert!(!q.push(ra(99)));
        // The worker takes them in order
        for n in 0..3 {
            assert_eq!(lifetime(q.pop()), Some(n));
        }
        // and the slots it emptied are used again, around the end
        for n in 0..3 {
            assert!(q.push(ra(100 + n)));
        }
        assert!(!q.push(ra(99)));
        let rest = (3..RA_PENDING_MAX).chain(100..103);
        for n in rest {
            assert_eq!(lifetime(q.pop()), Some(n));
        }
        assert_eq!(lifetime(q.pop()), None);
        assert!(q.push(ra(7)));
        assert_eq!(lifetime(q.pop()), Some(7));
    }
}
