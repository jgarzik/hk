//! Address Resolution Protocol (Linux net/ipv4/arp.c)
//!
//! ARP is the IPv4 user of the generic neighbour table (`net::core::neigh`) with
//! `ARP_OPS` (solicit = ARP request, output = Ethernet transmit of an IPv4
//! packet, error report = ICMP host unreachable to the sender). This module
//! parses and answers ARP packets and feeds the table.
//!
//! One table serves every namespace (Linux arp_tbl): entries are keyed by
//! device; netlink dumps show the reader's namespace, `/proc/net/arp` the
//! namespace of the `/proc/<pid>/net` it is read through.

use crate::mm::alloc::page_alloc::Gfp;
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::fmt::Write;

use crate::net::NetNamespace;
use crate::net::core::device::{NetDevice, flags};
use crate::net::core::neigh::{
    self, HASH_RND, Key, Lladdr, NeighCb, NeighOps, NeighTable, Neighbour, nud, upd,
};
use crate::net::core::pneigh::PneighEntry;
use crate::net::core::rtnl::RtnlGuard;
use crate::net::core::skb::SkBuff;
use crate::net::ethernet::{self, ETH_ALEN, ETH_BROADCAST, ETH_HLEN, EtherType, PktType};
use crate::net::inet::devconf::{self, ci};
use crate::net::inet::ifaddr::{inet_addr_onlink, inet_confirm_addr, inet_select_addr};
use crate::net::inet::ipv4::{self, Ipv4Addr};
use crate::net::inet::route::{self, OutKey, Rtable};
use crate::net::inet::rt_input::{self, InKey, Input};
use crate::net::mib::LINUX_MIB_ARPFILTER;
use crate::net::uapi::RouteType;
use crate::net::uapi::{RT_SCOPE_HOST, RT_SCOPE_LINK};
use crate::util::hash::hash32_ptr;

pub const ARPHRD_ETHER: u16 = 1;
/// IEEE 802.2 hardware type, treated as Ethernet.
const ARPHRD_IEEE802: u16 = 6;

pub const ARPOP_REQUEST: u16 = 1;
pub const ARPOP_REPLY: u16 = 2;

/// Ethernet/IPv4 ARP header size in bytes.
pub const ARP_HLEN: usize = 28;

/// Ethernet/IPv4 ARP header (big-endian fields).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct ArpHdr {
    pub ar_hrd: [u8; 2],
    pub ar_pro: [u8; 2],
    pub ar_hln: u8,
    pub ar_pln: u8,
    pub ar_op: [u8; 2],
    pub ar_sha: [u8; ETH_ALEN],
    pub ar_sip: [u8; 4],
    pub ar_tha: [u8; ETH_ALEN],
    pub ar_tip: [u8; 4],
}
crate::pod!(ArpHdr {
    ar_hrd,
    ar_pro,
    ar_hln,
    ar_pln,
    ar_op,
    ar_sha,
    ar_sip,
    ar_tha,
    ar_tip
});

impl ArpHdr {
    pub fn hardware_type(&self) -> u16 {
        u16::from_be_bytes(self.ar_hrd)
    }

    pub fn protocol_type(&self) -> u16 {
        u16::from_be_bytes(self.ar_pro)
    }

    pub fn operation(&self) -> u16 {
        u16::from_be_bytes(self.ar_op)
    }

    pub fn sender_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from_be_bytes(self.ar_sip)
    }

    pub fn target_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from_be_bytes(self.ar_tip)
    }
}

/// Linux arp_fwd_proxy: proxy_arp on the receiving device, the route
/// out another one, and (medium_id set) a different medium there;
/// `imi`/`omi` the in and out devices' medium_id
fn fwd_proxy(proxy_arp: bool, same_dev: bool, imi: i32, omi: i32) -> bool {
    if same_dev || !proxy_arp {
        return false;
    }
    match imi {
        0 => true,
        -1 => false,
        _ => omi != imi && omi != -1,
    }
}

/// Linux arp_fwd_pvlan: proxy_arp_pvlan answers back out the same
/// device (RFC 3069), never for the sender itself
fn fwd_pvlan(pvlan: bool, same_dev: bool, sip: Ipv4Addr, tip: Ipv4Addr) -> bool {
    same_dev && sip != tip && pvlan
}

/// A request for `tip` from `sip` received on `dev`, whose input route
/// `rt` passes through us, is answered for it (Linux arp_process's
/// IN_DEV_FORWARD branch: proxy_arp, proxy_arp_pvlan or a proxy entry
/// for `tip`)
fn arp_fwd(
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    rt: &Rtable,
    sip: Ipv4Addr,
    tip: Ipv4Addr,
) -> bool {
    if !devconf::forward(dev) || rt.rtype != RouteType::Unicast {
        return false;
    }
    let same = Arc::ptr_eq(&rt.dev, dev);
    let cnf = &dev.in_dev().cnf;
    let omi = rt.dev.in_dev().cnf.get(ci::MEDIUM_ID);
    fwd_proxy(
        devconf::proxy_arp(net, dev),
        same,
        cnf.get(ci::MEDIUM_ID),
        omi,
    ) || fwd_pvlan(
        devconf::orconf(net, cnf, ci::PROXY_ARP_PVLAN),
        same,
        sip,
        tip,
    ) || (!same && arp_tbl().phash.lookup(net, &neigh::key4(tip), dev))
}

/// The type of `key` on `dev`, and its hardware address if nobody is
/// asked for it (Linux arp_constructor)
fn arp_constructor(dev: &NetDevice, key: &neigh::Key) -> (u8, Option<Lladdr>) {
    let a = Ipv4Addr::from_be_bytes([key[0], key[1], key[2], key[3]]);
    let ty = match dev.net() {
        Some(net) => net.fib.dev_addr_type(Some(dev), a),
        None => RouteType::Unicast,
    };
    let silent = flags::IFF_NOARP | flags::IFF_LOOPBACK;
    let ha = match ty {
        RouteType::Multicast => Some(ipv4::mc_map(a)),
        _ if dev.admin_flags() & silent != 0 => Some(dev.mac()),
        RouteType::Broadcast => Some(dev.broadcast()),
        _ => None,
    };
    (ty as u8, ha)
}

/// What arp_ignore `mode` asks of the address `tip` a request from
/// `sip` is for: None, nothing; else it must be on the device asked
/// (`true`) or any, in `sip`'s subnet unless that is 0, and of no
/// narrower a scope
fn ignore_rule(mode: i32, sip: Ipv4Addr) -> Option<(bool, Ipv4Addr, u8)> {
    match mode {
        1 => Some((true, Ipv4Addr(0), RT_SCOPE_HOST)),
        2 => Some((true, sip, RT_SCOPE_HOST)),
        3 => Some((false, Ipv4Addr(0), RT_SCOPE_LINK)),
        _ => None,
    }
}

/// A request for our address `tip` gets no answer on `dev` (Linux
/// arp_ignore)
fn arp_ignore(net: &NetNamespace, dev: &NetDevice, sip: Ipv4Addr, tip: Ipv4Addr) -> bool {
    let mode = devconf::maxconf(net, &dev.in_dev().cnf, ci::ARP_IGNORE);
    if mode == 8 {
        return true;
    }
    ignore_rule(mode, sip).is_some_and(|(here, dst, scope)| {
        inet_confirm_addr(net, here.then_some(dev), dst, tip, scope).is_none()
    })
}

/// An unsolicited ARP from `sip` may make an entry (Linux arp_accept)
fn arp_accept(net: &NetNamespace, dev: &NetDevice, sip: Ipv4Addr) -> bool {
    match devconf::maxconf(net, &dev.in_dev().cnf, ci::ARP_ACCEPT) {
        1 => true,
        // Only from a subnet of the device
        2 => inet_confirm_addr(net, Some(dev), sip, Ipv4Addr(0), RT_SCOPE_LINK).is_some(),
        _ => false,
    }
}

/// We would send to `sip` from `tip` by another device than `dev`, or
/// not at all: let that one answer (Linux arp_filter)
fn arp_filter(net: &NetNamespace, dev: &Arc<NetDevice>, sip: Ipv4Addr, tip: Ipv4Addr) -> bool {
    let Ok(rt) = route::output_key(net, sip, tip, 0, &OutKey::default()) else {
        return true;
    };
    let other = !Arc::ptr_eq(&rt.dev, dev);
    if other {
        net.mib.net.inc(LINUX_MIB_ARPFILTER);
    }
    other
}

/// The ARP table hooks
pub static ARP_OPS: NeighOps = NeighOps {
    family: 2,
    key_len: 4,
    key: |dev, key| if dev.is_loopback() { [0; 16] } else { *key },
    construct: arp_constructor,
    hash: arp_hash,
    solicit: arp_solicit,
    output: ipv4::ip_finish_output,
    error_report: ipv4::ip_link_failure,
    parms: |dev| &dev.in_dev().arp_parms,
    dev_list: |dev| &dev.neighbours,
    proxy_redo: arp_process,
    proxy_timer: |_| arp_tbl().proxy_process(),
};

/// The ARP table (Linux arp_tbl), made by `arp_init`
static ARP_TBL: spin::Once<NeighTable> = spin::Once::new();

/// The ARP table (after `arp_init`)
pub fn arp_tbl() -> &'static NeighTable {
    ARP_TBL.get().expect("arp: used before arp_init")
}

/// The ARP table, if `arp_init` ran (devices registered before it keep
/// the compiled-in defaults, which nothing has changed yet)
pub fn arp_tbl_get() -> Option<&'static NeighTable> {
    ARP_TBL.get()
}

/// Make the ARP table and start its GC (Linux arp_init ->
/// neigh_table_init); boot, before any device
pub fn arp_init() {
    ARP_TBL.call_once(|| NeighTable::new(&ARP_OPS)).start();
}

/// Initialize the ARP table without starting periodic GC work (for host unit
/// tests that exercise netdev event notifications).
#[cfg(test)]
pub(crate) fn arp_init_for_test() -> &'static NeighTable {
    ARP_TBL.call_once(|| NeighTable::new(&ARP_OPS))
}

/// Linux arp_hashfn: the address mixed with the device's address
/// (hash32_ptr) times the table's first random word
fn arp_hash(key: &Key, dev: &NetDevice, rnd: &[u32; HASH_RND]) -> u32 {
    let k = u32::from_ne_bytes([key[0], key[1], key[2], key[3]]);
    (k ^ hash32_ptr(core::ptr::from_ref(dev))).wrapping_mul(rnd[0])
}

/// Receive an ARP packet (EtherType 0x0806 handler; thread context;
/// Linux arp_rcv)
pub fn arp_rcv(skb: Box<SkBuff>) {
    let noarp = |d: &Arc<NetDevice>| d.admin_flags() & flags::IFF_NOARP != 0;
    if skb.dev.as_ref().is_none_or(noarp)
        || matches!(skb.pkt_type, PktType::OtherHost | PktType::Loopback)
    {
        return;
    }
    arp_process(skb);
}

/// An Ethernet/IPv4 request or reply
fn arp_parse(skb: &SkBuff) -> Option<ArpHdr> {
    let h = <ArpHdr as crate::util::pod::FromBytes>::read_from(skb.head())?;
    let ok = matches!(h.hardware_type(), ARPHRD_ETHER | ARPHRD_IEEE802)
        && h.protocol_type() == 0x0800
        && h.ar_hln == 6
        && h.ar_pln == 4
        && matches!(h.operation(), ARPOP_REQUEST | ARPOP_REPLY);
    ok.then_some(h)
}

/// Handle a received or proxy-queued ARP packet (Linux arp_process,
/// parp_redo for a queued one): requests for us and for those we are a
/// proxy of are answered and their senders remembered; everything else
/// only updates what we know, unless arp_accept says to believe it.
fn arp_process(mut skb: Box<SkBuff>) {
    if !skb.may_pull(ARP_HLEN) {
        return;
    }
    let (Some(h), Some(net), Some(dev)) = (arp_parse(&skb), skb.net(), skb.dev.clone()) else {
        return;
    };
    let (sip, sha, tip) = (h.sender_ip(), h.ar_sha, h.target_ip());
    let request = h.operation() == ARPOP_REQUEST;
    let on = |i| devconf::orconf(&net, &dev.in_dev().cnf, i);
    if !dev.in_dev().is_on() {
        return;
    }
    if tip.is_multicast() || (tip.is_loopback() && !on(ci::ROUTE_LOCALNET)) {
        return;
    }
    if sip == tip && on(ci::DROP_GRATUITOUS_ARP) {
        return;
    }
    if sip.is_unspecified() {
        // Duplicate address detection (RFC 2131): answered, not learned
        if request
            && net.fib.addr_type(tip) == RouteType::Local
            && !arp_ignore(&net, &dev, sip, tip)
        {
            send_arp_reply(&dev, tip, sip, &sha);
        }
        return;
    }
    if request {
        let key = InKey {
            dev: &dev,
            saddr: sip,
            daddr: tip,
            k: OutKey::default(),
            ip: false,
        };
        match rt_input::input(&net, &key) {
            Input::Local(_) => {
                if !arp_ignore(&net, &dev, sip, tip)
                    && !(on(ci::ARPFILTER) && arp_filter(&net, &dev, sip, tip))
                    && neigh_event_ns(&dev, sip, sha)
                {
                    send_arp_reply(&dev, tip, sip, &sha);
                }
                return;
            }
            Input::Forward(rt, _) if arp_fwd(&net, &dev, &rt, sip, tip) => {
                return arp_proxy(&dev, skb, sip, sha, tip);
            }
            _ => {}
        }
    }
    arp_update(&net, &dev, &h, skb.pkt_type == PktType::Host);
}

/// Answer for another host: at once a request back from the queue, one
/// to us alone, or without a delay; else after it
fn arp_proxy(dev: &Arc<NetDevice>, skb: Box<SkBuff>, sip: Ipv4Addr, sha: Lladdr, tip: Ipv4Addr) {
    neigh_event_ns(dev, sip, sha);
    let p = &dev.in_dev().arp_parms;
    if NeighCb::locally_enqueued(&skb)
        || skb.pkt_type == PktType::Host
        || p.get(neigh::var::PROXY_DELAY) == 0
    {
        send_arp_reply(dev, tip, sip, &sha);
    } else {
        arp_tbl().pneigh_enqueue(p, skb);
    }
}

/// What the packet says of its sender (Linux arp_process, "Update our
/// ARP tables"); `host`: it was sent to us alone
fn arp_update(net: &NetNamespace, dev: &Arc<NetDevice>, h: &ArpHdr, host: bool) {
    let tbl = arp_tbl();
    let sip = h.sender_ip();
    let reply = h.operation() == ARPOP_REPLY;
    let known = tbl.lookup(dev, &neigh::key4(sip));
    let accept = arp_accept(net, dev, sip);
    if known.is_none() && !accept {
        return;
    }
    let unicast = net.fib.addr_type(sip) == RouteType::Unicast;
    let garp = is_garp(h) && unicast;
    let n = match known {
        Some(n) => n,
        None if garp || (reply && unicast) => {
            let Ok(n) = tbl.create(dev, &neigh::key4(sip), false) else {
                return;
            };
            n
        }
        None => return,
    };
    // Only a unicast reply to us confirms reachability
    let state = if reply && host {
        nud::REACHABLE
    } else {
        nud::STALE
    };
    // The first of several replies in a row counts: the fastest proxy
    let flags = if garp || tbl.may_override(&n) {
        upd::OVERRIDE
    } else {
        0
    };
    let _ = tbl.update(&n, Some(h.ar_sha), state, flags, 0);
}

/// Gratuitous ARP: a sender announcing its own address, which replaces
/// the known one even within locktime; a reply must also name the
/// sender as its target (Linux arp_is_garp, but for the address type)
fn is_garp(h: &ArpHdr) -> bool {
    h.ar_sip == h.ar_tip && (h.operation() != ARPOP_REPLY || h.ar_tha == h.ar_sha)
}

/// The requester's entry, STALE with its address (Linux
/// neigh_event_ns); false if there can be none
fn neigh_event_ns(dev: &Arc<NetDevice>, sip: Ipv4Addr, sha: Lladdr) -> bool {
    let tbl = arp_tbl();
    let Ok(n) = tbl.create(dev, &neigh::key4(sip), false) else {
        return false;
    };
    let _ = tbl.update(&n, Some(sha), nud::STALE, upd::OVERRIDE, 0);
    true
}

/// Send an ARP request for `n` (Linux arp_solicit): from the queued
/// packet's source if it is ours and arp_announce lets it be told,
/// else from the device's address facing the target; unicast to `dst`
/// when re-probing a known entry
fn arp_solicit(n: &Neighbour, dst: Option<Lladdr>, hint: Option<Key>) {
    let Some(net) = n.dev.net() else {
        return;
    };
    let target = n.key4();
    let tell = |a: &Ipv4Addr| {
        let mode = devconf::maxconf(&net, &n.dev.in_dev().cnf, ci::ARP_ANNOUNCE);
        mode != 2
            && net.fib.addr_type(*a) == RouteType::Local
            && (mode != 1 || inet_addr_onlink(&n.dev, target, *a))
    };
    let saddr = hint
        .map(|k| Ipv4Addr::from_be_bytes([k[0], k[1], k[2], k[3]]))
        .filter(tell)
        .or_else(|| inet_select_addr(&net, &n.dev, target, RT_SCOPE_LINK))
        .unwrap_or_default();
    send_arp(&n.dev, ARPOP_REQUEST, saddr, target, dst.as_ref(), None);
}

/// Build and transmit an ARP packet: Ethernet destination `eth_dst`
/// (broadcast if None), target hardware address `tha` (zero if None)
fn send_arp(
    dev: &Arc<NetDevice>,
    op: u16,
    sip: Ipv4Addr,
    tip: Ipv4Addr,
    eth_dst: Option<&Lladdr>,
    tha: Option<&Lladdr>,
) {
    let Some(mut skb) = SkBuff::alloc(64, ARP_HLEN + ETH_HLEN, Gfp::ATOMIC) else {
        return;
    };
    let Some(d) = skb.put(ARP_HLEN) else {
        return;
    };
    d[0..2].copy_from_slice(&ARPHRD_ETHER.to_be_bytes());
    d[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
    d[4] = 6;
    d[5] = 4;
    d[6..8].copy_from_slice(&op.to_be_bytes());
    d[8..14].copy_from_slice(&dev.mac());
    d[14..18].copy_from_slice(&sip.to_be_bytes());
    d[18..24].copy_from_slice(tha.unwrap_or(&[0; 6]));
    d[24..28].copy_from_slice(&tip.to_be_bytes());
    let dst = eth_dst.unwrap_or(&ETH_BROADCAST);
    ethernet::eth_header(&mut skb, dst, &dev.mac(), EtherType::Arp);
    skb.dev = Some(dev.clone());
    let _ = crate::net::core::dev::dev_queue_xmit(skb);
}

/// Tell the link of every address of `dev` (Linux
/// inetdev_send_gratuitous_arp); RTNL held
pub fn send_gratuitous_arp(_rtnl: &RtnlGuard, dev: &Arc<NetDevice>) {
    // Transmitting may take references: a snapshot, not RCU
    for ifa in dev.in_dev().ifa_list.snapshot() {
        send_arp(dev, ARPOP_REQUEST, ifa.local, ifa.local, None, None);
    }
}

/// Send an ARP reply claiming `our_ip`
fn send_arp_reply(
    dev: &Arc<NetDevice>,
    our_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
    target_mac: &Lladdr,
) {
    send_arp(
        dev,
        ARPOP_REPLY,
        our_ip,
        target_ip,
        Some(target_mac),
        Some(target_mac),
    );
}

/// ATF_* flags of /proc/net/arp (Linux arp_state_to_flags)
const ATF_COM: u32 = 0x02;
const ATF_PERM: u32 = 0x04;
const ATF_PUBL: u32 = 0x08;

/// `/proc/net/arp` (Linux arp_seq_show; NOARP entries are hidden):
/// `net`'s entries, then its proxy entries, walked under RCU into a
/// fixed buffer (Linux neigh_seq_start's rcu_read_lock)
pub fn proc_net_arp(
    net: &crate::net::NetNamespace,
    m: &mut crate::fs::seq_file::SeqBuf,
) -> Result<(), crate::fs::KernelError> {
    let _ = m.write_str(
        "IP address       HW type     Flags       HW address            Mask     Device\n",
    );
    let g = crate::sync::rcu::read_lock();
    for n in arp_tbl().iter_rcu(&g).filter(|n| n.dev.net_is(net)) {
        arp_format_neigh_entry(m, n);
    }
    let pn = arp_tbl().phash.iter(&g, net).map(|(_, n)| n);
    for n in pn {
        arp_format_pneigh_entry(m, n);
    }
    Ok(())
}

/// A proxy entry's line (Linux arp_format_pneigh_entry)
fn arp_format_pneigh_entry(m: &mut crate::fs::seq_file::SeqBuf, n: &PneighEntry) {
    let hatype = n.dev.as_ref().map_or(0, |d| d.link().dev_type);
    let ip = Ipv4Addr::from_be_bytes([n.key[0], n.key[1], n.key[2], n.key[3]]);
    m.setwidth(16);
    let _ = write!(m, "{}", ip);
    m.pad(' ');
    let dev_name = n.dev.as_ref().map(|d| d.name());
    let _ = writeln!(
        m,
        "0x{:<10x}0x{:<10x}00:00:00:00:00:00     *        {}",
        hatype,
        ATF_PUBL | ATF_PERM,
        dev_name.as_deref().unwrap_or("*")
    );
}

/// One entry's line (Linux arp_format_neigh_entry)
fn arp_format_neigh_entry(m: &mut crate::fs::seq_file::SeqBuf, n: &Neighbour) {
    let e = n.info(0);
    if e.state & nud::NOARP != 0 {
        return;
    }
    let flags = if e.state & nud::PERMANENT != 0 {
        ATF_PERM | ATF_COM
    } else if e.state & nud::VALID != 0 {
        ATF_COM
    } else {
        0
    };
    let h = e.ha;
    // "%-16s " for the address
    m.setwidth(16);
    let _ = write!(m, "{}", n.key4());
    m.pad(' ');
    let _ = writeln!(
        m,
        "0x{:<10x}0x{:<10x}{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}     *        {}",
        ARPHRD_ETHER,
        flags,
        h[0],
        h[1],
        h[2],
        h[3],
        h[4],
        h[5],
        n.dev.name()
    );
}

/// Send an IPv4 packet to its next hop on `dev` through the ARP table
/// (Linux ip_finish_output2: ip_neigh_gw4, then neigh_output)
pub fn output(
    dev: &Arc<NetDevice>,
    nexthop: Ipv4Addr,
    skb: Box<SkBuff>,
) -> Result<(), crate::util::error::KernelError> {
    let tbl = arp_tbl();
    let n = tbl.create(dev, &neigh::key4(nexthop), dev.is_loopback())?;
    // Linux sock_confirm_neigh
    if skb.dst_pending_confirm {
        tbl.confirm(&n);
    }
    tbl.output(&n, skb)
}

/// Netdev lifecycle subscriber for the IPv4 ARP table (Linux `arp_netdev_event`).
pub fn arp_netdev_event(
    _rtnl: &crate::net::core::rtnl::RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    event: crate::net::core::dev::NetdevEvent,
) {
    use crate::net::core::dev::NetdevEvent;
    use crate::net::core::device::flags;
    match event {
        NetdevEvent::ChangeAddr => {
            if let Some(tbl) = arp_tbl_get() {
                tbl.changeaddr(dev);
            }
        }
        NetdevEvent::ChangeFlags {
            old_flags,
            new_flags,
        } => {
            if dev.is_up()
                && (old_flags ^ new_flags) & flags::IFF_NOARP != 0
                && let Some(tbl) = arp_tbl_get()
            {
                tbl.changeaddr(dev);
            }
        }
        NetdevEvent::ChangeCarrier => {
            if !dev.carrier_ok()
                && crate::net::inet::devconf::andconf(
                    net,
                    &dev.in_dev().cnf,
                    crate::net::inet::devconf::ci::ARP_EVICT_NOCARRIER,
                )
                && let Some(tbl) = arp_tbl_get()
            {
                tbl.carrier_down(dev);
            }
        }
        // Down and Unregister flush ARP entries inside `fib::fib_disable_ip`
        // (invoked by `inetdev_event`).
        NetdevEvent::Register
        | NetdevEvent::Up
        | NetdevEvent::Down
        | NetdevEvent::Unregister
        | NetdevEvent::ChangeMtu { .. }
        | NetdevEvent::ChangeName
        | NetdevEvent::ChangeFeatures => {}
    }
}

/// Remove device-less proxy ARP entries belonging to `net` on netns exit.
pub fn arp_netns_exit(_rtnl: &crate::net::core::rtnl::RtnlGuard, net: &Arc<NetNamespace>) {
    if let Some(tbl) = arp_tbl_get() {
        tbl.phash.net_exit(net.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    /// Linux arp_fwd_proxy and arp_fwd_pvlan
    #[test]
    fn proxy_rules() {
        assert!(fwd_proxy(true, false, 0, 0));
        assert!(!fwd_proxy(false, false, 0, 0));
        assert!(!fwd_proxy(true, true, 0, 0));
        assert!(!fwd_proxy(true, false, -1, 0));
        assert!(fwd_proxy(true, false, 1, 2));
        assert!(!fwd_proxy(true, false, 1, 1));
        assert!(!fwd_proxy(true, false, 1, -1));
        let (a, b) = (ip(10, 0, 2, 2), ip(10, 0, 2, 9));
        assert!(fwd_pvlan(true, true, a, b));
        assert!(!fwd_pvlan(true, false, a, b));
        assert!(!fwd_pvlan(true, true, a, a));
        assert!(!fwd_pvlan(false, true, a, b));
    }

    /// Linux arp_ignore's modes, the reserved ones as 0
    #[test]
    fn ignore_rules() {
        let sip = ip(10, 0, 2, 2);
        let any = Ipv4Addr(0);
        assert_eq!(ignore_rule(1, sip), Some((true, any, RT_SCOPE_HOST)));
        assert_eq!(ignore_rule(2, sip), Some((true, sip, RT_SCOPE_HOST)));
        assert_eq!(ignore_rule(3, sip), Some((false, any, RT_SCOPE_LINK)));
        for m in [0, 4, 5, 6, 7, 9, -1] {
            assert_eq!(ignore_rule(m, sip), None, "{m}");
        }
    }
}
