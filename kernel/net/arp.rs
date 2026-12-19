//! Address Resolution Protocol (Linux net/ipv4/arp.c)
//!
//! ARP is the IPv4 user of the generic neighbour table
//! (`net::neigh`): each namespace has an `arp` table with `ARP_OPS`
//! (solicit = ARP request, output = Ethernet transmit of an IPv4
//! packet, error report = ICMP host unreachable to the sender). This
//! module parses and answers ARP packets and feeds the table.
//!
//! One table serves every namespace (Linux arp_tbl): entries are keyed
//! by device; netlink dumps show the reader's namespace, /proc/net/arp
//! the namespace of the /proc/<pid>/net it is read through.

use crate::mm::page_alloc::Gfp;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::net::NetNamespace;
use crate::net::device::{NetDevice, flags};
use crate::net::ethernet::{self, ETH_ALEN, ETH_BROADCAST, ETH_HLEN, EtherType, PktType};
use crate::net::inet::fib::RouteType;
use crate::net::inet::ifaddr::{RT_SCOPE_LINK, inet_select_addr};
use crate::net::ipv4::{self, Ipv4Addr};
use crate::net::neigh::{
    self, HASH_RND, Key, Lladdr, NeighCb, NeighOps, NeighTable, Neighbour, nud, upd,
};
use crate::net::pneigh::PneighEntry;
use crate::net::skb::SkBuff;

/// ARP hardware type: Ethernet
pub const ARPHRD_ETHER: u16 = 1;
/// ARP hardware type: IEEE 802.2, taken as Ethernet
const ARPHRD_IEEE802: u16 = 6;

/// ARP operation: Request
pub const ARPOP_REQUEST: u16 = 1;
/// ARP operation: Reply
pub const ARPOP_REPLY: u16 = 2;

/// ARP header size (for Ethernet/IPv4)
pub const ARP_HLEN: usize = 28;

/// ARP header structure (Ethernet/IPv4)
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct ArpHdr {
    /// Hardware type (ARPHRD_ETHER = 1)
    pub ar_hrd: [u8; 2],
    /// Protocol type (ETH_P_IP = 0x0800)
    pub ar_pro: [u8; 2],
    /// Hardware address length (6 for Ethernet)
    pub ar_hln: u8,
    /// Protocol address length (4 for IPv4)
    pub ar_pln: u8,
    /// Operation (ARPOP_REQUEST or ARPOP_REPLY)
    pub ar_op: [u8; 2],
    /// Sender hardware address
    pub ar_sha: [u8; ETH_ALEN],
    /// Sender protocol address
    pub ar_sip: [u8; 4],
    /// Target hardware address
    pub ar_tha: [u8; ETH_ALEN],
    /// Target protocol address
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

/// What to do with a received ARP packet (Linux arp_process with
/// arp_accept=0, arp_ignore=0, route_localnet=0)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArpAction {
    /// Ignore it (reason, for debugging)
    Drop(&'static str),
    /// Another host claims one of our addresses: log, ignore
    Conflict,
    /// Duplicate address probe (sender 0.0.0.0) for our address: reply,
    /// learn nothing
    ProbeReply,
    /// Request for one of our addresses: create/update the sender's
    /// entry, reply
    Reply,
    /// Request for an address we answer for (Linux arp_process's
    /// forwarding branch: proxy_arp, a proxy entry): create/update the
    /// sender's entry, reply now or after the proxy delay
    Proxy,
    /// Anything else: update an existing entry for the sender only
    Update,
}

/// Decide how to handle an ARP packet from `sip`/`sha` for `tip`
/// received on a device with MAC `our_mac`. `addr_type` classifies
/// addresses in the device's namespace; `proxy` says whether a request
/// for another address is answered for it (`arp_fwd`). Entries are
/// only *created* for requests addressed to us, so unsolicited replies
/// and gratuitous ARP cannot poison the cache.
pub fn classify(
    op: u16,
    sip: Ipv4Addr,
    sha: &[u8; ETH_ALEN],
    tip: Ipv4Addr,
    our_mac: &[u8; ETH_ALEN],
    addr_type: impl Fn(Ipv4Addr) -> RouteType,
    proxy: impl FnOnce() -> bool,
) -> ArpAction {
    if op != ARPOP_REQUEST && op != ARPOP_REPLY {
        return ArpAction::Drop("unknown op");
    }
    if tip.is_multicast() || tip.is_loopback() {
        return ArpAction::Drop("bad target");
    }
    let tip_local = addr_type(tip) == RouteType::Local;
    if sip.is_unspecified() {
        return if op == ARPOP_REQUEST && tip_local {
            ArpAction::ProbeReply
        } else {
            ArpAction::Drop("zero sender")
        };
    }
    if sip.is_multicast() || sip.is_broadcast() || sip.is_loopback() {
        return ArpAction::Drop("martian sender");
    }
    match addr_type(sip) {
        RouteType::Local if sha != our_mac => return ArpAction::Conflict,
        RouteType::Local => return ArpAction::Drop("own packet"),
        RouteType::Broadcast => return ArpAction::Drop("broadcast sender"),
        _ => {}
    }
    if op == ARPOP_REQUEST && tip_local {
        ArpAction::Reply
    } else if op == ARPOP_REQUEST && proxy() {
        ArpAction::Proxy
    } else {
        ArpAction::Update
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

/// A request for `tip` from `sip` received on `dev` is answered for
/// it (Linux arp_process's IN_DEV_FORWARD branch: the forwarding
/// route is unicast, and proxy_arp, proxy_arp_pvlan or a proxy entry
/// for `tip` holds)
fn arp_fwd(net: &NetNamespace, dev: &Arc<NetDevice>, sip: Ipv4Addr, tip: Ipv4Addr) -> bool {
    use crate::net::inet::devconf::{self, ci};
    use crate::net::inet::rt_input;
    if !devconf::forward(dev) {
        return false;
    }
    let key = rt_input::InKey {
        dev,
        saddr: sip,
        daddr: tip,
        k: Default::default(),
        ip: false,
    };
    let rt_input::Input::Forward(rt, _) = rt_input::input(net, &key) else {
        return false;
    };
    let out = rt.dev;
    let same = Arc::ptr_eq(&out, dev);
    let cnf = &dev.in_dev().cnf;
    let omi = out.in_dev().cnf.get(ci::MEDIUM_ID);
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

/// Linux arp_hashfn: the address mixed with the device's address
/// (hash32_ptr) times the table's first random word
fn arp_hash(key: &Key, dev: &NetDevice, rnd: &[u32; HASH_RND]) -> u32 {
    let k = u32::from_ne_bytes([key[0], key[1], key[2], key[3]]);
    let p = core::ptr::from_ref(dev).addr() as u64;
    // Folded to 32 bits on purpose (Linux hash32_ptr)
    let hp = (p ^ (p >> 32)) as u32;
    (k ^ hp).wrapping_mul(rnd[0])
}

/// Receive an ARP packet (EtherType 0x0806 handler; thread context)
///
/// Uses the receiving device's namespace.
pub fn arp_rcv(skb: alloc::boxed::Box<SkBuff>) {
    arp_process(skb);
}

/// Handle a received or proxy-queued ARP packet (Linux arp_process,
/// parp_redo for a queued one)
fn arp_process(mut skb: Box<SkBuff>) {
    if !skb.may_pull(ARP_HLEN) {
        return;
    }
    let Some(hdr) = <ArpHdr as crate::util::pod::FromBytes>::read_from(skb.head()) else {
        return;
    };
    if !matches!(hdr.hardware_type(), ARPHRD_ETHER | ARPHRD_IEEE802)
        || hdr.protocol_type() != 0x0800
    {
        return;
    }
    if hdr.ar_hln != 6 || hdr.ar_pln != 4 {
        return;
    }
    let (Some(ns), Some(dev)) = (skb.net(), skb.dev.as_ref()) else {
        return;
    };
    let (sip, sha, tip) = (hdr.sender_ip(), hdr.ar_sha, hdr.target_ip());
    let op = hdr.operation();
    let act = classify(
        op,
        sip,
        &sha,
        tip,
        &dev.mac(),
        |a| ns.fib.addr_type(a),
        || arp_fwd(&ns, dev, sip, tip),
    );
    match act {
        ArpAction::Drop(_) => {}
        ArpAction::Conflict => conflict(sip, &sha),
        ArpAction::ProbeReply => send_arp_reply(dev, tip, sip, &sha),
        ArpAction::Reply => {
            neigh_event_ns(dev, sip, sha);
            send_arp_reply(dev, tip, sip, &sha);
        }
        ArpAction::Proxy => {
            neigh_event_ns(dev, sip, sha);
            // Linux: at once for a request back from the queue, one to
            // us alone, or without a delay; else after it
            let p = &dev.in_dev().arp_parms;
            if NeighCb::locally_enqueued(&skb)
                || skb.pkt_type == PktType::Host
                || p.get(neigh::var::PROXY_DELAY) == 0
            {
                send_arp_reply(dev, tip, sip, &sha);
            } else {
                let dev = dev.clone();
                drop(ns);
                arp_tbl().pneigh_enqueue(&dev.in_dev().arp_parms, skb);
            }
        }
        ArpAction::Update => {
            let tbl = arp_tbl();
            let Some(n) = tbl.lookup(dev, &neigh::key4(sip)) else {
                return;
            };
            // Only a unicast reply to us confirms reachability
            let state = if op == ARPOP_REPLY && skb.pkt_type == PktType::Host {
                nud::REACHABLE
            } else {
                nud::STALE
            };
            let garp = is_garp(&hdr);
            let flags = if garp || tbl.may_override(&n) {
                upd::OVERRIDE
            } else {
                0
            };
            let _ = tbl.update(&n, Some(sha), state, flags, 0);
        }
    }
}

/// Gratuitous ARP: a sender announcing its own address, which replaces
/// the known one even within locktime; a reply must also name the
/// sender as its target (Linux arp_is_garp; the caller found the
/// address unicast)
fn is_garp(h: &ArpHdr) -> bool {
    h.ar_sip == h.ar_tip && (h.operation() != ARPOP_REPLY || h.ar_tha == h.ar_sha)
}

/// The requester's entry, STALE with its address (Linux
/// neigh_event_ns)
fn neigh_event_ns(dev: &Arc<NetDevice>, sip: Ipv4Addr, sha: Lladdr) {
    let tbl = arp_tbl();
    if let Ok(n) = tbl.create(dev, &neigh::key4(sip), false) {
        let _ = tbl.update(&n, Some(sha), nud::STALE, upd::OVERRIDE, 0);
    }
}

/// Log a host claiming one of our addresses (rate limited)
fn conflict(sip: Ipv4Addr, sha: &[u8; ETH_ALEN]) {
    static LAST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let now = crate::time::current_ticks();
    let last = LAST.load(core::sync::atomic::Ordering::Relaxed);
    if last != 0 && now.wrapping_sub(last) < 500 {
        return;
    }
    LAST.store(now, core::sync::atomic::Ordering::Relaxed);
    crate::printkln!(
        "arp: {} claimed by {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, ignored",
        sip,
        sha[0],
        sha[1],
        sha[2],
        sha[3],
        sha[4],
        sha[5]
    );
}

/// Send an ARP request for `n` (Linux arp_solicit, arp_announce = 0):
/// the queued packet's source if it is ours, else the device address
/// facing the target; unicast to `dst` when re-probing a known entry
fn arp_solicit(n: &Neighbour, dst: Option<Lladdr>, hint: Option<Key>) {
    let Some(net) = n.dev.net() else {
        return;
    };
    let target = n.key4();
    let hint = hint.map(|k| Ipv4Addr::from_be_bytes([k[0], k[1], k[2], k[3]]));
    let saddr = match hint {
        Some(a) if net.fib.addr_type(a) == RouteType::Local => a,
        _ => inet_select_addr(&net, &n.dev, target, RT_SCOPE_LINK).unwrap_or_default(),
    };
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
    let _ = crate::net::dev::dev_queue_xmit(skb);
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
pub fn proc_net_arp(net: &crate::net::NetNamespace) -> Vec<u8> {
    crate::fs::proc::seq::generate(|m| {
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
    })
}

/// A proxy entry's line (Linux arp_format_pneigh_entry)
fn arp_format_pneigh_entry(m: &mut crate::fs::proc::seq::SeqBuf, n: &PneighEntry) {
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
fn arp_format_neigh_entry(m: &mut crate::fs::proc::seq::SeqBuf, n: &Neighbour) {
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

#[cfg(test)]
mod tests {
    use super::*;

    const OUR: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
    const PEER: [u8; 6] = [0x52, 0x55, 0x0a, 0, 2, 2];

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    fn atype(a: Ipv4Addr) -> RouteType {
        if a == ip(10, 0, 2, 15) {
            RouteType::Local
        } else if a == ip(10, 0, 2, 255) {
            RouteType::Broadcast
        } else {
            RouteType::Unicast
        }
    }

    fn c(op: u16, sip: Ipv4Addr, sha: [u8; 6], tip: Ipv4Addr) -> ArpAction {
        classify(op, sip, &sha, tip, &OUR, atype, || false)
    }

    /// A request for an address we proxy is answered; nothing else is
    /// (Linux arp_process: only requests reach the forwarding branch)
    #[test]
    fn proxy_requests_only() {
        let (gw, other) = (ip(10, 0, 2, 2), ip(10, 0, 3, 7));
        let p = |op| classify(op, gw, &PEER, other, &OUR, atype, || true);
        assert_eq!(p(ARPOP_REQUEST), ArpAction::Proxy);
        assert_eq!(p(ARPOP_REPLY), ArpAction::Update);
        // Our own address is answered as ours, the proxy test not run
        let me = ip(10, 0, 2, 15);
        let mine = classify(ARPOP_REQUEST, gw, &PEER, me, &OUR, atype, || {
            panic!("proxy asked for a local address")
        });
        assert_eq!(mine, ArpAction::Reply);
        // Martian senders never reach it
        let m = classify(
            ARPOP_REQUEST,
            ip(224, 0, 0, 1),
            &PEER,
            other,
            &OUR,
            atype,
            || true,
        );
        assert!(matches!(m, ArpAction::Drop(_)));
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

    #[test]
    fn creates_only_for_requests_to_us() {
        let (gw, me) = (ip(10, 0, 2, 2), ip(10, 0, 2, 15));
        assert_eq!(c(ARPOP_REQUEST, gw, PEER, me), ArpAction::Reply);
        // Unsolicited reply / gratuitous ARP / request for someone else:
        // update only
        assert_eq!(c(ARPOP_REPLY, gw, PEER, me), ArpAction::Update);
        assert_eq!(c(ARPOP_REQUEST, gw, PEER, gw), ArpAction::Update);
        assert_eq!(
            c(ARPOP_REQUEST, gw, PEER, ip(10, 0, 2, 3)),
            ArpAction::Update
        );
    }

    #[test]
    fn spoofing_and_martians() {
        let me = ip(10, 0, 2, 15);
        assert_eq!(c(ARPOP_REPLY, me, PEER, me), ArpAction::Conflict);
        assert!(matches!(c(ARPOP_REPLY, me, OUR, me), ArpAction::Drop(_)));
        for bad in [
            ip(255, 255, 255, 255),
            ip(224, 0, 0, 1),
            ip(127, 0, 0, 1),
            ip(10, 0, 2, 255),
        ] {
            assert!(
                matches!(c(ARPOP_REQUEST, bad, PEER, me), ArpAction::Drop(_)),
                "{bad}"
            );
        }
        assert!(matches!(
            c(ARPOP_REQUEST, ip(10, 0, 2, 2), PEER, ip(127, 0, 0, 1)),
            ArpAction::Drop(_)
        ));
        // A group address as the sender's MAC is fine (Microsoft NLB)
        assert_eq!(
            c(ARPOP_REQUEST, ip(10, 0, 2, 2), [3, 0xbf, 1, 2, 3, 4], me),
            ArpAction::Reply
        );
        assert!(matches!(
            c(3, ip(10, 0, 2, 2), PEER, me),
            ArpAction::Drop(_)
        ));
    }

    #[test]
    fn duplicate_address_probe() {
        let me = ip(10, 0, 2, 15);
        assert_eq!(
            c(ARPOP_REQUEST, ip(0, 0, 0, 0), PEER, me),
            ArpAction::ProbeReply
        );
        assert!(matches!(
            c(ARPOP_REQUEST, ip(0, 0, 0, 0), PEER, ip(10, 0, 2, 9)),
            ArpAction::Drop(_)
        ));
    }
}
