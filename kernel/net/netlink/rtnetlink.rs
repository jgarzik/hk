//! NETLINK_ROUTE (Linux net/core/rtnetlink.c, net/ipv4/devinet.c,
//! fib_frontend.c, route.c, net/core/neighbour.c)
//!
//! Requests are dispatched by message type and family: links (any
//! family), IPv4 addresses, routes, and netconf (AF_INET), nexthop
//! objects (`nexthop`), the ARP neighbour table (RTM_{NEW,DEL,GET}NEIGH,
//! `neigh_nl`), and IPv4 routing rules (RTM_{NEW,DEL,GET}RULE). AF_INET6
//! requests get empty dumps (no IPv6 addresses/routes exist yet; rule
//! dumps are EAFNOSUPPORT) and EAFNOSUPPORT for changes. NEW/DEL/SET
//! need CAP_NET_ADMIN.
//!
//! Dumps are resumable cursors (`RtDump`): parts are produced as the
//! reader drains its queue, each from the key where the last one ended.

use crate::util::kalloc::try_box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::attr::{
    Attrs, Hdr, Msg, NLMSG_HDRLEN, NlBuf, align, attr_size, header, msg_size, nlmsg_new,
};
use super::policy::{DEPRECATED_STRICT, LIBERAL, Policy, STRICT};
use super::*;
use crate::net::NetNamespace;
use crate::net::core::neigh_nl::{self, NeighFilter};
use crate::net::device::{NetDevice, addr_assign};
use crate::net::inet::devconf;
use crate::net::inet::fib::{self, FibConfig, FibEntry, FibNhCfg, FlowKey};
use crate::net::inet::ifaddr::{self, IfaLabel, InIfaddr};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet::netconf::{self, RTM_GETNETCONF};
use crate::net::inet::nexthop::{self, NEXTHOP_GRP_TYPE_MPATH, Nexthop, NhConfig, NhKind};
use crate::net::inet::route;
use crate::net::rtnl::{self, RtnlGuard};
use crate::net::uapi::{IFNAMSIZ, INFINITY_LIFE_TIME};
use crate::net::uapi::{
    NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, RT_TABLE_MAIN, RTNH_F_DEAD, RTNH_F_ONLINK, RouteType,
};
use crate::ns::NetRef;

// Message types (Linux RTM_*)
pub const RTM_BASE: u16 = 16;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_SETLINK: u16 = 19;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub use crate::net::core::neigh_nl::{RTM_DELNEIGH, RTM_NEWNEIGH};
pub const RTM_GETNEIGH: u16 = 30;
pub use crate::net::core::fib_rules::{RTM_DELRULE, RTM_NEWRULE};
pub const RTM_GETRULE: u16 = 34;
pub const RTM_NEWNEXTHOP: u16 = 104;
pub const RTM_DELNEXTHOP: u16 = 105;
pub const RTM_GETNEXTHOP: u16 = 106;
const RTM_MAX: u16 = 123;

mod policy;

// Multicast groups (Linux RTNLGRP_*)
pub const RTNLGRP_LINK: u32 = 1;
pub const RTNLGRP_IPV4_IFADDR: u32 = 5;
pub const RTNLGRP_IPV4_ROUTE: u32 = 7;
pub const RTNLGRP_NEXTHOP: u32 = 32;

use crate::net::uapi::{AF_INET, AF_INET6, AF_UNSPEC};

// IFLA_*
const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINK: u16 = 5;
const IFLA_QDISC: u16 = 6;
const IFLA_STATS: u16 = 7;
const IFLA_MASTER: u16 = 10;
const IFLA_TXQLEN: u16 = 13;
const IFLA_MAP: u16 = 14;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKMODE: u16 = 17;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_PID: u16 = 19;
const IFLA_IFALIAS: u16 = 20;
const IFLA_VFINFO_LIST: u16 = 22;
const IFLA_STATS64: u16 = 23;
const IFLA_VF_PORTS: u16 = 24;
const IFLA_PORT_SELF: u16 = 25;
const IFLA_AF_SPEC: u16 = 26;
const IFLA_GROUP: u16 = 27;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_PROMISCUITY: u16 = 30;
const IFLA_NUM_TX_QUEUES: u16 = 31;
const IFLA_NUM_RX_QUEUES: u16 = 32;
const IFLA_CARRIER: u16 = 33;
const IFLA_CARRIER_CHANGES: u16 = 35;
const IFLA_LINK_NETNSID: u16 = 37;
const IFLA_PROTO_DOWN: u16 = 39;
const IFLA_GSO_MAX_SEGS: u16 = 40;
const IFLA_GSO_MAX_SIZE: u16 = 41;
const IFLA_XDP: u16 = 43;
const IFLA_EXT_MASK: u16 = 29;
const IFLA_TARGET_NETNSID: u16 = 46;
const IFLA_MIN_MTU: u16 = 50;
const IFLA_MAX_MTU: u16 = 51;
const IFLA_ALT_IFNAME: u16 = 53;
const IFLA_PERM_ADDRESS: u16 = 54;
const IFLA_PROTO_DOWN_REASON: u16 = 55;
const IFLA_GRO_MAX_SIZE: u16 = 58;
const IFLA_TSO_MAX_SIZE: u16 = 59;
const IFLA_TSO_MAX_SEGS: u16 = 60;
const IFLA_ALLMULTI: u16 = 61;
const IFLA_GSO_IPV4_MAX_SIZE: u16 = 63;
const IFLA_GRO_IPV4_MAX_SIZE: u16 = 64;
const IFLA_NETNS_IMMUTABLE: u16 = 67;
const IFLA_HEADROOM: u16 = 68;
const IFLA_TAILROOM: u16 = 69;
const IFLA_MAX: u16 = 70;
// IFLA_INFO_* (nested in IFLA_LINKINFO)
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_INFO_SLAVE_DATA: u16 = 5;
const IFLA_INFO_MAX: u16 = 5;
// VETH_INFO_* (nested in IFLA_INFO_DATA for kind "veth")
const VETH_INFO_PEER: u16 = 1;
const VETH_INFO_MAX: u16 = 1;
// IFLA_VF_INFO (nested in IFLA_VFINFO_LIST)
const IFLA_VF_INFO: u16 = 1;
// IFLA_XDP_* (nested in IFLA_XDP) and XDP_FLAGS_*
const IFLA_XDP_FD: u16 = 1;
const IFLA_XDP_ATTACHED: u16 = 2;
const IFLA_XDP_FLAGS: u16 = 3;
const IFLA_XDP_PROG_ID: u16 = 4;
const IFLA_XDP_EXPECTED_FD: u16 = 8;
const IFLA_XDP_MAX: u16 = 8;
const XDP_FLAGS_MODES: u32 = 0xe;
const XDP_FLAGS_REPLACE: u32 = 0x10;
const XDP_FLAGS_MASK: u32 = 0x1f;
/// Linux IFALIASZ, ETH_ALEN
const IFALIASZ: usize = 256;
const ETH_ALEN: usize = 6;

// IFA_*
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;
const IFA_CACHEINFO: u16 = 6;
const IFA_FLAGS: u16 = 8;
const IFA_RT_PRIORITY: u16 = 9;
const IFA_TARGET_NETNSID: u16 = 10;
const IFA_PROTO: u16 = 11;
const IFA_MAX: u16 = 11;

// RTA_*
const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_IIF: u16 = 3;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_MULTIPATH: u16 = 9;
const RTA_CACHEINFO: u16 = 12;
const RTA_TABLE: u16 = 15;
const RTA_MARK: u16 = 16;
const RTA_UID: u16 = 25;
const RTA_IP_PROTO: u16 = 27;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;
const RTA_NH_ID: u16 = 30;
const RTA_MAX: u16 = 31;
const RTM_F_CLONED: u32 = 0x200;
const RTM_F_PREFIX: u32 = 0x800;
const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
const RTM_F_FIB_MATCH: u32 = 0x2000;
const RT_TABLE_COMPAT: u8 = 252;

/// Family header sizes
const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const RTMSG_LEN: usize = 12;
const NHMSG_LEN: usize = 8;
/// sizeof(struct rtnexthop)
const RTNH_LEN: usize = 8;
/// sizeof(struct nexthop_grp)
const NH_GRP_LEN: usize = 8;

// NHA_* (Linux include/uapi/linux/nexthop.h)
const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_GROUP_TYPE: u16 = 3;
const NHA_BLACKHOLE: u16 = 4;
const NHA_OIF: u16 = 5;
const NHA_GATEWAY: u16 = 6;
const NHA_GROUPS: u16 = 9;
const NHA_MASTER: u16 = 10;
const NHA_FDB: u16 = 11;
const NHA_OP_FLAGS: u16 = 14;
const NHA_OP_FLAG_RESP_GRP_RESVD_0: u32 = 1 << 1;

/// Result of handling one request
enum Done {
    /// Handled; ACK if NLM_F_ACK
    Ok,
    /// A dump was queued (no ACK; DONE ends it)
    Dump,
}

/// Process a buffer of requests sent to the kernel (Linux
/// netlink_rcv_skb + rtnetlink_rcv_msg)
pub fn rcv(sk: &Arc<NlSock>, data: &[u8], explicit: bool, _creds: &Creds) {
    rcv_skb(sk, data, |h, msg, ext| {
        let r = rcv_msg(sk, h, &msg[NLMSG_HDRLEN..], explicit, ext)?;
        Ok(matches!(r, Done::Dump))
    });
}

fn reply(sk: &NlSock, data: Vec<u8>) {
    sk.unicast(kernel_skb(data, 0));
}

/// One request: permission, then dump or do
#[inline(never)]
fn rcv_msg(
    sk: &Arc<NlSock>,
    h: &Hdr,
    p: &[u8],
    explicit: bool,
    ext: &ExtAck,
) -> Result<Done, KernelError> {
    if h.ty > RTM_MAX {
        crate::trace::compat::netlink(NETLINK_ROUTE, h.ty);
        return Err(KernelError::OperationNotSupported);
    }
    // All messages carry at least the family byte
    let Some(&family) = p.first() else {
        return Ok(Done::Ok);
    };
    let kind = (h.ty - RTM_BASE) & 3;
    const KIND_GET: u16 = 2;
    if kind != KIND_GET && !sk.net_capable(crate::task::CAP_NET_ADMIN, explicit) {
        return Err(KernelError::NotPermitted);
    }
    if kind == KIND_GET && h.flags & NLM_F_DUMP != 0 {
        if !matches!(
            h.ty,
            RTM_GETLINK | RTM_GETADDR | RTM_GETROUTE | RTM_GETNEIGH | RTM_GETRULE | RTM_GETNEXTHOP
        ) && !(h.ty == RTM_GETNETCONF && matches!(family, AF_UNSPEC | AF_INET | AF_INET6))
        {
            crate::trace::compat::netlink(NETLINK_ROUTE, h.ty);
            return Err(KernelError::OperationNotSupported);
        }
        let cb = RtDump::new(sk, h, family, p);
        sk.dump_start(try_box(cb)?, h.seq)?;
        return Ok(Done::Dump);
    }
    let nl = NlInfo {
        portid: sk.portid(),
        seq: h.seq,
        report: h.flags & NLM_F_ECHO != 0,
    };
    match h.ty {
        RTM_NEWNEIGH | RTM_DELNEIGH => {
            // Configuration changes: under RTNL from the device lookup
            // on (Linux neigh_add / neigh_delete are locked doits)
            let _r = rtnl::lock();
            match h.ty {
                RTM_NEWNEIGH => neigh_nl::newneigh(sk, h.flags, p, ext)?,
                _ => neigh_nl::delneigh(sk, p, ext)?,
            }
            Ok(Done::Ok)
        }
        RTM_GETNEIGH => {
            reply(sk, neigh_nl::getneigh(sk, h.seq, p, ext)?);
            Ok(Done::Ok)
        }
        RTM_NEWRULE | RTM_DELRULE => {
            let r = rtnl::lock();
            let net = sk.net();
            match h.ty {
                RTM_NEWRULE => {
                    crate::net::core::fib_rules::newrule(&r, net, h.flags, p, nl, ext)?;
                }
                _ => crate::net::core::fib_rules::delrule(&r, net, p, nl, ext)?,
            }
            Ok(Done::Ok)
        }
        RTM_GETNETCONF if family == AF_INET => {
            let strict = sk.has_flag(sflags::STRICT_CHK);
            reply(
                sk,
                netconf::get(sk.net(), p, strict, h.seq, sk.portid(), ext)?,
            );
            Ok(Done::Ok)
        }
        RTM_GETNETCONF if family == AF_INET6 => {
            reply(
                sk,
                crate::net::inet6::rtnetlink::getnetconf6(sk.net(), p, h.seq, sk.portid())?,
            );
            Ok(Done::Ok)
        }
        RTM_NEWLINK => newlink(sk, h, p, nl, ext),
        RTM_DELLINK => dellink(sk, p, ext),
        RTM_SETLINK => setlink(sk, p, ext),
        RTM_GETLINK => getlink(sk, h, p, ext),
        RTM_NEWNEXTHOP => newnexthop(sk, h, p, nl, ext),
        RTM_DELNEXTHOP => delnexthop(sk, p, nl, ext),
        RTM_GETNEXTHOP => getnexthop(sk, h, p, ext),
        RTM_NEWADDR | RTM_DELADDR | RTM_NEWROUTE | RTM_DELROUTE | RTM_GETROUTE => match family {
            AF_INET => match h.ty {
                RTM_NEWADDR => newaddr(sk, h, p, nl, ext),
                RTM_DELADDR => deladdr(sk, p, nl, ext),
                RTM_NEWROUTE => newroute(sk, h, p, nl, ext),
                RTM_DELROUTE => delroute(sk, h, p, nl, ext),
                _ => getroute(sk, h, p, ext),
            },
            AF_INET6 => match h.ty {
                RTM_NEWADDR => {
                    crate::net::inet6::rtnetlink::newaddr6(sk, h, p, nl, ext)?;
                    Ok(Done::Ok)
                }
                RTM_DELADDR => {
                    crate::net::inet6::rtnetlink::deladdr6(sk, p, nl, ext)?;
                    Ok(Done::Ok)
                }
                RTM_NEWROUTE => {
                    crate::net::inet6::rtnetlink::newroute6(sk, h, p, nl, ext)?;
                    Ok(Done::Ok)
                }
                RTM_DELROUTE => {
                    crate::net::inet6::rtnetlink::delroute6(sk, p, nl, ext)?;
                    Ok(Done::Ok)
                }
                _ => {
                    reply(sk, crate::net::inet6::rtnetlink::getroute6(sk, h, p)?);
                    Ok(Done::Ok)
                }
            },
            _ => {
                crate::trace::compat::netlink(NETLINK_ROUTE, h.ty);
                Err(KernelError::OperationNotSupported)
            }
        },
        _ => {
            crate::trace::compat::netlink(NETLINK_ROUTE, h.ty);
            Err(KernelError::OperationNotSupported)
        }
    }
}

/// What a dump lists
enum DumpKind {
    Link(LinkFilter),
    /// Addresses (family, of one ifindex if non-zero)
    Addr(u8, u32),
    Route(u8, RouteFilter),
    /// Neighbours or proxy entries
    Neigh(u8, NeighFilter),
    /// IPv4 / IPv6 routing rules
    Rule(u8),
    /// Nexthop objects (filtered by family, oif, groups_only)
    Nexthop(NhFilter),
    /// IPv4 / IPv6 settings: the devices', then "all" and "default"
    Netconf(u8),
    /// Nothing (other families, RTM_F_CLONED)
    Empty,
    /// Request rejected by strict checking: DONE carries the error and
    /// its extended ACK message
    Bad(KernelError, Option<&'static str>),
}

/// A dump request refused: `e`, with message `m`
fn bad(e: KernelError, m: &'static str) -> DumpKind {
    DumpKind::Bad(e, Some(m))
}

/// Where a dump goes on (Linux cb->ctx): the key of the object its next
/// part begins with, in ascending order of the walk, and the index among
/// those of one key. Links: the ifindex; addresses: the device's, and
/// the index on its list; routes: table, prefix, index; neighbours: the
/// bucket, and the index in it; rules: the index; nexthops: the id.
type DumpPos = ([u32; 4], usize);

/// A resumable rtnetlink dump
struct RtDump {
    kind: DumpKind,
    flags: u16,
    seq: u32,
    pid: u32,
    pos: DumpPos,
    /// `DumpCb::base_seq`
    base_seq: u32,
}

/// The walk order of route `e` of table `table` (`FibTable.entries`):
/// tables by `fib::table_pos`, prefixes longest first, then by address.
fn route_pos(table: u32, e: &FibEntry) -> [u32; 4] {
    [
        0,
        fib::table_pos(table),
        32 - u32::from(e.dst_len.min(32)),
        e.dst.to_u32(),
    ]
}

fn route6_pos(table: u32, dst_len: u8) -> [u32; 4] {
    [
        1,
        fib::table_pos(table),
        128 - u32::from(dst_len.min(128)),
        0,
    ]
}

impl RtDump {
    fn new(sk: &NlSock, h: &Hdr, family: u8, p: &[u8]) -> Self {
        let strict = sk.has_flag(sflags::STRICT_CHK);
        let mut flags = NLM_F_MULTI;
        let known_af = matches!(family, AF_UNSPEC | AF_INET | AF_INET6);
        let kind = match h.ty {
            RTM_GETLINK => link_dump_kind(p, strict, &mut flags),
            RTM_GETADDR if known_af => addr_dump_kind(sk.net(), family, p, strict, &mut flags),
            RTM_GETROUTE if known_af => route_dump_kind(sk.net(), family, p, strict, &mut flags),
            RTM_GETNEIGH if known_af => neigh_dump_kind(family, p, strict, &mut flags),
            RTM_GETRULE => rule_dump_kind(family, p, strict),
            RTM_GETNEXTHOP => nexthop_dump_kind(p, family, &mut flags),
            RTM_GETNETCONF if known_af => match netconf::dump_req(p) {
                Err(m) if strict => bad(KernelError::InvalidArgument, m),
                _ => DumpKind::Netconf(family),
            },
            _ => DumpKind::Empty,
        };
        Self {
            kind,
            flags,
            seq: h.seq,
            pid: sk.portid(),
            pos: DumpPos::default(),
            base_seq: 0,
        }
    }

    /// Put the objects of `items`, each with its key, from `pos` on into
    /// the part while they fit (Linux: a dump's fill meets EMSGSIZE, the
    /// part ends there and the next resumes at that object). `items` may
    /// be an RCU walk: nothing here allocates.
    fn take<T>(
        &mut self,
        nb: &mut NlBuf<'_>,
        items: impl IntoIterator<Item = ([u32; 4], T)>,
        f: impl Fn(&mut NlBuf<'_>, T) -> Result<(), KernelError>,
    ) -> Result<bool, KernelError> {
        let mut at = DumpPos::default();
        for (key, it) in items {
            at = if key == at.0 { at } else { (key, 0) };
            if at >= self.pos {
                let r = f(nb, it);
                if !fit(nb, r)? {
                    self.pos = at;
                    return Ok(false);
                }
            }
            at.1 += 1;
        }
        Ok(true)
    }
}

impl DumpCb for RtDump {
    fn fill(&mut self, sk: &NlSock, nb: &mut NlBuf<'_>) -> Result<bool, KernelError> {
        let net = sk.net();
        let (f, seq, pid) = (self.flags, self.seq, self.pid);
        match self.kind {
            DumpKind::Bad(e, _) => Err(e),
            DumpKind::Empty => Ok(true),
            DumpKind::Link(lf) => {
                // Linux rtnl_dump_ifinfo: each part filled under RTNL
                let _r = rtnl::lock();
                self.base_seq = net.dev_base_seq();
                let devs = net.devices();
                let devs = devs.iter().filter(|d| lf.matches(d));
                let devs = devs.map(|d| ([d.ifindex(), 0, 0, 0], d));
                self.take(nb, devs, |nb, d| {
                    nb.put_raw(&fill_link(d, RTM_NEWLINK, f, seq, pid, 0))
                })
            }
            DumpKind::Addr(family, only) => {
                // Linux inet_dump_ifaddr / inet6_dump_ifaddr: devices and
                // addresses walked under RCU, filled into the part as reached
                let g = crate::sync::rcu::read_lock();
                if only == 0 {
                    self.base_seq = ifaddr::inet_base_seq(net);
                }
                if family == AF_UNSPEC || family == AF_INET {
                    let addrs = net
                        .devices_rcu(&g)
                        .filter(|d| only == 0 || d.ifindex() == only)
                        .flat_map(|d| d.in_dev().addrs(&g).map(move |a| (d, a)))
                        .map(|(d, a)| ([0, d.ifindex(), 0, 0], (d, a)));
                    if !self.take(nb, addrs, |nb, (d, a)| {
                        fill_addr(nb, d, a, RTM_NEWADDR, f, seq, pid)
                    })? {
                        return Ok(false);
                    }
                }
                if family == AF_UNSPEC || family == AF_INET6 {
                    let addrs6 = net
                        .devices_rcu(&g)
                        .filter(|d| only == 0 || d.ifindex() == only)
                        .flat_map(|d| d.in6_dev().addrs_rcu(&g).map(move |a| (d, a)))
                        .map(|(d, a)| ([1, d.ifindex(), 0, 0], (d, a)));
                    if !self.take(nb, addrs6, |nb, (d, a)| {
                        crate::net::inet6::rtnetlink::fill_addr6(nb, d, a, RTM_NEWADDR, f, seq, pid)
                    })? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            DumpKind::Route(family, rf) => {
                // Linux inet_dump_fib / inet6_dump_fib: tables walked under RCU
                let g = crate::sync::rcu::read_lock();
                if family == AF_UNSPEC || family == AF_INET {
                    let rts = net
                        .fib
                        .tables(&g)
                        .filter(|t| rf.table == 0 || t.id == rf.table)
                        .flat_map(|t| t.entries(&g).map(move |e| (route_pos(t.id, e), e)))
                        .filter(|(_, e)| rf.matches(e));
                    if !self.take(nb, rts, |nb, e| {
                        fill_route(nb, e, RTM_NEWROUTE, f, seq, pid)
                    })? {
                        return Ok(false);
                    }
                }
                if family == AF_UNSPEC || family == AF_INET6 {
                    let rts6 = net
                        .fib6
                        .tables(&g)
                        .filter(|t| rf.table == 0 || t.id == rf.table)
                        .flat_map(|t| {
                            t.entries(&g)
                                .filter(|e| !e.is_dead())
                                .filter(|e| {
                                    (rf.protocol == 0 || e.proto == rf.protocol)
                                        && (rf.rtype == 0 || e.rtype as u8 == rf.rtype)
                                        && (rf.oif == 0
                                            || e.dev
                                                .as_ref()
                                                .is_some_and(|d| d.ifindex() == rf.oif))
                                })
                                .map(move |e| (route6_pos(t.id, e.dst_len), e))
                        });
                    if !self.take(nb, rts6, |nb, e| {
                        crate::net::inet6::rtnetlink::fill_route6(nb, e, RTM_NEWROUTE, f, seq, pid)
                    })? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            DumpKind::Neigh(family, nf) if nf.proxy => {
                // Linux pneigh_dump_table: the chains walked under RCU
                let g = crate::sync::rcu::read_lock();
                if family == AF_UNSPEC || family == AF_INET {
                    let ns = neigh_nl::dump_pneighs(&g, net, nf).map(|(b, n)| ([0, b, 0, 0], n));
                    if !self.take(nb, ns, |nb, n| {
                        neigh_nl::fill_pneigh(nb, AF_INET, n, RTM_NEWNEIGH, f, seq, pid)
                    })? {
                        return Ok(false);
                    }
                }
                if family == AF_UNSPEC || family == AF_INET6 {
                    let ns6 = neigh_nl::dump_pneighs6(&g, net, nf).map(|(b, n)| ([1, b, 0, 0], n));
                    if !self.take(nb, ns6, |nb, n| {
                        neigh_nl::fill_pneigh(nb, AF_INET6, n, RTM_NEWNEIGH, f, seq, pid)
                    })? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            DumpKind::Neigh(family, nf) => {
                // Linux neigh_dump_table: the buckets walked under RCU
                let g = crate::sync::rcu::read_lock();
                let now = crate::net::now_ms();
                if family == AF_UNSPEC || family == AF_INET {
                    let ns = neigh_nl::dump_neighs(&g, net, nf).map(|(b, n)| ([0, b, 0, 0], n));
                    if !self.take(nb, ns, |nb, n| {
                        neigh_nl::fill_neigh(nb, &n.info(now), RTM_NEWNEIGH, f, seq, pid)
                    })? {
                        return Ok(false);
                    }
                }
                if family == AF_UNSPEC || family == AF_INET6 {
                    let ns6 = neigh_nl::dump_neighs6(&g, net, nf).map(|(b, n)| ([1, b, 0, 0], n));
                    if !self.take(nb, ns6, |nb, n| {
                        neigh_nl::fill_neigh(nb, &n.info(now), RTM_NEWNEIGH, f, seq, pid)
                    })? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            DumpKind::Netconf(family) => {
                // Linux inet_netconf_dump_devconf / inet6_netconf_dump_devconf
                let g = crate::sync::rcu::read_lock();
                if family == AF_UNSPEC || family == AF_INET {
                    let devs = net.devices_rcu(&g).map(|d| {
                        let i = d.ifindex();
                        ([0, i, 0, 0], (i.cast_signed(), &d.in_dev().cnf))
                    });
                    let fixed = [
                        (
                            [0, u32::MAX, 0, 0],
                            (netconf::IFINDEX_ALL, &net.devconf_all),
                        ),
                        (
                            [0, u32::MAX, 1, 0],
                            (netconf::IFINDEX_DEFAULT, &net.devconf_dflt),
                        ),
                    ];
                    if !self.take(nb, devs.chain(fixed), |nb, (ifindex, c)| {
                        let c = netconf::About {
                            ifindex,
                            cnf: Some(c),
                            which: netconf::Which::All,
                        };
                        netconf::fill(nb, c, netconf::RTM_NEWNETCONF, f, seq, pid)
                    })? {
                        return Ok(false);
                    }
                }
                if family == AF_UNSPEC || family == AF_INET6 {
                    let devs6 = net.devices_rcu(&g).map(|d| {
                        let i = d.ifindex();
                        ([1, i, 0, 0], (i.cast_signed(), &d.in6_dev().cnf))
                    });
                    let fixed6 = [
                        ([1, u32::MAX, 0, 0], (-1i32, &net.devconf6_all)),
                        ([1, u32::MAX, 1, 0], (-2i32, &net.devconf6_dflt)),
                    ];
                    if !self.take(nb, devs6.chain(fixed6), |nb, (ifindex, c)| {
                        crate::net::inet6::rtnetlink::fill_netconf6(nb, ifindex, c, f, seq, pid)
                    })? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            DumpKind::Rule(family) => {
                // Linux dump_rules: the list walked under RCU
                let g = crate::sync::rcu::read_lock();
                if family == AF_UNSPEC || family == AF_INET {
                    let rules = &net.fib.rules;
                    let rs = rules.iter(&g).map(|r| ([0, 0, 0, 0], r));
                    if !self.take(nb, rs, |nb, r| {
                        crate::net::core::fib_rules::fill_rule(
                            nb,
                            rules,
                            &g,
                            r,
                            RTM_NEWRULE,
                            f,
                            seq,
                            pid,
                        )
                    })? {
                        return Ok(false);
                    }
                }
                if family == AF_UNSPEC || family == AF_INET6 {
                    let rules6 = &net.fib6.rules;
                    let rs6 = rules6.iter(&g).map(|r| ([1, 0, 0, 0], r));
                    if !self.take(nb, rs6, |nb, r| {
                        crate::net::core::fib_rules::fill_rule(
                            nb,
                            rules6,
                            &g,
                            r,
                            RTM_NEWRULE,
                            f,
                            seq,
                            pid,
                        )
                    })? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            DumpKind::Nexthop(nf) => {
                let g = crate::sync::rcu::read_lock();
                self.base_seq = net.nexthops.base_seq();
                let nhs = net.nexthops.iter(&g).filter(|n| nf.matches(n));
                let nhs = nhs.map(|n| ([n.id, 0, 0, 0], n));
                self.take(nb, nhs, |nb, n| {
                    fill_nexthop(nb, n, RTM_NEWNEXTHOP, f, seq, pid)
                })
            }
        }
    }

    fn base_seq(&self) -> u32 {
        self.base_seq
    }

    fn ext_msg(&self) -> Option<&'static str> {
        match self.kind {
            DumpKind::Bad(_, m) => m,
            _ => None,
        }
    }
}

/// Neighbour dump request (Linux neigh_dump_info): its filter, or the
/// strict check's error
fn neigh_dump_kind(family: u8, p: &[u8], strict: bool, flags: &mut u16) -> DumpKind {
    let ext = ExtAck::default();
    match neigh_nl::dump_req(p, strict, &ext) {
        Ok(nf) => {
            *flags |= nf.nlflags();
            DumpKind::Neigh(family, nf)
        }
        Err(e) => DumpKind::Bad(e, ext.get_msg()),
    }
}

/// Rule dump request (Linux fib_nl_dumprule)
fn rule_dump_kind(family: u8, p: &[u8], strict: bool) -> DumpKind {
    match crate::net::core::fib_rules::dump_req(p, strict) {
        Ok(()) => DumpKind::Rule(family),
        Err((e, m)) => DumpKind::Bad(e, m),
    }
}

/// What a link dump lists (Linux link_dump_filtered)
#[derive(Clone, Copy, Default)]
struct LinkFilter {
    /// IFLA_MASTER: an ifindex (0: any; u32::MAX, Linux -1: no master)
    master: u32,
    /// IFLA_INFO_KIND, one of `LINK_KINDS`
    kind: Option<&'static str>,
}

/// The kinds with link ops (Linux rtnl_link_ops_get)
const LINK_KINDS: [&str; 2] = ["dummy", "veth"];

impl LinkFilter {
    /// hk devices have no master
    fn matches(&self, d: &NetDevice) -> bool {
        (self.master == 0 || self.master == u32::MAX)
            && (self.kind.is_none() || d.link_kind() == self.kind)
    }

    /// IFLA_LINKINFO `b`'s kind; one nobody knows does not filter
    /// (Linux linkinfo_to_kind_ops)
    fn set_kind(&mut self, b: &[u8]) {
        let Ok(li) = Attrs::parse(b, IFLA_INFO_MAX) else {
            return;
        };
        let name = li.str(IFLA_INFO_KIND, 32).unwrap_or(None);
        self.kind = LINK_KINDS.into_iter().find(|k| Some(*k) == name);
    }
}

/// Strict link dump header (Linux rtnl_valid_dump_ifinfo_req)
fn link_hdr_check(p: &[u8]) -> Result<(), &'static str> {
    let h = p
        .get(..IFINFOMSG_LEN)
        .ok_or("Invalid header for link dump")?;
    // __ifi_pad, ifi_type, ifi_flags, ifi_change
    if h[1..4].iter().chain(&h[8..16]).any(|&b| b != 0) {
        return Err("Invalid values in header for link dump request");
    }
    if h[4..8].iter().any(|&b| b != 0) {
        return Err("Filter by device index not supported for link dumps");
    }
    Ok(())
}

/// Link dump request (Linux rtnl_dump_ifinfo): the filters count also
/// when not strict, where a header shorter than ifinfomsg is the
/// rtgenmsg of old tools and errors are no one's
fn link_dump_kind(p: &[u8], strict: bool, flags: &mut u16) -> DumpKind {
    use KernelError::InvalidArgument as E;
    if strict && let Err(m) = link_hdr_check(p) {
        return bad(E, m);
    }
    let hdr = if p.len() < IFINFOMSG_LEN {
        align(1)
    } else {
        IFINFOMSG_LEN
    };
    let mut lf = LinkFilter::default();
    let ext = ExtAck::default();
    let level = if strict { DEPRECATED_STRICT } else { LIBERAL };
    let b = p.get(hdr..).unwrap_or_default();
    let a = match Attrs::checked(b, &policy::LINK, level, &ext) {
        Ok(a) => a,
        Err(e) if strict => return DumpKind::Bad(e, ext.get_msg()),
        Err(_) => return DumpKind::Link(lf),
    };
    for t in 1..=IFLA_MAX {
        let Some(b) = a.get(t) else { continue };
        match t {
            // No namespace ids (Linux rtnl_get_net_ns_capable failing)
            IFLA_TARGET_NETNSID => return bad(E, "Invalid target network namespace id"),
            IFLA_EXT_MASK => {}
            IFLA_MASTER => lf.master = a.u32(t).unwrap_or(None).unwrap_or(0),
            IFLA_LINKINFO => lf.set_kind(b),
            _ if strict => return bad(E, "Unsupported attribute in link dump request"),
            _ => {}
        }
    }
    if lf.master != 0 || lf.kind.is_some() {
        *flags |= NLM_F_DUMP_FILTERED;
    }
    DumpKind::Link(lf)
}

/// struct ifinfomsg fields
struct IfInfo {
    index: u32,
    flags: u32,
    change: u32,
}

fn ifinfo(p: &[u8]) -> Result<IfInfo, KernelError> {
    if p.len() < IFINFOMSG_LEN {
        return Err(KernelError::InvalidArgument);
    }
    let h: [u8; IFINFOMSG_LEN] = header(p);
    let w = |o: usize| u32::from_ne_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
    Ok(IfInfo {
        index: w(4),
        flags: w(8),
        change: w(12),
    })
}

/// Device named by ifi_index or IFLA_IFNAME/IFLA_ALT_IFNAME
fn link_dev(
    net: &NetNamespace,
    ifm: &IfInfo,
    a: &Attrs<'_>,
) -> Result<Option<Arc<NetDevice>>, KernelError> {
    if ifm.index.cast_signed() > 0 {
        return Ok(net.dev_get_by_index(ifm.index));
    }
    let name = match a.str(IFLA_IFNAME, IFNAMSIZ)? {
        Some(n) => Some(n),
        None => a.str(IFLA_ALT_IFNAME, 128)?,
    };
    match name {
        Some(n) => Ok(net.get_device(n)),
        None => Err(KernelError::InvalidArgument),
    }
}

/// The attributes of a single RTM_GETLINK (Linux rtnl_valid_getlink_req)
fn getlink_attrs<'a>(p: &'a [u8], strict: bool, ext: &'a ExtAck) -> Result<Attrs<'a>, KernelError> {
    use KernelError::InvalidArgument as E;
    let b = &p[IFINFOMSG_LEN..];
    if !strict {
        return Attrs::checked(b, &policy::LINK, LIBERAL, ext);
    }
    // __ifi_pad, ifi_type, ifi_flags, ifi_change
    if p[1..4].iter().chain(&p[8..16]).any(|&b| b != 0) {
        ext.msg("Invalid values in header for get link request");
        return Err(E);
    }
    let a = Attrs::checked(b, &policy::LINK, DEPRECATED_STRICT, ext)?;
    let known = [
        IFLA_IFNAME,
        IFLA_ALT_IFNAME,
        IFLA_EXT_MASK,
        IFLA_TARGET_NETNSID,
    ];
    if (1..=IFLA_MAX).any(|t| a.has(t) && !known.contains(&t)) {
        ext.msg("Unsupported attribute in get link request");
        return Err(E);
    }
    Ok(a)
}

/// RTM_GETLINK for one device (Linux rtnl_getlink): looked up, filled
/// and queued in one RTNL hold, so that the reply cannot come after the
/// notification of a later change and leave a listener with the older
/// state
fn getlink(sk: &NlSock, h: &Hdr, p: &[u8], ext: &ExtAck) -> Result<Done, KernelError> {
    let ifm = ifinfo(p).inspect_err(|_| ext.msg("Invalid header for get link"))?;
    let a = getlink_attrs(p, sk.has_flag(sflags::STRICT_CHK), ext)?;
    if a.has(IFLA_TARGET_NETNSID) {
        // No namespace ids (Linux rtnl_get_net_ns_capable failing)
        return Err(KernelError::InvalidArgument);
    }
    let r = rtnl::lock();
    let dev = link_dev(sk.net(), &ifm, &a)?.ok_or(KernelError::NoDevice)?;
    // A carrier reported is one that frames are sent on
    crate::net::core::link_watch::sync_dev(&r, &dev);
    reply(sk, fill_link(&dev, RTM_NEWLINK, 0, h.seq, sk.portid(), 0));
    Ok(Done::Ok)
}

/// At most one of the attributes naming a namespace (Linux
/// rtnl_ensure_unique_netns)
fn ensure_unique_netns(a: &Attrs<'_>, ext: &ExtAck) -> Result<(), KernelError> {
    let n = [IFLA_NET_NS_PID, IFLA_NET_NS_FD, IFLA_TARGET_NETNSID]
        .iter()
        .filter(|&&t| a.has(t))
        .count();
    if n > 1 {
        ext.msg("multiple netns identifying attributes specified");
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// The namespace a link request names, None for the socket's own
/// (Linux rtnl_link_get_net_capable). hk assigns no namespace ids, so
/// IFLA_TARGET_NETNSID names none (EINVAL, Linux get_net_ns_by_id
/// failing). The CAP_NET_ADMIN check over the namespace's owner is the
/// caller's own, made for every request (hk capabilities ignore user
/// namespaces, BUGS.md).
fn link_get_net(a: &Attrs<'_>) -> Result<Option<NetRef>, KernelError> {
    if let Some(pid) = a.u32(IFLA_NET_NS_PID)? {
        return Ok(Some(crate::ns::net::get_net_ns_by_pid(pid)?));
    }
    if let Some(fd) = a.u32(IFLA_NET_NS_FD)? {
        return Ok(Some(crate::ns::net::get_net_ns_by_fd(fd)?));
    }
    if a.has(IFLA_TARGET_NETNSID) {
        return Err(KernelError::InvalidArgument);
    }
    Ok(None)
}

/// RTM_SETLINK (Linux rtnl_setlink)
fn setlink(sk: &NlSock, p: &[u8], ext: &ExtAck) -> Result<Done, KernelError> {
    let ifm = ifinfo(p)?;
    let a = Attrs::checked(&p[IFINFOMSG_LEN..], &policy::LINK, LIBERAL, ext)?;
    ensure_unique_netns(&a, ext)?;
    let tgt = link_get_net(&a)?;
    let net = sk.net();
    // The lookup under RTNL too: an unregistered device is never found
    let r = rtnl::lock();
    let dev = link_dev(net, &ifm, &a)?.ok_or(KernelError::NoDevice)?;
    do_setlink(
        &r,
        net,
        &dev,
        tgt.as_ref().map(NetRef::passive),
        &ifm,
        &a,
        ext,
    )?;
    Ok(Done::Ok)
}

/// RTM_NEWLINK (Linux rtnl_newlink): change an existing device
/// (rtnl_changelink) or group, or create a `dummy` / `veth` link.
fn newlink(sk: &NlSock, h: &Hdr, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<Done, KernelError> {
    let ifm = ifinfo(p)?;
    let a = Attrs::checked(&p[IFINFOMSG_LEN..], &policy::LINK, LIBERAL, ext)?;
    ensure_unique_netns(&a, ext)?;
    let linkinfo = match a.get(IFLA_LINKINFO) {
        Some(b) => Some(Attrs::checked(b, &policy::LINKINFO, LIBERAL, ext)?),
        None => None,
    };
    let tgt = link_get_net(&a)?;
    // Resolve veth peer target namespace before acquiring RTNL so fd/pid
    // lookups never run under the global RTNL mutex.
    let veth_peer_tgt = if let Some(li) = &linkinfo
        && li.str(IFLA_INFO_KIND, 32)? == Some("veth")
        && let Some(data) = li.get(IFLA_INFO_DATA)
    {
        let vd = Attrs::checked(data, &policy::VETH, LIBERAL, ext)?;
        if let Some(pb) = vd.get(VETH_INFO_PEER) {
            let _ = ifinfo(pb)?;
            let pa = Attrs::checked(&pb[IFINFOMSG_LEN..], &policy::LINK, LIBERAL, ext)?;
            ensure_unique_netns(&pa, ext)?;
            link_get_net(&pa)?
        } else {
            None
        }
    } else {
        None
    };
    if a.has(IFLA_LINK_NETNSID) {
        // No namespace ids (Linux get_net_ns_by_id failing)
        ext.msg("Unknown network namespace id");
        return Err(KernelError::InvalidArgument);
    }
    let net = sk.net();
    let r = rtnl::lock();
    // When creating, the device is looked up in the target namespace
    let create = h.flags & NLM_F_CREATE != 0;
    let dnet = match &tgt {
        Some(t) if create && h.flags & NLM_F_EXCL != 0 => t,
        _ => net,
    };
    if ifm.index.cast_signed() < 0 {
        ext.msg("ifindex can't be negative");
        return Err(KernelError::InvalidArgument);
    }
    let specified = ifm.index != 0 || a.has(IFLA_IFNAME) || a.has(IFLA_ALT_IFNAME);
    let dev = if specified {
        link_dev(dnet, &ifm, &a)?
    } else {
        None
    };
    if let Some(dev) = dev {
        // Linux rtnl_changelink
        if h.flags & NLM_F_EXCL != 0 {
            return Err(KernelError::AlreadyExists);
        }
        if h.flags & NLM_F_REPLACE != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        // No device implements changelink (IFLA_INFO_DATA) or slave ops
        // (IFLA_INFO_SLAVE_DATA)
        if let Some(li) = &linkinfo
            && (li.has(IFLA_INFO_DATA) || li.has(IFLA_INFO_SLAVE_DATA))
        {
            return Err(KernelError::OperationNotSupported);
        }
        do_setlink(
            &r,
            net,
            &dev,
            tgt.as_ref().map(NetRef::passive),
            &ifm,
            &a,
            ext,
        )?;
        return Ok(Done::Ok);
    }
    if !create {
        let Some(group) = a.u32(IFLA_GROUP)?.filter(|_| !specified) else {
            return Err(KernelError::NoDevice);
        };
        // Linux rtnl_group_changelink: each device of the group
        for dev in net.devices().iter().filter(|d| d.group() == group) {
            do_setlink(
                &r,
                net,
                dev,
                tgt.as_ref().map(NetRef::passive),
                &ifm,
                &a,
                ext,
            )?;
        }
        return Ok(Done::Ok);
    }
    let Some(li) = &linkinfo else {
        return Err(KernelError::OperationNotSupported);
    };
    let Some(kind) = li.str(IFLA_INFO_KIND, 32)? else {
        return Err(KernelError::OperationNotSupported);
    };
    let tnet: &NetRef = tgt.as_ref().unwrap_or(net);
    match kind {
        "dummy" => create_dummy(&r, tnet, &ifm, &a, nl, ext)?,
        "veth" => create_veth(&r, net, tnet, veth_peer_tgt.as_ref(), &ifm, &a, li, nl, ext)?,
        _ => return Err(KernelError::OperationNotSupported),
    }
    Ok(Done::Ok)
}

/// RTM_DELLINK (Linux rtnl_dellink): delete virtual link(s) (`dummy`, `veth`).
/// Non-virtual devices (`lo`, hardware NICs) return `EOPNOTSUPP`.
fn dellink(sk: &NlSock, p: &[u8], ext: &ExtAck) -> Result<Done, KernelError> {
    let ifm = ifinfo(p)?;
    let a = Attrs::checked(&p[IFINFOMSG_LEN..], &policy::LINK, LIBERAL, ext)?;
    ensure_unique_netns(&a, ext)?;
    let tgt = link_get_net(&a)?;
    let net: &NetNamespace = tgt.as_deref().unwrap_or(sk.net());
    if ifm.index.cast_signed() < 0 {
        return Err(KernelError::InvalidArgument);
    }
    let specified = ifm.index != 0 || a.has(IFLA_IFNAME) || a.has(IFLA_ALT_IFNAME);
    let r = rtnl::lock();
    if specified {
        let dev = link_dev(net, &ifm, &a)?.ok_or(KernelError::NoDevice)?;
        if dev.link_kind().is_none() {
            return Err(KernelError::OperationNotSupported);
        }
        rtnl::unregister_netdevice(&r, &dev);
        drop(dev);
        return Ok(Done::Ok);
    }
    let Some(group) = a.u32(IFLA_GROUP)? else {
        return Err(KernelError::NoDevice);
    };
    // Linux rtnl_group_dellink: group 0 is the default group and cannot be
    // bulk-deleted; if any member in the group is non-deletable (no link_kind),
    // return EOPNOTSUPP without deleting any device.
    if group == 0 {
        return Err(KernelError::NotPermitted);
    }
    let devs: Vec<Arc<NetDevice>> = net
        .devices()
        .into_iter()
        .filter(|d| d.group() == group)
        .collect();
    if devs.is_empty() {
        return Err(KernelError::NoDevice);
    }
    if devs.iter().any(|d| d.link_kind().is_none()) {
        return Err(KernelError::OperationNotSupported);
    }
    for dev in devs {
        rtnl::unregister_netdevice(&r, &dev);
    }
    Ok(Done::Ok)
}

/// Resolve and validate the name of a newly created link in `net`.
fn resolve_new_name(
    net: &NetNamespace,
    req: Option<&str>,
    default_tmpl: &str,
) -> Result<alloc::string::String, KernelError> {
    use crate::net::vdev::dev_valid_name;
    let tmpl = match req {
        Some(n) if !n.is_empty() => n,
        _ => default_tmpl,
    };
    let name = if tmpl.contains("%d") {
        let allocated = net.dev_alloc_name(tmpl);
        if !dev_valid_name(&allocated) {
            return Err(KernelError::InvalidArgument);
        }
        allocated
    } else {
        if !dev_valid_name(tmpl) {
            return Err(KernelError::InvalidArgument);
        }
        if net.get_device(tmpl).is_some() {
            return Err(KernelError::AlreadyExists);
        }
        alloc::string::String::from(tmpl)
    };
    Ok(name)
}

/// Extract and validate `IFLA_ADDRESS` for link creation, or generate a random
/// locally-administered unicast Ethernet MAC address.
fn parse_create_mac(a: &Attrs<'_>) -> Result<[u8; 6], KernelError> {
    use crate::net::vdev::{eth_hw_addr_random, is_valid_ether_addr};
    let Some(b) = a.get(IFLA_ADDRESS) else {
        return Ok(eth_hw_addr_random());
    };
    if b.len() != ETH_ALEN {
        return Err(KernelError::InvalidArgument);
    }
    let mac = [b[0], b[1], b[2], b[3], b[4], b[5]];
    if !is_valid_ether_addr(&mac) {
        return Err(KernelError::AddressNotAvailable);
    }
    Ok(mac)
}

/// Validate and apply creation-time link attributes before registering `dev`.
fn apply_create_attrs(
    r: &RtnlGuard,
    net: &NetNamespace,
    dev: &NetDevice,
    a: &Attrs<'_>,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    validate_linkmsg(dev, a, ext)?;
    let assign = if a.has(IFLA_ADDRESS) {
        addr_assign::SET
    } else {
        addr_assign::RANDOM
    };
    dev.store_mac(&dev.mac(), assign);
    // Reject unsupported attributes matching do_setlink BEFORE registering,
    // so failed creation leaves no device behind (Linux rtnl_newlink_create).
    if let Some(m) = a.u32(IFLA_MASTER)?
        && m != 0
    {
        return Err(match net.dev_get_by_index(m) {
            Some(_) => KernelError::OperationNotSupported,
            None => KernelError::InvalidArgument,
        });
    }
    if a.u8(IFLA_CARRIER)?.is_some() {
        return Err(KernelError::OperationNotSupported);
    }
    if let Some(mtu) = a.u32(IFLA_MTU)? {
        let mtu = u32::try_from(mtu.cast_signed()).map_err(|_| KernelError::InvalidArgument)?;
        let (min, max) = dev.mtu_range();
        if mtu < min || (max != 0 && mtu > max) {
            return Err(KernelError::InvalidArgument);
        }
        dev.store_mtu(mtu);
    }
    if let Some(g) = a.u32(IFLA_GROUP)? {
        dev.set_group(r, g);
    }
    if let Some(al) = a.get(IFLA_IFALIAS) {
        dev_set_alias(r, dev, al)?;
    }
    if let Some(b) = a.get(IFLA_BROADCAST) {
        let mut bc = [0u8; ETH_ALEN];
        bc.copy_from_slice(b.get(..ETH_ALEN).ok_or(KernelError::InvalidArgument)?);
        dev.store_broadcast(&bc);
    }
    if let Some(q) = a.u32(IFLA_TXQLEN)? {
        dev.store_txqlen(q);
    }
    if let Some(t) = a.u8(IFLA_OPERSTATE)? {
        dev.set_operstate(r, t);
    }
    if let Some(m) = a.u8(IFLA_LINKMODE)? {
        dev.set_link_mode(m);
    }
    {
        use crate::net::device::gso;
        for (t, i) in [
            (IFLA_GSO_MAX_SIZE, gso::GSO_MAX_SIZE_I),
            (IFLA_GSO_MAX_SEGS, gso::GSO_MAX_SEGS_I),
            (IFLA_GRO_MAX_SIZE, gso::GRO_MAX_SIZE_I),
            (IFLA_GSO_IPV4_MAX_SIZE, gso::GSO_IPV4_MAX_SIZE_I),
            (IFLA_GRO_IPV4_MAX_SIZE, gso::GRO_IPV4_MAX_SIZE_I),
        ] {
            if let Some(v) = a.u32(t)? {
                gso_set(dev, i, v);
            }
        }
    }
    Ok(())
}

/// Apply a new link's flags (such as IFF_UP), then announce it once,
/// with them (Linux rtnl_configure_link)
fn configure_created_link(
    r: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    ifm: &IfInfo,
    nl: NlInfo,
) -> Result<(), KernelError> {
    let old = dev.admin_flags();
    if ifm.flags != 0 || ifm.change != 0 {
        let mut f = ifm.flags;
        if ifm.change != 0 {
            f = (f & ifm.change) | (dev.get_flags() & !ifm.change);
        }
        rtnl::change_flags(r, dev, f)?;
    }
    let data = fill_link(dev, RTM_NEWLINK, 0, nl.seq, nl.portid, !0);
    rtnl_notify(net, data, RTNLGRP_LINK, nl);
    rtnl::flags_changed(r, net, dev, old);
    Ok(())
}

/// Create and register a `dummy` link (Linux `dummy_link_ops`).
fn create_dummy(
    r: &RtnlGuard,
    tnet: &NetRef,
    ifm: &IfInfo,
    a: &Attrs<'_>,
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let mac = parse_create_mac(a)?;
    let name = resolve_new_name(tnet, a.str(IFLA_IFNAME, IFNAMSIZ)?, "dummy%d")?;
    let dev = crate::net::vdev::new_dummy(name, mac)?;
    apply_create_attrs(r, tnet, &dev, a, ext)?;
    tnet.passive()
        .register_device_at(r, Arc::clone(&dev), ifm.index)?;
    configure_created_link(r, tnet, &dev, ifm, nl)
        .inspect_err(|_| rtnl::unregister_netdevice(r, &dev))
}

/// Create and register a `veth` pair (Linux `veth_newlink`).
#[allow(clippy::too_many_arguments)]
fn create_veth(
    r: &RtnlGuard,
    src_net: &NetRef,
    tnet: &NetRef,
    peer_tgt: Option<&NetRef>,
    ifm: &IfInfo,
    a: &Attrs<'_>,
    li: &Attrs<'_>,
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    // Parse optional IFLA_INFO_DATA -> VETH_INFO_PEER (ifinfomsg + IFLA_*).
    let peer_raw: Option<&[u8]> = if let Some(data_bytes) = li.get(IFLA_INFO_DATA) {
        let data = Attrs::checked(data_bytes, &policy::VETH, LIBERAL, ext)?;
        data.get(VETH_INFO_PEER)
    } else {
        None
    };

    let (peer_ifm, peer_attrs) = if let Some(pr) = peer_raw {
        let pifm = ifinfo(pr)?;
        if pifm.index.cast_signed() < 0 {
            ext.msg("ifindex can't be negative");
            return Err(KernelError::InvalidArgument);
        }
        let pa = Attrs::checked(&pr[IFINFOMSG_LEN..], &policy::LINK, LIBERAL, ext)?;
        ensure_unique_netns(&pa, ext)?;
        (pifm, Some(pa))
    } else {
        (
            IfInfo {
                index: 0,
                flags: 0,
                change: 0,
            },
            None,
        )
    };

    // Linux rtnl_newlink_peer_net: when VETH_INFO_PEER is absent, the unnamed
    // peer inherits the primary's target namespace (`tnet`) and main link
    // attributes (except name and MAC); when VETH_INFO_PEER is present, the
    // peer defaults to `src_net` unless its own netns attribute is given.
    let peer_net: &NetRef = match (&peer_attrs, peer_tgt) {
        (Some(_), Some(pt)) => pt,
        (Some(_), None) => src_net,
        (None, _) => tnet,
    };

    let mac = parse_create_mac(a)?;
    let peer_mac = match &peer_attrs {
        Some(pa) => parse_create_mac(pa)?,
        None => crate::net::vdev::eth_hw_addr_random(),
    };

    let peer_req_name = match &peer_attrs {
        Some(pa) => pa.str(IFLA_IFNAME, IFNAMSIZ)?,
        None => None,
    };
    let peer_name = resolve_new_name(peer_net, peer_req_name, "veth%d")?;

    // Resolve primary name; if both ends share a namespace, avoid colliding
    // with the peer's chosen name (including when both use `veth%d`).
    let req_name = a.str(IFLA_IFNAME, IFNAMSIZ)?;
    let same_ns = core::ptr::eq(tnet.passive().as_ref(), peer_net.passive().as_ref());
    let name = {
        let candidate = resolve_new_name(tnet, req_name, "veth%d")?;
        if same_ns && candidate == peer_name {
            let tmpl = match req_name {
                Some(n) if !n.is_empty() => n,
                _ => "veth%d",
            };
            if let Some((pre, post)) = tmpl.split_once("%d") {
                let devs = tnet.devices();
                let alt = (0u32..)
                    .map(|i| alloc::format!("{}{}{}", pre, i, post))
                    .find(|n| n != &peer_name && devs.iter().all(|d| !d.name_eq(n)))
                    .ok_or(KernelError::AlreadyExists)?;
                if !crate::net::vdev::dev_valid_name(&alt) {
                    return Err(KernelError::InvalidArgument);
                }
                alt
            } else {
                return Err(KernelError::AlreadyExists);
            }
        } else {
            candidate
        }
    };

    // Validate requested ifindexes before registering either side so a busy
    // index leaves no orphaned device behind.
    if peer_ifm.index != 0 && peer_net.dev_get_by_index(peer_ifm.index).is_some() {
        return Err(KernelError::Busy);
    }
    if ifm.index != 0
        && (tnet.dev_get_by_index(ifm.index).is_some() || (same_ns && ifm.index == peer_ifm.index))
    {
        return Err(KernelError::Busy);
    }

    let (dev, peer) = crate::net::vdev::new_veth_pair(name, mac, peer_name, peer_mac)?;
    apply_create_attrs(r, tnet, &dev, a, ext)?;
    let peer_attr_src = peer_attrs.as_ref().unwrap_or(a);
    apply_create_attrs(r, peer_net, &peer, peer_attr_src, ext)?;

    // Register peer first, then primary (matching Linux veth_newlink),
    // rolling back peer cleanly if primary registration fails (e.g.
    // peer auto-allocated primary's requested ifindex -> EBUSY, Linux
    // veth_newlink err_register_dev).
    peer_net
        .passive()
        .register_device_at(r, Arc::clone(&peer), peer_ifm.index)?;
    if let Err(e) = tnet
        .passive()
        .register_device_at(r, Arc::clone(&dev), ifm.index)
    {
        let _ = dev.detach_peer();
        let _ = peer.detach_peer();
        rtnl::unregister_netdevice(r, &peer);
        return Err(e);
    }
    peer.linkwatch_init();
    dev.linkwatch_init();

    // A failure takes both ends down (Linux err_configure_peer,
    // rtnl_newlink_create's out_unregister)
    configure_created_link(r, peer_net, &peer, &peer_ifm, NlInfo::default())
        .and_then(|()| configure_created_link(r, tnet, &dev, ifm, nl))
        .inspect_err(|_| rtnl::unregister_netdevice(r, &dev))
}

/// Linux validate_linkmsg: hardware addresses at least the device's
/// length (6: hk links are Ethernet-like), GSO/GRO limits within the
/// device's TSO limits and GRO_MAX_SIZE, IFLA_AF_SPEC for AF_INET only
/// (Linux rtnl_af_lookup, EAFNOSUPPORT), its values as their policy says
fn validate_linkmsg(dev: &NetDevice, a: &Attrs<'_>, ext: &ExtAck) -> Result<(), KernelError> {
    use crate::net::device::gso;
    for t in [IFLA_ADDRESS, IFLA_BROADCAST] {
        if a.get(t).is_some_and(|b| b.len() < ETH_ALEN) {
            return Err(KernelError::InvalidArgument);
        }
    }
    let (tso_size, tso_segs) = dev.tso_max();
    let limits = [
        (IFLA_GSO_MAX_SIZE, tso_size, "too big gso_max_size"),
        (
            IFLA_GSO_MAX_SEGS,
            tso_segs.min(gso::GSO_MAX_SEGS),
            "too big gso_max_segs",
        ),
        (IFLA_GRO_MAX_SIZE, gso::GRO_MAX_SIZE, "too big gro_max_size"),
        (
            IFLA_GSO_IPV4_MAX_SIZE,
            tso_size,
            "too big gso_ipv4_max_size",
        ),
        (
            IFLA_GRO_IPV4_MAX_SIZE,
            gso::GRO_MAX_SIZE,
            "too big gro_ipv4_max_size",
        ),
    ];
    for (t, max, msg) in limits {
        if a.u32(t)?.is_some_and(|v| v > max) {
            ext.msg(msg);
            return Err(KernelError::InvalidArgument);
        }
    }
    if let Some(b) = a.get(IFLA_AF_SPEC) {
        for (af, b) in nested(b)? {
            if af == u16::from(AF_INET) {
                devconf::validate_link_af(b, ext)?;
            } else if af == u16::from(AF_INET6) {
                crate::net::inet6::rtnetlink::validate_link_af6(b)?;
            } else {
                return Err(KernelError::AddressFamilyNotSupported);
            }
        }
    }
    Ok(())
}

/// The (type, payload) attributes nested in `b` (Linux
/// nla_for_each_nested); EINVAL if malformed
fn nested(mut b: &[u8]) -> Result<Vec<(u16, &[u8])>, KernelError> {
    let mut v = Vec::new();
    while b.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([b[0], b[1]]));
        let ty = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff;
        if len < 4 || len > b.len() {
            return Err(KernelError::InvalidArgument);
        }
        v.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
        v.push((ty, &b[4..len]));
        b = &b[align(len).min(b.len())..];
    }
    Ok(v)
}

/// Change device `dev` as link request `a` asks (Linux do_setlink), in
/// Linux's order, each attribute applied or refused: an earlier one
/// stays applied when a later one fails, as in Linux. What hk devices
/// cannot do fails with the errno Linux gives for a device or driver
/// without it; a setting equal to the device's fixed value is a no-op.
#[allow(clippy::too_many_arguments)]
fn do_setlink(
    r: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    tgt: Option<&Arc<NetNamespace>>,
    ifm: &IfInfo,
    a: &Attrs<'_>,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    use KernelError::{InvalidArgument, OperationNotSupported};
    validate_linkmsg(dev, a, ext)?;
    let mut active_net: &NetNamespace = net;
    if let Some(t) = tgt
        && !dev.net_is(t)
    {
        let pat = a.str(IFLA_IFNAME, IFNAMSIZ)?;
        rtnl::dev_change_net_namespace(r, dev, t, pat)?;
        active_net = t;
    }
    // No ndo_set_config in hk drivers
    if a.has(IFLA_MAP) {
        return Err(OperationNotSupported);
    }
    // Length checked by validate_linkmsg
    if let Some(m) = a.get(IFLA_ADDRESS) {
        let m = m.first_chunk().ok_or(InvalidArgument)?;
        rtnl::dev_set_mac_address(r, active_net, dev, m)?;
    }
    if let Some(mtu) = a.u32(IFLA_MTU)? {
        // Linux do_setlink hands the u32 to an int parameter: above
        // INT_MAX it is negative and dev_set_mtu refuses it
        rtnl::dev_set_mtu(r, active_net, dev, mtu.cast_signed())?;
    }
    // Changes Linux announces once at the end (DO_SETLINK_NOTIFY ->
    // netdev_state_change)
    let mut notify = false;
    if let Some(g) = a.u32(IFLA_GROUP)? {
        dev.set_group(r, g);
        notify = true;
    }
    if ifm.index.cast_signed() > 0
        && let Some(n) = a.str(IFLA_IFNAME, IFNAMSIZ)?
        && !n.is_empty()
        && !dev.name_eq(n)
    {
        rtnl::dev_change_name(r, active_net, dev, n)?;
    }
    if let Some(al) = a.get(IFLA_IFALIAS) {
        dev_set_alias(r, dev, al)?;
        notify = true;
    }
    if let Some(b) = a.get(IFLA_BROADCAST) {
        // Length checked by validate_linkmsg; NETDEV_CHANGEADDR
        let mut bc = [0u8; ETH_ALEN];
        bc.copy_from_slice(b.get(..ETH_ALEN).ok_or(InvalidArgument)?);
        dev.store_broadcast(&bc);
        notify_link(active_net, dev, 0);
    }
    if ifm.flags != 0 || ifm.change != 0 {
        let mut f = ifm.flags;
        if ifm.change != 0 {
            f = (f & ifm.change) | (dev.get_flags() & !ifm.change);
        }
        rtnl::dev_change_flags(r, active_net, dev, f)?;
    }
    // Linux do_set_master: no device has a master; one named must
    // exist and take slaves (ndo_add_slave)
    if let Some(m) = a.u32(IFLA_MASTER)?
        && m != 0
    {
        return Err(match active_net.dev_get_by_index(m) {
            Some(_) => OperationNotSupported,
            None => InvalidArgument,
        });
    }
    if let Some(on) = a.u8(IFLA_CARRIER)? {
        dev.change_carrier(on != 0)?;
    }
    if let Some(q) = a.u32(IFLA_TXQLEN)? {
        // Linux dev_change_tx_queue_len: NETDEV_CHANGE_TX_QUEUE_LEN
        if q != dev.txqlen() {
            dev.store_txqlen(q);
            notify_link(active_net, dev, 0);
        }
    }
    {
        use crate::net::device::gso;
        for (t, i) in [
            (IFLA_GSO_MAX_SIZE, gso::GSO_MAX_SIZE_I),
            (IFLA_GSO_MAX_SEGS, gso::GSO_MAX_SEGS_I),
            (IFLA_GRO_MAX_SIZE, gso::GRO_MAX_SIZE_I),
            (IFLA_GSO_IPV4_MAX_SIZE, gso::GSO_IPV4_MAX_SIZE_I),
            (IFLA_GRO_IPV4_MAX_SIZE, gso::GRO_IPV4_MAX_SIZE_I),
        ] {
            if let Some(v) = a.u32(t)? {
                gso_set(dev, i, v);
            }
        }
    }
    // Operational state and link mode (Linux do_setlink:
    // set_operstate + link_mode)
    if let Some(t) = a.u8(IFLA_OPERSTATE)?
        && dev.set_operstate(r, t)
    {
        notify = true;
    }
    if let Some(m) = a.u8(IFLA_LINKMODE)?
        && dev.set_link_mode(m)
    {
        notify = true;
    }
    // The first VF entry decides (Linux do_setvfinfo: nothing to set is
    // EINVAL, anything needs an ndo_set_vf_*: no SR-IOV)
    if let Some(b) = a.get(IFLA_VFINFO_LIST)
        && let Some(&(ty, vf)) = nested(b)?.first()
    {
        if ty != IFLA_VF_INFO || nested(vf)?.is_empty() {
            return Err(InvalidArgument);
        }
        return Err(OperationNotSupported);
    }
    // No ndo_set_vf_port
    if a.has(IFLA_VF_PORTS) {
        return Err(OperationNotSupported);
    }
    if let Some(b) = a.get(IFLA_PORT_SELF) {
        nested(b)?;
        return Err(OperationNotSupported);
    }
    // Checked by validate_linkmsg
    for (af, b) in nested(a.get(IFLA_AF_SPEC).unwrap_or_default())? {
        if af == u16::from(AF_INET6) {
            crate::net::inet6::rtnetlink::set_link_af6(dev, b)?;
        } else {
            devconf::set_link_af(r, active_net, dev, b, ext)?;
        }
        notify = true;
    }
    // No device supports proto_down (Linux do_set_proto_down)
    if a.has(IFLA_PROTO_DOWN) || a.has(IFLA_PROTO_DOWN_REASON) {
        ext.msg("Protodown not supported by device");
        return Err(OperationNotSupported);
    }
    if let Some(b) = a.get(IFLA_XDP) {
        setlink_xdp(b, ext)?;
    }
    if notify {
        notify_link(active_net, dev, 0);
    }
    Ok(())
}

/// Set GSO/GRO limit `i`: a GSO or GRO size within the legacy limit
/// is the IPv4 one too (Linux netif_set_gso_max_size,
/// netif_set_gro_max_size)
fn gso_set(dev: &NetDevice, i: usize, v: u32) {
    use crate::net::device::gso;
    dev.store_gso(i, v);
    let v4 = match i {
        gso::GSO_MAX_SIZE_I if v <= gso::GSO_LEGACY_MAX_SIZE => gso::GSO_IPV4_MAX_SIZE_I,
        gso::GRO_MAX_SIZE_I if v <= gso::GRO_LEGACY_MAX_SIZE => gso::GRO_IPV4_MAX_SIZE_I,
        _ => return,
    };
    dev.store_gso(v4, v);
}

/// Linux dev_set_alias: EINVAL at IFALIASZ bytes or more, an empty one
/// clears it
fn dev_set_alias(r: &RtnlGuard, dev: &NetDevice, al: &[u8]) -> Result<(), KernelError> {
    let _ = r;
    if al.len() >= IFALIASZ {
        return Err(KernelError::InvalidArgument);
    }
    // Up to a NUL (Linux strscpy of the payload)
    let n = al.iter().position(|&c| c == 0).unwrap_or(al.len());
    let s = core::str::from_utf8(&al[..n]).map_err(|_| KernelError::InvalidArgument)?;
    let new = if s.is_empty() {
        None
    } else {
        // Bounded by IFALIASZ
        Some(Arc::<str>::from(s))
    };
    drop(dev.swap_ifalias(new));
    Ok(())
}

/// IFLA_XDP of a link request (Linux do_setlink): checked as Linux
/// does; attaching a program is not supported (no XDP)
fn setlink_xdp(b: &[u8], ext: &ExtAck) -> Result<(), KernelError> {
    let x = Attrs::checked(b, &policy::XDP, LIBERAL, ext)?;
    if x.has(IFLA_XDP_ATTACHED) || x.has(IFLA_XDP_PROG_ID) {
        return Err(KernelError::InvalidArgument);
    }
    let flags = x.u32(IFLA_XDP_FLAGS)?.unwrap_or(0);
    if flags & !XDP_FLAGS_MASK != 0 || (flags & XDP_FLAGS_MODES).count_ones() > 1 {
        return Err(KernelError::InvalidArgument);
    }
    if let Some(fd) = x.u32(IFLA_XDP_FD)? {
        let replace = flags & XDP_FLAGS_REPLACE != 0;
        if replace && !x.has(IFLA_XDP_EXPECTED_FD) {
            return Err(KernelError::InvalidArgument);
        }
        // A detach with nothing attached succeeds (Linux dev_xdp_attach:
        // new == old == NULL, the driver untouched), unless REPLACE
        // expects a program (EEXIST); hk attaches none (EOPNOTSUPP)
        if (fd as i32) >= 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let expected = x.u32(IFLA_XDP_EXPECTED_FD)?.map_or(-1, |e| e as i32);
        if replace && expected >= 0 {
            return Err(KernelError::AlreadyExists);
        }
    }
    Ok(())
}

/// RTM_NEWLINK message for `dev` (Linux rtnl_fill_ifinfo subset)
pub fn fill_link(dev: &NetDevice, ty: u16, flags: u16, seq: u32, pid: u32, change: u32) -> Vec<u8> {
    use crate::net::device::gso;
    let mut m = Msg::new(ty, flags, seq, pid);
    let mut h = [0u8; IFINFOMSG_LEN];
    h[0] = AF_UNSPEC;
    h[2..4].copy_from_slice(&dev.link().dev_type.to_ne_bytes());
    h[4..8].copy_from_slice(&dev.ifindex().to_ne_bytes());
    h[8..12].copy_from_slice(&dev.get_flags().to_ne_bytes());
    h[12..16].copy_from_slice(&change.to_ne_bytes());
    let (min_mtu, max_mtu) = dev.mtu_range();
    m.put(&h)
        .str(IFLA_IFNAME, &dev.name())
        .u32(IFLA_TXQLEN, dev.txqlen())
        .u8(IFLA_OPERSTATE, dev.operstate())
        .u8(IFLA_LINKMODE, dev.link_mode())
        .u32(IFLA_MTU, dev.mtu())
        .u32(IFLA_MIN_MTU, min_mtu)
        .u32(IFLA_MAX_MTU, max_mtu)
        .u32(IFLA_GROUP, dev.group())
        .u32(IFLA_PROMISCUITY, dev.promiscuity())
        .u32(IFLA_ALLMULTI, dev.allmulti())
        .u32(IFLA_NUM_TX_QUEUES, 1)
        .u32(IFLA_GSO_MAX_SEGS, dev.gso(gso::GSO_MAX_SEGS_I))
        .u32(IFLA_GSO_MAX_SIZE, dev.gso(gso::GSO_MAX_SIZE_I))
        .u32(IFLA_GRO_MAX_SIZE, dev.gso(gso::GRO_MAX_SIZE_I))
        .u32(IFLA_GSO_IPV4_MAX_SIZE, dev.gso(gso::GSO_IPV4_MAX_SIZE_I))
        .u32(IFLA_GRO_IPV4_MAX_SIZE, dev.gso(gso::GRO_IPV4_MAX_SIZE_I))
        .u32(IFLA_TSO_MAX_SIZE, dev.tso_max().0)
        .u32(IFLA_TSO_MAX_SEGS, dev.tso_max().1)
        .u32(IFLA_NUM_RX_QUEUES, 1)
        .u8(IFLA_CARRIER, u8::from(dev.carrier_ok()))
        .str(IFLA_QDISC, "noqueue")
        .u32(IFLA_CARRIER_CHANGES, dev.carrier_changes())
        .u8(IFLA_PROTO_DOWN, 0)
        .attr(IFLA_ADDRESS, &dev.mac())
        .attr(IFLA_BROADCAST, &dev.broadcast())
        .attr(IFLA_STATS64, &stats64(dev))
        .attr(IFLA_STATS, &stats32(dev));
    if let Some(al) = dev.ifalias() {
        m.str(IFLA_IFALIAS, &al);
    }
    let iflink = dev.iflink();
    if iflink != dev.ifindex() {
        m.u32(IFLA_LINK, iflink);
    }
    if let Some(kind) = dev.link_kind() {
        let off = m.nest_start(IFLA_LINKINFO);
        m.str(IFLA_INFO_KIND, kind);
        let _ = m.nest_end(off);
    }
    let perm = dev.perm_mac();
    if perm != [0; ETH_ALEN] {
        m.attr(IFLA_PERM_ADDRESS, &perm);
    }
    m.finish()
}

/// Counters in struct rtnl_link_stats64 order (25 x u64)
fn stats_vals(dev: &NetDevice) -> [u64; 25] {
    use crate::net::device::stat;
    let s = &dev.stats;
    let mut v = [0u64; 25];
    // rtnl_link_stats64 slots 0..=9 are stat 0..=9, rx_nohandler 23
    for (f, slot) in v.iter_mut().enumerate().take(stat::COLLISIONS + 1) {
        *slot = s.get(f);
    }
    v[23] = s.get(stat::RX_NOHANDLER);
    v
}

fn stats64(dev: &NetDevice) -> Vec<u8> {
    stats_vals(dev)
        .iter()
        .flat_map(|v| v.to_ne_bytes())
        .collect()
}

/// struct rtnl_link_stats (24 x u32)
fn stats32(dev: &NetDevice) -> Vec<u8> {
    stats_vals(dev)[..24]
        .iter()
        .flat_map(|&v| (v as u32).to_ne_bytes())
        .collect()
}

/// Announce a link change to RTNLGRP_LINK, `change` the flags that
/// changed (Linux rtmsg_ifinfo with no request: never echoed)
pub fn notify_link(net: &NetNamespace, dev: &NetDevice, change: u32) {
    let data = fill_link(dev, RTM_NEWLINK, 0, 0, 0, change);
    rtnl_notify(net, data, RTNLGRP_LINK, NlInfo::default());
}

/// RTM_DELLINK for an unregistered device (Linux
/// unregister_netdevice_many_notify's rtmsg_ifinfo, change ~0)
pub fn notify_dellink(net: &NetNamespace, dev: &NetDevice) {
    let data = fill_link(dev, RTM_DELLINK, 0, 0, 0, !0);
    rtnl_notify(net, data, RTNLGRP_LINK, NlInfo::default());
}

/// Send a notification to `group`, and back to the requester when it
/// asked (NLM_F_ECHO; Linux rtnl_notify -> nlmsg_notify)
pub fn rtnl_notify(net: &NetNamespace, data: Vec<u8>, group: u32, nl: NlInfo) {
    // Linux rtnl_notify(GFP_KERNEL): no lock held here
    let skb = kernel_skb(data, group);
    notify(net, NETLINK_ROUTE, skb, nl.portid, nl.report, Gfp::KERNEL);
}

/// A message of at most `size` bytes that `fill` writes
fn sized_msg(
    size: usize,
    fill: impl FnOnce(&mut NlBuf<'_>) -> Result<(), KernelError>,
) -> Result<Vec<u8>, KernelError> {
    let mut v = nlmsg_new(size).map_err(|_| KernelError::NoBufferSpace)?;
    fill(&mut NlBuf::new(&mut v, size))?;
    Ok(v)
}

/// `rtnl_notify` a message, or tell `group` that one is missing (Linux
/// rtnl_set_sk_err)
fn rtnl_announce(net: &NetNamespace, m: Result<Vec<u8>, KernelError>, group: u32, nl: NlInfo) {
    match m {
        Ok(v) => rtnl_notify(net, v, group, nl),
        Err(e) => super::set_err(net, NETLINK_ROUTE, group, e),
    }
}

/// struct ifaddrmsg fields
struct IfAddrMsg {
    prefixlen: u8,
    flags: u8,
    scope: u8,
    index: u32,
}

fn ifaddrmsg(p: &[u8]) -> Result<IfAddrMsg, KernelError> {
    if p.len() < IFADDRMSG_LEN {
        return Err(KernelError::InvalidArgument);
    }
    Ok(IfAddrMsg {
        prefixlen: p[1],
        flags: p[2],
        scope: p[3],
        index: u32::from_ne_bytes([p[4], p[5], p[6], p[7]]),
    })
}

/// Address dump filter (Linux inet_valid_dump_ifaddr_req when strict)
fn addr_dump_kind(
    net: &NetNamespace,
    family: u8,
    p: &[u8],
    strict: bool,
    flags: &mut u16,
) -> DumpKind {
    use KernelError::InvalidArgument as E;
    if !strict {
        return DumpKind::Addr(family, 0);
    }
    let Ok(ifm) = ifaddrmsg(p) else {
        return bad(E, "ipv4: Invalid header for address dump request");
    };
    if ifm.prefixlen != 0 || ifm.flags != 0 || ifm.scope != 0 {
        return bad(E, "ipv4: Invalid values in header for address dump request");
    }
    if ifm.index != 0 {
        *flags |= NLM_F_DUMP_FILTERED;
    }
    let ext = ExtAck::default();
    let level = DEPRECATED_STRICT;
    match Attrs::checked(&p[IFADDRMSG_LEN..], &policy::ADDR, level, &ext) {
        Err(e) => return DumpKind::Bad(e, ext.get_msg()),
        // No namespace ids: none is valid (Linux
        // rtnl_get_net_ns_capable failing)
        Ok(a) if a.has(IFA_TARGET_NETNSID) => {
            return bad(E, "ipv4: Invalid target network namespace id");
        }
        Ok(a) if (1..=IFA_MAX).any(|t| a.has(t)) => {
            return bad(E, "ipv4: Unsupported attribute in dump request");
        }
        Ok(_) => {}
    }
    if ifm.index != 0 && net.dev_get_by_index(ifm.index).is_none() {
        return DumpKind::Bad(KernelError::NoDevice, None);
    }
    DumpKind::Addr(family, ifm.index)
}

/// Largest address message (Linux inet_nlmsg_size): IFA_ADDRESS,
/// IFA_LOCAL, IFA_BROADCAST, IFA_LABEL, IFA_PROTO, IFA_FLAGS,
/// IFA_RT_PRIORITY, and IFA_CACHEINFO
const ADDR_NLMSG_SIZE: usize = msg_size(IFADDRMSG_LEN)
    + attr_size(4) * 3
    + attr_size(IFNAMSIZ)
    + attr_size(1)
    + attr_size(4)
    + attr_size(4)
    + attr_size(16);

/// An RTM_NEWADDR/DELADDR message in `nb` (Linux inet_fill_ifaddr):
/// EMSGSIZE, nothing left behind, if it does not fit
pub fn fill_addr(
    nb: &mut NlBuf<'_>,
    dev: &NetDevice,
    ifa: &InIfaddr,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let ifa_flags = ifa.flags();
    let mut h = [0u8; IFADDRMSG_LEN];
    h[0] = AF_INET;
    h[1] = ifa.prefixlen;
    // struct ifaddrmsg.ifa_flags holds the low byte
    h[2] = ifa_flags as u8;
    h[3] = ifa.scope;
    h[4..8].copy_from_slice(&dev.ifindex().to_ne_bytes());
    let m = nb.msg_put(ty, flags, seq, pid, &h)?;
    match addr_attrs(nb, ifa, ifa_flags) {
        Ok(()) => {
            nb.msg_end(m);
            Ok(())
        }
        Err(e) => {
            nb.msg_cancel(m);
            Err(e)
        }
    }
}

/// An address's attributes (inet_fill_ifaddr's nla_puts)
fn addr_attrs(nb: &mut NlBuf<'_>, ifa: &InIfaddr, flags: u32) -> Result<(), KernelError> {
    nb.put(IFA_ADDRESS, &ifa.address.to_be_bytes())?;
    nb.put(IFA_LOCAL, &ifa.local.to_be_bytes())?;
    if !ifa.broadcast.is_unspecified() {
        nb.put(IFA_BROADCAST, &ifa.broadcast.to_be_bytes())?;
    }
    // NUL-terminated (nla_put_string)
    let label_val = ifa.label();
    let label = label_val.as_str().as_bytes();
    let mut l = [0u8; IFNAMSIZ];
    l[..label.len()].copy_from_slice(label);
    nb.put(IFA_LABEL, &l[..=label.len()])?;
    let proto = ifa.proto();
    if proto != 0 {
        nb.put(IFA_PROTO, &[proto])?;
    }
    nb.put_u32(IFA_FLAGS, flags)?;
    let prio = ifa.rt_priority();
    if prio != 0 {
        nb.put_u32(IFA_RT_PRIORITY, prio)?;
    }
    // struct ifa_cacheinfo: preferred, valid, cstamp, tstamp
    let (pref, valid, cstamp, tstamp) = ifa.cacheinfo();
    let mut ci = [0u8; 16];
    ci[0..4].copy_from_slice(&pref.to_ne_bytes());
    ci[4..8].copy_from_slice(&valid.to_ne_bytes());
    ci[8..12].copy_from_slice(&cstamp.to_ne_bytes());
    ci[12..16].copy_from_slice(&tstamp.to_ne_bytes());
    nb.put(IFA_CACHEINFO, &ci)
}

/// Announce an address change to RTNLGRP_IPV4_IFADDR (Linux rtmsg_ifa:
/// a message sized first, then filled)
pub fn notify_addr(net: &NetNamespace, dev: &NetDevice, ifa: &InIfaddr, ty: u16, nl: NlInfo) {
    let m = sized_msg(ADDR_NLMSG_SIZE, |nb| {
        fill_addr(nb, dev, ifa, ty, 0, nl.seq, nl.portid)
    });
    rtnl_announce(net, m, RTNLGRP_IPV4_IFADDR, nl);
}

/// The attributes of an address request, read as Linux's
/// ifa_ipv4_policy validates them: every one before any other check
struct IfaAttrs<'a> {
    local: Option<Ipv4Addr>,
    address: Option<Ipv4Addr>,
    broadcast: Option<Ipv4Addr>,
    label: Option<&'a str>,
    flags: Option<u32>,
    /// IFA_CACHEINFO's (preferred, valid) lifetimes
    cacheinfo: Option<(u32, u32)>,
    rt_priority: Option<u32>,
    proto: Option<u8>,
}

fn ifa_attrs<'a>(a: &Attrs<'a>) -> Result<IfaAttrs<'a>, KernelError> {
    let cacheinfo = a.min(IFA_CACHEINFO, 16)?.map(|ci| {
        let w = |o: usize| u32::from_ne_bytes([ci[o], ci[o + 1], ci[o + 2], ci[o + 3]]);
        (w(0), w(4))
    });
    Ok(IfaAttrs {
        address: a.in_addr(IFA_ADDRESS)?,
        local: a.in_addr(IFA_LOCAL)?,
        label: a.str(IFA_LABEL, IFNAMSIZ)?,
        broadcast: a.in_addr(IFA_BROADCAST)?,
        cacheinfo,
        flags: a.u32(IFA_FLAGS)?,
        rt_priority: a.u32(IFA_RT_PRIORITY)?,
        proto: a.u8(IFA_PROTO)?,
    })
}

/// RTM_NEWADDR (Linux inet_rtm_newaddr, inet_validate_rtm)
fn newaddr(sk: &NlSock, h: &Hdr, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<Done, KernelError> {
    let ifm = ifaddrmsg(p)?;
    let a = Attrs::checked(&p[IFADDRMSG_LEN..], &policy::ADDR, LIBERAL, ext)?;
    let at = ifa_attrs(&a)?;
    if ifm.prefixlen > 32 {
        ext.msg("ipv4: Invalid prefix length");
        return Err(KernelError::InvalidArgument);
    }
    let Some(local) = at.local else {
        ext.msg("ipv4: Local address is not supplied");
        return Err(KernelError::InvalidArgument);
    };
    if let Some((prefered, valid)) = at.cacheinfo
        && (valid == 0 || prefered > valid)
    {
        ext.msg("ipv4: address lifetime invalid");
        return Err(KernelError::InvalidArgument);
    }
    if local.is_unspecified() {
        return Ok(Done::Ok);
    }
    let net = sk.net();
    let r = rtnl::lock();
    let Some(dev) = net.dev_get_by_index(ifm.index) else {
        ext.msg("ipv4: Device not found");
        return Err(KernelError::NoDevice);
    };
    ifaddr::devconf_setall(&dev);
    let mut ifa = InIfaddr::new(local, ifm.prefixlen, &dev.name());
    ifa.address = at.address.unwrap_or(local);
    ifa.set_flags(at.flags.unwrap_or(u32::from(ifm.flags)));
    let (pref, valid) = at
        .cacheinfo
        .unwrap_or((INFINITY_LIFE_TIME, INFINITY_LIFE_TIME));
    ifa.set_lifetime(pref, valid);
    ifa.scope = ifm.scope;
    if let Some(b) = at.broadcast {
        ifa.broadcast = b;
    }
    if let Some(l) = at.label {
        ifa.init_label(IfaLabel::new(l));
    }
    ifa.set_rt_priority(at.rt_priority.unwrap_or(0));
    ifa.set_proto(at.proto.unwrap_or(0));
    if ifaddr::find_matching_ifa(&dev, &ifa).is_none() {
        ifaddr::inet_insert_ifa(&r, net, &dev, ifa, nl, Some(ext))?;
    } else if h.flags & NLM_F_EXCL != 0 || h.flags & NLM_F_REPLACE == 0 {
        ext.msg("ipv4: Address already assigned");
        return Err(KernelError::AlreadyExists);
    } else {
        ifaddr::inet_replace_ifa(&r, net, &dev, &ifa, nl);
    }
    Ok(Done::Ok)
}

/// RTM_DELADDR (Linux inet_rtm_deladdr)
fn deladdr(sk: &NlSock, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<Done, KernelError> {
    let ifm = ifaddrmsg(p)?;
    let a = Attrs::checked(&p[IFADDRMSG_LEN..], &policy::ADDR, LIBERAL, ext)?;
    let at = ifa_attrs(&a)?;
    let (local, label, address) = (at.local, at.label, at.address);
    let net = sk.net();
    let r = rtnl::lock();
    let Some(dev) = net.dev_get_by_index(ifm.index) else {
        ext.msg("ipv4: Device not found");
        return Err(KernelError::NoDevice);
    };
    let victim = dev.in_dev().ifa_list.find(|x| {
        local.is_none_or(|l| l == x.local)
            && label.is_none_or(|l| l == x.label().as_str())
            && address.is_none_or(|ad| ifm.prefixlen == x.prefixlen && x.matches(ad))
    });
    let Some(ifa) = victim else {
        ext.msg("ipv4: Address not found");
        return Err(KernelError::AddressNotAvailable);
    };
    ifaddr::inet_del_ifa(&r, net, &dev, &ifa, nl);
    Ok(Done::Ok)
}

/// struct rtmsg fields
struct RtMsg {
    dst_len: u8,
    tos: u8,
    table: u8,
    protocol: u8,
    scope: u8,
    rtype: u8,
    flags: u32,
}

fn rtmsg(p: &[u8]) -> Result<RtMsg, KernelError> {
    if p.len() < RTMSG_LEN {
        return Err(KernelError::InvalidArgument);
    }
    Ok(RtMsg {
        dst_len: p[1],
        tos: p[3],
        table: p[4],
        protocol: p[5],
        scope: p[6],
        rtype: p[7],
        flags: u32::from_ne_bytes([p[8], p[9], p[10], p[11]]),
    })
}

/// Parse an `RTA_MULTIPATH` attribute payload into hop configs (Linux
/// `fib_get_nhs` / `fib_count_nexthops`).
fn parse_multipath(mut mp: &[u8], ext: &ExtAck) -> Result<Vec<FibNhCfg>, KernelError> {
    if mp.len() < RTNH_LEN {
        ext.msg("Invalid multipath nexthop configuration");
        return Err(KernelError::InvalidArgument);
    }
    let mut hops = Vec::new();
    while mp.len() >= RTNH_LEN {
        let rtnh_len = u16::from_ne_bytes([mp[0], mp[1]]) as usize;
        if rtnh_len < RTNH_LEN || rtnh_len > mp.len() {
            ext.msg("Invalid nexthop length in RTA_MULTIPATH");
            return Err(KernelError::InvalidArgument);
        }
        let flags = u32::from(mp[2]);
        let weight = u16::from(mp[3]) + 1;
        let ifindex = i32::from_ne_bytes([mp[4], mp[5], mp[6], mp[7]]);
        if ifindex < 0 {
            ext.msg("Invalid device index in RTA_MULTIPATH");
            return Err(KernelError::InvalidArgument);
        }
        let na = Attrs::parse(&mp[RTNH_LEN..rtnh_len], RTA_MAX)?.ext(ext);
        if na.has(RTA_MULTIPATH) || na.has(RTA_NH_ID) {
            ext.msg("Unsupported nested attribute in RTA_MULTIPATH");
            return Err(KernelError::InvalidArgument);
        }
        let gateway = na.in_addr(RTA_GATEWAY)?.filter(|g| !g.is_unspecified());
        hops.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
        hops.push(FibNhCfg {
            oif: ifindex as u32,
            gateway,
            weight,
            flags,
        });
        let step = align(rtnh_len);
        if step <= mp.len() {
            mp = &mp[step..];
        } else if rtnh_len == mp.len() {
            mp = &[];
        } else {
            ext.msg("Invalid nexthop alignment in RTA_MULTIPATH");
            return Err(KernelError::InvalidArgument);
        }
    }
    if !mp.is_empty() || hops.is_empty() {
        ext.msg("Invalid nexthop configuration - extra data after nexthops");
        return Err(KernelError::InvalidArgument);
    }
    Ok(hops)
}

/// Request -> fib config (Linux rtm_to_fib_config)
fn fib_config(h: &Hdr, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<FibConfig, KernelError> {
    let rtm = rtmsg(p)?;
    let a = Attrs::checked(&p[RTMSG_LEN..], &policy::ROUTE, LIBERAL, ext)?;
    let nh_id = a.u32(RTA_NH_ID)?.unwrap_or(0);
    let multipath = match a.get(RTA_MULTIPATH) {
        Some(mp) => parse_multipath(mp, ext)?,
        None => Vec::new(),
    };
    let cfg = FibConfig {
        table: a.u32(RTA_TABLE)?.unwrap_or(u32::from(rtm.table)),
        dst: a.in_addr(RTA_DST)?.unwrap_or_default(),
        dst_len: rtm.dst_len,
        tos: rtm.tos,
        rtype: rtm.rtype,
        scope: rtm.scope,
        protocol: rtm.protocol,
        priority: a.u32(RTA_PRIORITY)?.unwrap_or(0),
        prefsrc: a.in_addr(RTA_PREFSRC)?,
        gateway: a.in_addr(RTA_GATEWAY)?.filter(|g| !g.is_unspecified()),
        oif: a.u32(RTA_OIF)?.unwrap_or(0),
        nh_id,
        multipath,
        flags: rtm.flags & 0xff,
        nlflags: h.flags,
        nl,
    };
    if rtm.rtype > crate::net::uapi::RTN_MAX {
        ext.msg("Invalid route type");
        return Err(KernelError::InvalidArgument);
    }
    if cfg.dst_len > 32 {
        ext.msg("Invalid prefix length");
        return Err(KernelError::InvalidArgument);
    }
    if cfg.dst.0 & !ifaddr::inet_make_mask(cfg.dst_len).0 != 0 {
        ext.msg("Invalid prefix for given prefix length");
        return Err(KernelError::InvalidArgument);
    }
    Ok(cfg)
}

fn newroute(sk: &NlSock, h: &Hdr, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<Done, KernelError> {
    let cfg = fib_config(h, p, nl, ext)?;
    let r = rtnl::lock();
    fib::fib_table_insert(&r, sk.net(), &cfg)?;
    sk.net().fib.user_route(cfg.rtype);
    Ok(Done::Ok)
}

fn delroute(sk: &NlSock, h: &Hdr, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<Done, KernelError> {
    let cfg = fib_config(h, p, nl, ext)?;
    let r = rtnl::lock();
    fib::fib_table_delete(&r, sk.net(), &cfg)?;
    Ok(Done::Ok)
}

/// What a route dump lists (Linux struct fib_dump_filter); 0 is any
#[derive(Clone, Copy, Default)]
struct RouteFilter {
    table: u32,
    protocol: u8,
    rtype: u8,
    /// RTA_OIF
    oif: u32,
}

impl RouteFilter {
    /// Linux fn_trie_dump_leaf's tests
    fn matches(&self, e: &FibEntry) -> bool {
        (self.protocol == 0 || e.protocol == self.protocol)
            && (self.rtype == 0 || e.rtype as u8 == self.rtype)
            && (self.oif == 0 || e.uses_oif(self.oif))
    }
}

/// Route dump request (Linux inet_dump_fib): a lenient one may only ask
/// for prefixes, which IPv4 has none of
fn route_dump_kind(
    net: &NetNamespace,
    family: u8,
    p: &[u8],
    strict: bool,
    flags: &mut u16,
) -> DumpKind {
    let rtm_flags = rtmsg(p).map_or(0, |r| r.flags);
    if !strict {
        return if rtm_flags & RTM_F_PREFIX != 0 {
            DumpKind::Empty
        } else {
            DumpKind::Route(family, RouteFilter::default())
        };
    }
    let ext = ExtAck::default();
    let rf = match fib_dump_req(net, p, &ext) {
        Ok(rf) => rf,
        Err(e) => return DumpKind::Bad(e, ext.get_msg()),
    };
    // Exceptions, all that RTM_F_CLONED leaves, are never listed, so
    // every strict dump is a filtered one
    *flags |= NLM_F_DUMP_FILTERED;
    if rtm_flags & RTM_F_PREFIX != 0 {
        return DumpKind::Empty;
    }
    if rf.table != 0 && family == AF_INET && !net.fib.has_table(rf.table) {
        return bad(KernelError::NotFound, "ipv4: FIB table does not exist");
    }
    if rtm_flags & RTM_F_CLONED != 0 {
        return DumpKind::Empty;
    }
    DumpKind::Route(family, rf)
}

/// Strict route dump request (Linux ip_valid_fib_dump_req)
fn fib_dump_req(net: &NetNamespace, p: &[u8], ext: &ExtAck) -> Result<RouteFilter, KernelError> {
    use KernelError::InvalidArgument as E;
    let Ok(rtm) = rtmsg(p) else {
        ext.msg("Invalid header for FIB dump request");
        return Err(E);
    };
    // p[2]: rtm_src_len
    if rtm.dst_len != 0 || p[2] != 0 || rtm.tos != 0 || rtm.scope != 0 {
        ext.msg("Invalid values in header for FIB dump request");
        return Err(E);
    }
    if rtm.flags & !(RTM_F_CLONED | RTM_F_PREFIX) != 0 {
        ext.msg("Invalid flags for FIB dump request");
        return Err(E);
    }
    let a = Attrs::checked(&p[RTMSG_LEN..], &policy::ROUTE, DEPRECATED_STRICT, ext)?;
    let mut rf = RouteFilter {
        table: u32::from(rtm.table),
        protocol: rtm.protocol,
        rtype: rtm.rtype,
        oif: 0,
    };
    for t in (1..=RTA_MAX).filter(|&t| a.has(t)) {
        match t {
            RTA_TABLE => rf.table = a.u32(t)?.unwrap_or(0),
            RTA_OIF => {
                rf.oif = a.u32(t)?.unwrap_or(0);
                net.dev_get_by_index(rf.oif).ok_or(KernelError::NoDevice)?;
            }
            _ => {
                ext.msg("Unsupported attribute in dump request");
                return Err(E);
            }
        }
    }
    Ok(rf)
}

/// Compute buffer size for one route message (Linux `fib_nlmsg_size`).
fn route_nlmsg_size(e: &FibEntry) -> usize {
    // RTA_TABLE, _DST, _PRIORITY, _PREFSRC, _GATEWAY, _OIF, _NH_ID
    let base = msg_size(RTMSG_LEN) + attr_size(4) * 7;
    let nh_count = if let Some(ref nh) = e.nh_obj {
        match nh.kind().as_ref() {
            NhKind::Single(_) => 1,
            NhKind::Group(g) => g.members.len(),
        }
    } else {
        e.nexthops.len()
    };
    if nh_count > 1 {
        // struct rtnexthop + optional RTA_GATEWAY
        let per_hop = RTNH_LEN + attr_size(4);
        base.saturating_add(attr_size(nh_count.saturating_mul(per_hop)))
    } else {
        base
    }
}

/// An RTM_NEWROUTE/DELROUTE message for a FIB entry in `nb` (Linux
/// fib_dump_info): EMSGSIZE, nothing left behind, if it does not fit
pub fn fill_route(
    nb: &mut NlBuf<'_>,
    e: &FibEntry,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    fill_route_tb(nb, e, e.table, ty, flags, seq, pid)
}

/// [`fill_route`] reporting table `tb` (Linux fib_rt_info tb_id)
fn fill_route_tb(
    nb: &mut NlBuf<'_>,
    e: &FibEntry,
    tb: u32,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let mut rflags = e.flags;
    if e.dead() {
        rflags |= RTNH_F_DEAD;
    }
    let mut rtype = e.rtype as u8;
    if let Some(ref nh) = e.nh_obj {
        if nh.is_blackhole() {
            rtype = RouteType::Blackhole as u8;
        }
        if let NhKind::Single(ref s) = *nh.kind() {
            rflags |= nh.flags();
            rflags |= s.dev.as_ref().map_or(0, |d| carrier_flags(d));
        }
    } else if e.nexthops.len() == 1 {
        rflags |= e.nexthops[0].shown_flags();
    }
    let table8 = u8::try_from(tb).unwrap_or(RT_TABLE_COMPAT);
    let mut h = [0u8; RTMSG_LEN];
    h[0] = AF_INET;
    h[1] = e.dst_len;
    h[3] = e.tos;
    h[4] = table8;
    h[5] = e.protocol;
    h[6] = e.scope;
    h[7] = rtype;
    h[8..12].copy_from_slice(&rflags.to_ne_bytes());
    let m = nb.msg_put(ty, flags, seq, pid, &h)?;
    match route_attrs(nb, e, tb) {
        Ok(()) => {
            nb.msg_end(m);
            Ok(())
        }
        Err(err) => {
            nb.msg_cancel(m);
            Err(err)
        }
    }
}

/// The flags a nexthop object through `dev` is shown with for its
/// carrier
fn carrier_flags(dev: &NetDevice) -> u32 {
    crate::net::inet::fib::linkdown_flags(dev, !dev.carrier_ok())
}

/// Append one `struct rtnexthop` (plus optional nested `RTA_GATEWAY`) to `nb`.
fn put_rtnh(
    nb: &mut NlBuf<'_>,
    oif: u32,
    gw: Option<Ipv4Addr>,
    weight: u32,
    flags: u32,
) -> Result<(), KernelError> {
    let rtnh_len = (RTNH_LEN + if gw.is_some() { attr_size(4) } else { 0 }) as u16;
    let hops = weight.saturating_sub(1).min(255) as u8;
    let mut hd = [0u8; RTNH_LEN];
    hd[0..2].copy_from_slice(&rtnh_len.to_ne_bytes());
    hd[2] = flags as u8;
    hd[3] = hops;
    hd[4..8].copy_from_slice(&(oif as i32).to_ne_bytes());
    nb.put_raw(&hd)?;
    if let Some(g) = gw {
        nb.put(RTA_GATEWAY, &g.to_be_bytes())?;
    }
    Ok(())
}

/// A route's attributes (fib_dump_info's nla_puts)
fn route_attrs(nb: &mut NlBuf<'_>, e: &FibEntry, tb: u32) -> Result<(), KernelError> {
    nb.put_u32(RTA_TABLE, tb)?;
    if e.dst_len != 0 {
        nb.put(RTA_DST, &e.dst.to_be_bytes())?;
    }
    if e.priority != 0 {
        nb.put_u32(RTA_PRIORITY, e.priority)?;
    }
    if let Some(s) = e.prefsrc {
        nb.put(RTA_PREFSRC, &s.to_be_bytes())?;
    }
    if let Some(ref nh) = e.nh_obj {
        nb.put_u32(RTA_NH_ID, nh.id)?;
        // Linux default `sysctl_nexthop_compat_mode = 1`: emit resolved
        // oif/gateway or RTA_MULTIPATH alongside RTA_NH_ID.
        let kind = nh.kind();
        match kind.as_ref() {
            NhKind::Single(s) => {
                if !s.blackhole {
                    if let Some(g) = s.gateway {
                        nb.put(RTA_GATEWAY, &g.to_be_bytes())?;
                    }
                    if let Some(ref dev) = s.dev {
                        nb.put_u32(RTA_OIF, dev.ifindex())?;
                    }
                }
            }
            NhKind::Group(grp) => {
                if grp.members.len() == 1 {
                    let m = &grp.members[0];
                    if let NhKind::Single(ref s) = *m.nh.kind()
                        && !s.blackhole
                    {
                        if let Some(g) = s.gateway {
                            nb.put(RTA_GATEWAY, &g.to_be_bytes())?;
                        }
                        if let Some(ref dev) = s.dev {
                            nb.put_u32(RTA_OIF, dev.ifindex())?;
                        }
                    }
                } else if grp.members.len() > 1 {
                    let nest = nb.nest_start(RTA_MULTIPATH)?;
                    for m in &grp.members {
                        if let NhKind::Single(ref s) = *m.nh.kind()
                            && let Some(ref dev) = s.dev
                        {
                            let mut mf = m.nh.flags();
                            if m.nh.is_dead() {
                                mf |= RTNH_F_DEAD;
                            }
                            mf |= carrier_flags(dev);
                            put_rtnh(nb, dev.ifindex(), s.gateway, m.weight, mf)?;
                        }
                    }
                    nb.nest_end(nest)?;
                }
            }
        }
        return Ok(());
    }
    if e.nexthops.len() > 1 {
        let nest = nb.nest_start(RTA_MULTIPATH)?;
        for nh in &e.nexthops {
            let nf = nh.shown_flags();
            put_rtnh(nb, nh.oif(), nh.gateway, u32::from(nh.weight), nf)?;
        }
        nb.nest_end(nest)?;
    } else if let Some(nh) = e.nexthops.first() {
        if let Some(g) = nh.gateway {
            nb.put(RTA_GATEWAY, &g.to_be_bytes())?;
        }
        nb.put_u32(RTA_OIF, nh.oif())?;
    }
    Ok(())
}

/// A route as one message in a buffer of its own (sized first, Linux
/// nlmsg_new(fib_nlmsg_size)); EMSGSIZE if no attribute holds its hops
fn route_msg(e: &FibEntry, ty: u16, seq: u32, pid: u32) -> Result<Vec<u8>, KernelError> {
    let sz = route_nlmsg_size(e);
    sized_msg(sz, |nb| fill_route(nb, e, ty, 0, seq, pid))
}

/// Announce a route change to RTNLGRP_IPV4_ROUTE (Linux rtmsg_fib)
pub fn notify_route(net: &NetNamespace, e: &FibEntry, ty: u16, nl: NlInfo) {
    let m = route_msg(e, ty, nl.seq, nl.portid);
    rtnl_announce(net, m, RTNLGRP_IPV4_ROUTE, nl);
}

/// Linux `INVALID_UID`: default UID for input route lookups (`RTA_IIF != 0`)
/// when `RTA_UID` is omitted (Linux `inet_rtm_getroute`).
const INVALID_UID: u32 = u32::MAX;

/// The flow of a route get request (Linux inet_rtm_getroute's fl4):
/// tos/dscp, mark, uid (the caller's for output or INVALID_UID for input
/// unless given), protocol (UDP unless given; only TCP, UDP, ICMP) and ports
fn getroute_key(
    rtm: &RtMsg,
    a: &Attrs<'_>,
    iif: u32,
    ext: &ExtAck,
) -> Result<route::OutKey, KernelError> {
    const IPPROTO_ICMP: u8 = 1;
    const IPPROTO_TCP: u8 = 6;
    const IPPROTO_UDP: u8 = 17;
    const INET_DSCP_MASK: u8 = 0xfc;
    let proto = a.u8(RTA_IP_PROTO)?.unwrap_or(IPPROTO_UDP);
    if !matches!(proto, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_ICMP) {
        // Linux rtm_getroute_parse_ip_proto
        ext.msg("Unsupported ip proto");
        return Err(KernelError::OperationNotSupported);
    }
    let port = |t| -> Result<u16, KernelError> {
        Ok(a.min(t, 2)?.map_or(0, |p| u16::from_be_bytes([p[0], p[1]])))
    };
    Ok(route::OutKey {
        tos: rtm.tos & INET_DSCP_MASK,
        mark: a.u32(RTA_MARK)?.unwrap_or(0),
        uid: match a.u32(RTA_UID)? {
            Some(u) => u,
            None if iif != 0 => INVALID_UID,
            None => crate::task::current::current_cred().uid,
        },
        proto,
        sport: port(RTA_SPORT)?,
        dport: port(RTA_DPORT)?,
        anysrc: false,
    })
}

/// The table a route get reports: the one looked up only with
/// RTM_F_LOOKUP_TABLE, else main (Linux inet_rtm_getroute)
fn lookup_table(flags: u32, hit: u32) -> u32 {
    if flags & RTM_F_LOOKUP_TABLE != 0 {
        hit
    } else {
        RT_TABLE_MAIN
    }
}

/// RTM_GETROUTE for one destination ("ip route get"; Linux inet_rtm_getroute,
/// supporting both output routes and `RTA_IIF` input route simulation)
fn getroute(sk: &NlSock, h: &Hdr, p: &[u8], ext: &ExtAck) -> Result<Done, KernelError> {
    let rtm = rtmsg(p)?;
    let a = Attrs::checked(&p[RTMSG_LEN..], &policy::ROUTE, LIBERAL, ext)?;
    let iif = a.u32(RTA_IIF)?.unwrap_or(0);
    let dst = a.in_addr(RTA_DST)?.unwrap_or_default();
    let src = a.in_addr(RTA_SRC)?.unwrap_or_default();
    let oif = a.u32(RTA_OIF)?.unwrap_or(0);
    let k = getroute_key(&rtm, &a, iif, ext)?;
    let net = sk.net();
    if iif != 0 {
        let rt = crate::net::inet::rt_input::input_key(net, dst, src, iif, &k)?;
        let tb = lookup_table(rtm.flags, rt.table);
        if rtm.flags & RTM_F_FIB_MATCH != 0 {
            let e = rt.fi.ok_or(KernelError::HostUnreachable)?;
            let sz = route_nlmsg_size(&e);
            let mut v = nlmsg_new(sz)?;
            let mut nb = NlBuf::new(&mut v, sz);
            fill_route_tb(&mut nb, &e, tb, RTM_NEWROUTE, 0, h.seq, sk.portid())?;
            reply(sk, v);
            return Ok(Done::Ok);
        }
        let tos = rt.fi.as_ref().map_or(0, |e| e.tos);
        reply(
            sk,
            fill_rt(&rt, tb, src, tos, k.mark, iif, k.uid, h.seq, sk.portid()),
        );
        return Ok(Done::Ok);
    }
    if rtm.flags & RTM_F_FIB_MATCH != 0 {
        // The flow the output lookup sees (Linux the same fl4)
        let key = FlowKey {
            daddr: dst,
            saddr: src,
            oif,
            iif: route::LOOPBACK_IFINDEX,
            tos: k.tos,
            mark: k.mark,
            uid: k.uid,
            proto: k.proto,
            sport: k.sport,
            dport: k.dport,
            ..Default::default()
        };
        let e = net.fib.lookup(&key)?;
        let tb = lookup_table(rtm.flags, e.table);
        let sz = route_nlmsg_size(&e);
        let mut v = nlmsg_new(sz)?;
        let mut nb = NlBuf::new(&mut v, sz);
        fill_route_tb(&mut nb, &e, tb, RTM_NEWROUTE, 0, h.seq, sk.portid())?;
        reply(sk, v);
        return Ok(Done::Ok);
    }
    let rt = route::output_key(net, dst, src, oif, &k)?;
    let table = lookup_table(rtm.flags, rt.table);
    let tos = rt.fi.as_ref().map_or(0, |e| e.tos);
    reply(
        sk,
        fill_rt(&rt, table, src, tos, k.mark, 0, k.uid, h.seq, sk.portid()),
    );
    Ok(Done::Ok)
}

/// RTM_NEWROUTE answer for a route lookup, reporting `table`, `tos`, `mark`,
/// `iif` (for input routes), and `uid` (Linux `rt_fill_info`)
#[allow(clippy::too_many_arguments)]
fn fill_rt(
    rt: &route::Rtable,
    table: u32,
    src: Ipv4Addr,
    tos: u8,
    mark: u32,
    iif: u32,
    uid: u32,
    seq: u32,
    pid: u32,
) -> Vec<u8> {
    let mut m = Msg::new(RTM_NEWROUTE, 0, seq, pid);
    let mut hd = [0u8; RTMSG_LEN];
    hd[0] = AF_INET;
    hd[1] = 32;
    hd[2] = if src.is_unspecified() { 0 } else { 32 };
    hd[3] = tos;
    hd[4] = u8::try_from(table).unwrap_or(RT_TABLE_COMPAT);
    hd[7] = rt.rtype as u8;
    hd[8..12].copy_from_slice(&RTM_F_CLONED.to_ne_bytes());
    m.put(&hd)
        .u32(RTA_TABLE, table)
        .attr(RTA_DST, &rt.daddr.to_be_bytes());
    if !src.is_unspecified() {
        m.attr(RTA_SRC, &src.to_be_bytes());
    }
    m.u32(RTA_OIF, rt.dev.ifindex());
    if iif == 0 && !rt.saddr.is_unspecified() && rt.saddr != src {
        m.attr(RTA_PREFSRC, &rt.saddr.to_be_bytes());
    }
    if let Some(g) = rt.gateway {
        m.attr(RTA_GATEWAY, &g.to_be_bytes());
    }
    if mark != 0 {
        m.u32(RTA_MARK, mark);
    }
    if uid != INVALID_UID {
        m.u32(RTA_UID, uid);
    }
    if iif != 0 {
        m.u32(RTA_IIF, iif);
    }
    m.attr(RTA_CACHEINFO, &[0u8; 32]);
    m.finish()
}

/// Dump filter for `RTM_GETNEXTHOP` (`NLM_F_DUMP`).
#[derive(Clone, Copy, Default)]
struct NhFilter {
    family: u8,
    oif: u32,
    groups_only: bool,
}

impl NhFilter {
    fn matches(&self, nh: &Nexthop) -> bool {
        let kind = nh.kind();
        if self.groups_only && !kind.is_group() {
            return false;
        }
        match kind.as_ref() {
            NhKind::Group(_) => self.family == AF_UNSPEC && self.oif == 0,
            NhKind::Single(e) => {
                if self.family != AF_UNSPEC && e.family != self.family {
                    return false;
                }
                if self.oif != 0 && e.dev.as_ref().is_none_or(|d| d.ifindex() != self.oif) {
                    return false;
                }
                true
            }
        }
    }
}

/// Decoded `struct nhmsg`.
struct NhMsg {
    family: u8,
    scope: u8,
    protocol: u8,
    resvd: u8,
    flags: u32,
}

fn nhmsg(p: &[u8]) -> Result<NhMsg, KernelError> {
    if p.len() < NHMSG_LEN {
        return Err(KernelError::InvalidArgument);
    }
    Ok(NhMsg {
        family: p[0],
        scope: p[1],
        protocol: p[2],
        resvd: p[3],
        flags: u32::from_ne_bytes([p[4], p[5], p[6], p[7]]),
    })
}

/// The members and weights of `NHA_GROUP`, an array of `struct
/// nexthop_grp` (Linux nh_check_attr_group): as many as it holds
fn parse_nh_group(data: &[u8], ext: &ExtAck) -> Result<Vec<(u32, u32)>, KernelError> {
    let bad = |m| {
        ext.msg(m);
        Err(KernelError::InvalidArgument)
    };
    if data.is_empty() || !data.len().is_multiple_of(NH_GRP_LEN) {
        return bad("Invalid length for nexthop group attribute");
    }
    let mut out = Vec::new();
    out.try_reserve_exact(data.len() / NH_GRP_LEN)
        .map_err(|_| KernelError::OutOfMemory)?;
    for chunk in data.as_chunks::<NH_GRP_LEN>().0 {
        let id = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let w_lo = u32::from(chunk[4]);
        let w_hi = u32::from(chunk[5]);
        let resvd2 = u16::from_ne_bytes([chunk[6], chunk[7]]);
        if resvd2 != 0 {
            return bad("Reserved field in nexthop_grp must be 0");
        }
        let weight = ((w_hi << 8) | w_lo) + 1;
        if weight > u32::from(u16::MAX) {
            return bad("Invalid value for weight");
        }
        if id == 0 {
            return bad("Invalid nexthop id");
        }
        out.push((id, weight));
    }
    Ok(out)
}

/// `RTM_NEWNEXTHOP` (Linux `rtm_new_nexthop`).
fn newnexthop(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<Done, KernelError> {
    let nhm = nhmsg(p)?;
    if nhm.resvd != 0 || nhm.scope != 0 {
        ext.msg("Invalid values in ancillary header");
        return Err(KernelError::InvalidArgument);
    }
    if nhm.flags & !RTNH_F_ONLINK != 0 {
        ext.msg("Invalid nexthop flags in ancillary header");
        return Err(KernelError::InvalidArgument);
    }
    let a = Attrs::checked(&p[NHMSG_LEN..], &policy::NH_NEW, STRICT, ext)?;
    let id = a.u32(NHA_ID)?.unwrap_or(0);

    if a.has(NHA_FDB) {
        ext.msg("FDB nexthops are not supported");
        return Err(KernelError::OperationNotSupported);
    }

    let cfg = if let Some(grp_data) = a.get(NHA_GROUP) {
        if nhm.family != AF_UNSPEC {
            ext.msg("Invalid family for group");
            return Err(KernelError::InvalidArgument);
        }
        if a.has(NHA_BLACKHOLE) || a.has(NHA_OIF) || a.has(NHA_GATEWAY) || nhm.flags != 0 {
            ext.msg("Invalid attributes for nexthop group");
            return Err(KernelError::InvalidArgument);
        }
        let grp_type = a.u16(NHA_GROUP_TYPE)?.unwrap_or(NEXTHOP_GRP_TYPE_MPATH);
        if grp_type != NEXTHOP_GRP_TYPE_MPATH {
            ext.msg("Unsupported nexthop group type");
            return Err(KernelError::OperationNotSupported);
        }
        let members = parse_nh_group(grp_data, ext)?;
        NhConfig {
            id,
            family: AF_UNSPEC,
            protocol: nhm.protocol,
            flags: 0,
            nlflags: h.flags,
            oif: None,
            gateway: None,
            blackhole: false,
            group: Some(members),
            nl,
        }
    } else if a.has(NHA_BLACKHOLE) {
        match nhm.family {
            AF_INET => {}
            AF_INET6 => return Err(KernelError::AddressFamilyNotSupported),
            _ => {
                ext.msg("Invalid address family");
                return Err(KernelError::InvalidArgument);
            }
        }
        if a.has(NHA_OIF) || a.has(NHA_GATEWAY) || a.has(NHA_GROUP_TYPE) {
            ext.msg("Blackhole attribute can not be used with gateway or oif");
            return Err(KernelError::InvalidArgument);
        }
        NhConfig {
            id,
            family: nhm.family,
            protocol: nhm.protocol,
            flags: nhm.flags,
            nlflags: h.flags,
            oif: None,
            gateway: None,
            blackhole: true,
            group: None,
            nl,
        }
    } else {
        match nhm.family {
            AF_INET => {}
            AF_INET6 => return Err(KernelError::AddressFamilyNotSupported),
            _ => {
                ext.msg("Invalid address family");
                return Err(KernelError::InvalidArgument);
            }
        }
        if a.has(NHA_GROUP_TYPE) {
            return Err(KernelError::InvalidArgument);
        }
        let Some(oif) = a.u32(NHA_OIF)? else {
            ext.msg("Device attribute required for non-blackhole nexthops");
            return Err(KernelError::InvalidArgument);
        };
        let gateway = match a.get(NHA_GATEWAY) {
            Some(b) => {
                if b.len() != 4 {
                    ext.msg("Invalid gateway");
                    return Err(KernelError::InvalidArgument);
                }
                Some(Ipv4Addr::from_be_bytes([b[0], b[1], b[2], b[3]]))
            }
            None => None,
        };
        if gateway.is_none() && nhm.flags & RTNH_F_ONLINK != 0 {
            ext.msg("ONLINK flag can not be set for nexthop without a gateway");
            return Err(KernelError::InvalidArgument);
        }
        NhConfig {
            id,
            family: AF_INET,
            protocol: nhm.protocol,
            flags: nhm.flags,
            nlflags: h.flags,
            oif: Some(oif),
            gateway,
            blackhole: false,
            group: None,
            nl,
        }
    };

    let r = rtnl::lock();
    nexthop::nexthop_add(&r, sk.net(), &cfg)?;
    Ok(Done::Ok)
}

/// Validate `RTM_DELNEXTHOP` / single `RTM_GETNEXTHOP` header and `NHA_ID`.
fn nh_valid_get_del(p: &[u8], pol: &'static Policy, ext: &ExtAck) -> Result<u32, KernelError> {
    let nhm = nhmsg(p)?;
    if nhm.protocol != 0 || nhm.resvd != 0 || nhm.scope != 0 || nhm.flags != 0 {
        ext.msg("Invalid values in header");
        return Err(KernelError::InvalidArgument);
    }
    let a = Attrs::checked(&p[NHMSG_LEN..], pol, STRICT, ext)?;
    let id = match a.u32(NHA_ID)? {
        Some(id) if id != 0 => id,
        _ => {
            ext.msg("Invalid nexthop id");
            return Err(KernelError::InvalidArgument);
        }
    };
    Ok(id)
}

/// `RTM_DELNEXTHOP` (Linux `rtm_del_nexthop`).
fn delnexthop(sk: &NlSock, p: &[u8], nl: NlInfo, ext: &ExtAck) -> Result<Done, KernelError> {
    let id = nh_valid_get_del(p, &policy::NH_DEL, ext)?;
    let r = rtnl::lock();
    nexthop::nexthop_del(&r, sk.net(), id, nl)?;
    Ok(Done::Ok)
}

/// Single `RTM_GETNEXTHOP` (Linux `rtm_get_nexthop`).
fn getnexthop(sk: &NlSock, h: &Hdr, p: &[u8], ext: &ExtAck) -> Result<Done, KernelError> {
    let id = nh_valid_get_del(p, &policy::NH_GET, ext)?;
    let nh = sk.net().nexthops.find(id).ok_or(KernelError::NotFound)?;
    let sz = nexthop_nlmsg_size(&nh);
    let mut v = nlmsg_new(sz)?;
    let mut nb = NlBuf::new(&mut v, sz);
    fill_nexthop(&mut nb, &nh, RTM_NEWNEXTHOP, 0, h.seq, sk.portid())?;
    reply(sk, v);
    Ok(Done::Ok)
}

/// `RTM_GETNEXTHOP` dump filter (Linux `rtm_dump_nexthop`).
fn nexthop_dump_kind(p: &[u8], family: u8, flags: &mut u16) -> DumpKind {
    if p.len() < NHMSG_LEN {
        return DumpKind::Nexthop(NhFilter {
            family,
            oif: 0,
            groups_only: false,
        });
    }
    let ext = ExtAck::default();
    let parse = || -> Result<NhFilter, KernelError> {
        let nhm = nhmsg(p)?;
        if nhm.protocol != 0 || nhm.resvd != 0 || nhm.scope != 0 || nhm.flags != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let a = Attrs::checked(&p[NHMSG_LEN..], &policy::NH_DUMP, STRICT, &ext)?;
        if a.has(NHA_MASTER) {
            // No VRF masters: impossible family yields an empty dump
            return Ok(NhFilter {
                family: 255,
                oif: 0,
                groups_only: false,
            });
        }
        Ok(NhFilter {
            family: nhm.family,
            oif: a.u32(NHA_OIF)?.unwrap_or(0),
            groups_only: a.has(NHA_GROUPS),
        })
    };
    match parse() {
        Ok(nf) => {
            if nf.oif != 0 || nf.groups_only || nf.family != AF_UNSPEC {
                *flags |= NLM_F_DUMP_FILTERED;
            }
            DumpKind::Nexthop(nf)
        }
        Err(e) => DumpKind::Bad(e, ext.get_msg()),
    }
}

/// Size of one `RTM_NEWNEXTHOP` / `RTM_DELNEXTHOP` message.
fn nexthop_nlmsg_size(nh: &Nexthop) -> usize {
    let base = msg_size(NHMSG_LEN) + attr_size(4) * 4;
    match nh.kind().as_ref() {
        NhKind::Single(_) => base,
        NhKind::Group(g) => base
            .saturating_add(attr_size(2))
            .saturating_add(attr_size(g.members.len().saturating_mul(NH_GRP_LEN))),
    }
}

/// Serialize one nexthop object into `nb` (Linux `nh_fill_node`).
fn fill_nexthop(
    nb: &mut NlBuf<'_>,
    nh: &Nexthop,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let kind = nh.kind();
    let (family, scope) = match kind.as_ref() {
        NhKind::Group(_) => (AF_UNSPEC, 0),
        NhKind::Single(e) => (e.family, if e.blackhole { 0 } else { e.scope }),
    };
    let mut h = [0u8; NHMSG_LEN];
    h[0] = family;
    h[1] = scope;
    h[2] = nh.protocol();
    h[3] = 0;
    h[4..8].copy_from_slice(&nh.flags().to_ne_bytes());
    let m = nb.msg_put(ty, flags, seq, pid, &h)?;
    let res = (|| -> Result<(), KernelError> {
        nb.put_u32(NHA_ID, nh.id)?;
        match kind.as_ref() {
            NhKind::Group(g) => {
                nb.put_u16(NHA_GROUP_TYPE, NEXTHOP_GRP_TYPE_MPATH)?;
                let nest = nb.nest_start(NHA_GROUP)?;
                for mem in &g.members {
                    let w = mem.weight.saturating_sub(1);
                    let mut rec = [0u8; NH_GRP_LEN];
                    rec[0..4].copy_from_slice(&mem.nh.id.to_ne_bytes());
                    rec[4] = (w & 0xff) as u8;
                    rec[5] = ((w >> 8) & 0xff) as u8;
                    nb.put_raw(&rec)?;
                }
                nb.nest_end(nest)?;
                nb.put_u32(NHA_OP_FLAGS, NHA_OP_FLAG_RESP_GRP_RESVD_0)?;
            }
            NhKind::Single(e) => {
                if e.blackhole {
                    nb.put(NHA_BLACKHOLE, &[])?;
                } else {
                    if let Some(ref dev) = e.dev {
                        nb.put_u32(NHA_OIF, dev.ifindex())?;
                    }
                    if let Some(gw) = e.gateway {
                        nb.put(NHA_GATEWAY, &gw.to_be_bytes())?;
                    }
                }
            }
        }
        Ok(())
    })();
    match res {
        Ok(()) => {
            nb.msg_end(m);
            Ok(())
        }
        Err(err) => {
            nb.msg_cancel(m);
            Err(err)
        }
    }
}

/// Announce a nexthop change to `RTNLGRP_NEXTHOP` (Linux `nexthop_notify`).
pub fn notify_nexthop(net: &NetNamespace, nh: &Nexthop, ty: u16, nl: NlInfo) {
    let m = sized_msg(nexthop_nlmsg_size(nh), |nb| {
        fill_nexthop(nb, nh, ty, 0, nl.seq, nl.portid)
    });
    rtnl_announce(net, m, RTNLGRP_NEXTHOP, nl);
}
