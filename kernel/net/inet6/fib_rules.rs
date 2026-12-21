//! IPv6 policy routing rules (Linux `net/ipv6/fib6_rules.c`).
//!
//! Each namespace starts with Linux's two default IPv6 rules:
//! - priority 0 -> `RT_TABLE_LOCAL` (255)
//! - priority 32766 (`0x7ffe`) -> `RT_TABLE_MAIN` (254)
//!
//! Rules support source/destination prefixes, iif/oif names, fwmark/mask,
//! UID ranges, IP protocol, sport/dport, DSCP, flowlabel/mask,
//! `suppress_prefixlen`, `suppress_ifgroup`, `FIB_RULE_INVERT`, and
//! `FR_ACT_{TO_TBL,GOTO,NOP,BLACKHOLE,UNREACHABLE,PROHIBIT}`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering::Relaxed};

use crate::net::NetNamespace;
use crate::net::device::NetDevice;
use crate::net::fib_rules::{
    FIB_RULE_IIF_DETACHED, FIB_RULE_INVERT, FIB_RULE_OIF_DETACHED, FR_ACT_BLACKHOLE, FR_ACT_GOTO,
    FR_ACT_NOP, FR_ACT_PROHIBIT, FR_ACT_TO_TBL, FR_ACT_UNREACHABLE, FRA_DPORT_MASK,
    FRA_DPORT_RANGE, FRA_DSCP, FRA_DSCP_MASK, FRA_DST, FRA_FLOWLABEL, FRA_FLOWLABEL_MASK,
    FRA_FWMARK, FRA_FWMASK, FRA_GOTO, FRA_IIFNAME, FRA_IP_PROTO, FRA_OIFNAME, FRA_PRIORITY,
    FRA_PROTOCOL, FRA_SPORT_MASK, FRA_SPORT_RANGE, FRA_SRC, FRA_SUPPRESS_IFGROUP,
    FRA_SUPPRESS_PREFIXLEN, FRA_TABLE, FRA_UID_RANGE, PortRange,
};
use crate::net::inet::fib::{NLM_F_EXCL, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTPROT_KERNEL};
use crate::net::inet::ifaddr::IFNAMSIZ;
use crate::net::inet6::route::Flowi6;
use crate::net::ipv6::Ipv6Addr;
use crate::net::netlink::attr::{Attrs, NlBuf, nlmsg_new};
use crate::net::rtnl::RtnlGuard;
use crate::sync::rcu::{RcuHead, RcuReadGuard};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use crate::util::list::Link;
use crate::util::rculist::{RcuIter, RcuList};

/// Multicast group (`RTNLGRP_IPV6_RULE`).
pub const RTNLGRP_IPV6_RULE: u32 = 19;

const AF_INET6: u8 = 10;
const RT_TABLE_COMPAT: u8 = 252;
const UID_UNSET: (u32, u32) = (0, u32::MAX);
const INET_DSCP_MASK: u8 = 0xfc;

/// One IPv6 policy routing rule (Linux `struct fib6_rule`).
pub struct Fib6Rule {
    pub pref: u32,
    pub table: u32,
    pub action: u8,
    pub flags: u32,
    pub proto: u8,
    pub src: Ipv6Addr,
    pub src_len: u8,
    pub dst: Ipv6Addr,
    pub dst_len: u8,
    pub dscp: u8,
    pub dscp_mask: u8,
    pub flowlabel: u32,
    pub flowlabel_mask: u32,
    pub iifname: [u8; IFNAMSIZ],
    pub oifname: [u8; IFNAMSIZ],
    pub iifindex: AtomicI32,
    pub oifindex: AtomicI32,
    pub mark: u32,
    pub mark_mask: u32,
    pub target: u32,
    pub uid_range: (u32, u32),
    pub ip_proto: u8,
    pub sport: PortRange,
    pub dport: PortRange,
    pub sport_mask: u16,
    pub dport_mask: u16,
    pub suppress_prefixlen: i32,
    pub suppress_ifgroup: i32,
    link: Link,
    rcu: RcuHead,
}

crate::adapter!(pub Fib6RuleList, Fib6Rule, link);
crate::rcu_head!(Fib6Rule, rcu);

fn name_str(buf: &[u8; IFNAMSIZ]) -> &str {
    let n = buf.iter().position(|&b| b == 0).unwrap_or(IFNAMSIZ);
    core::str::from_utf8(&buf[..n]).unwrap_or("")
}

fn store_name(dst: &mut [u8; IFNAMSIZ], s: &str) {
    dst.fill(0);
    let n = s.len().min(IFNAMSIZ - 1);
    dst[..n].copy_from_slice(&s.as_bytes()[..n]);
}

impl Fib6Rule {
    pub fn default_rule(pref: u32, table: u32) -> Self {
        Self {
            pref,
            table,
            action: FR_ACT_TO_TBL,
            flags: 0,
            proto: RTPROT_KERNEL,
            src: Ipv6Addr::UNSPECIFIED,
            src_len: 0,
            dst: Ipv6Addr::UNSPECIFIED,
            dst_len: 0,
            dscp: 0,
            dscp_mask: 0,
            flowlabel: 0,
            flowlabel_mask: 0,
            iifname: [0; IFNAMSIZ],
            oifname: [0; IFNAMSIZ],
            iifindex: AtomicI32::new(0),
            oifindex: AtomicI32::new(0),
            mark: 0,
            mark_mask: 0,
            target: 0,
            uid_range: UID_UNSET,
            ip_proto: 0,
            sport: PortRange::default(),
            dport: PortRange::default(),
            sport_mask: 0,
            dport_mask: 0,
            suppress_prefixlen: -1,
            suppress_ifgroup: -1,
            link: Link::new(),
            rcu: RcuHead::new(),
        }
    }

    pub fn matches(&self, fl: &Flowi6) -> bool {
        let mut ok = true;
        if self.src_len != 0 && !fl.saddr.prefix_eq(self.src, self.src_len) {
            ok = false;
        }
        if ok && self.dst_len != 0 && !fl.daddr.prefix_eq(self.dst, self.dst_len) {
            ok = false;
        }
        let iif = self.iifindex.load(Relaxed);
        if ok && iif != 0 && iif as u32 != fl.iif {
            ok = false;
        }
        let oif = self.oifindex.load(Relaxed);
        if ok && oif != 0 && oif as u32 != fl.oif {
            ok = false;
        }
        if ok && (self.mark ^ fl.mark) & self.mark_mask != 0 {
            ok = false;
        }
        if ok && (fl.uid < self.uid_range.0 || fl.uid > self.uid_range.1) {
            ok = false;
        }
        if ok && self.ip_proto != 0 && self.ip_proto != fl.proto {
            ok = false;
        }
        if ok
            && self.dscp_mask != 0
            && ((fl.tclass & INET_DSCP_MASK) ^ self.dscp) & self.dscp_mask != 0
        {
            ok = false;
        }
        if ok
            && self.flowlabel_mask != 0
            && (fl.flowlabel ^ self.flowlabel) & self.flowlabel_mask != 0
        {
            ok = false;
        }
        if ok
            && (!self.sport.matches(self.sport_mask, fl.sport)
                || !self.dport.matches(self.dport_mask, fl.dport))
        {
            ok = false;
        }
        if self.flags & FIB_RULE_INVERT != 0 {
            !ok
        } else {
            ok
        }
    }

    pub fn suppresses(&self, prefixlen: u8, dev: Option<&NetDevice>) -> bool {
        if i32::from(prefixlen) <= self.suppress_prefixlen {
            return true;
        }
        self.suppress_ifgroup != -1
            && dev.is_some_and(|d| d.group() as i32 == self.suppress_ifgroup)
    }

    fn same_spec(&self, o: &Self) -> bool {
        self.action == o.action
            && self.table == o.table
            && self.flags == o.flags
            && self.src == o.src
            && self.src_len == o.src_len
            && self.dst == o.dst
            && self.dst_len == o.dst_len
            && self.mark == o.mark
            && self.mark_mask == o.mark_mask
            && self.iifname == o.iifname
            && self.oifname == o.oifname
            && self.uid_range == o.uid_range
            && self.ip_proto == o.ip_proto
            && self.dscp == o.dscp
            && self.dscp_mask == o.dscp_mask
            && self.flowlabel == o.flowlabel
            && self.flowlabel_mask == o.flowlabel_mask
            && self.sport == o.sport
            && self.sport_mask == o.sport_mask
            && self.dport == o.dport
            && self.dport_mask == o.dport_mask
            && self.suppress_prefixlen == o.suppress_prefixlen
            && self.suppress_ifgroup == o.suppress_ifgroup
            && self.target == o.target
    }

    /// Serialize this rule into `nb` without heap allocation (RCU-safe).
    pub fn fill_into(
        &self,
        nb: &mut NlBuf<'_>,
        msg_type: u16,
        nlflags: u16,
        seq: u32,
        portid: u32,
    ) -> Result<(), KernelError> {
        let mut h = [0u8; 12];
        h[0] = AF_INET6;
        h[1] = self.dst_len;
        h[2] = self.src_len;
        h[3] = self.dscp;
        h[4] = if self.table < 256 {
            self.table as u8
        } else {
            RT_TABLE_COMPAT
        };
        h[7] = self.action;
        let mut flags = self.flags;
        if self.iifname[0] != 0 && self.iifindex.load(Relaxed) == -1 {
            flags |= FIB_RULE_IIF_DETACHED;
        }
        if self.oifname[0] != 0 && self.oifindex.load(Relaxed) == -1 {
            flags |= FIB_RULE_OIF_DETACHED;
        }
        h[8..12].copy_from_slice(&flags.to_ne_bytes());

        let m = nb.msg_put(msg_type, nlflags, seq, portid, &h)?;
        let res = (|| -> Result<(), KernelError> {
            nb.put_u32(FRA_TABLE, self.table)?;
            nb.put_u32(FRA_PRIORITY, self.pref)?;
            if self.dst_len != 0 {
                nb.put(FRA_DST, &self.dst.octets())?;
            }
            if self.src_len != 0 {
                nb.put(FRA_SRC, &self.src.octets())?;
            }
            if self.iifname[0] != 0 {
                nb.put_str(FRA_IIFNAME, name_str(&self.iifname))?;
            }
            if self.oifname[0] != 0 {
                nb.put_str(FRA_OIFNAME, name_str(&self.oifname))?;
            }
            if self.mark != 0 || self.mark_mask != 0 {
                nb.put_u32(FRA_FWMARK, self.mark)?;
                if self.mark_mask != 0 && self.mark_mask != u32::MAX {
                    nb.put_u32(FRA_FWMASK, self.mark_mask)?;
                }
            }
            if self.suppress_prefixlen != -1 {
                nb.put_u32(FRA_SUPPRESS_PREFIXLEN, self.suppress_prefixlen as u32)?;
            }
            if self.suppress_ifgroup != -1 {
                nb.put_u32(FRA_SUPPRESS_IFGROUP, self.suppress_ifgroup as u32)?;
            }
            if self.action == FR_ACT_GOTO {
                nb.put_u32(FRA_GOTO, self.target)?;
            }
            if self.proto != 0 {
                nb.put(FRA_PROTOCOL, &[self.proto])?;
            }
            if self.ip_proto != 0 {
                nb.put(FRA_IP_PROTO, &[self.ip_proto])?;
            }
            if self.uid_range != UID_UNSET {
                let mut u = [0u8; 8];
                u[0..4].copy_from_slice(&self.uid_range.0.to_ne_bytes());
                u[4..8].copy_from_slice(&self.uid_range.1.to_ne_bytes());
                nb.put(FRA_UID_RANGE, &u)?;
            }
            if self.dscp_mask != 0 {
                nb.put(FRA_DSCP, &[self.dscp >> 2])?;
                if self.dscp_mask != INET_DSCP_MASK {
                    nb.put(FRA_DSCP_MASK, &[self.dscp_mask >> 2])?;
                }
            }
            if self.flowlabel_mask != 0 {
                nb.put_u32(FRA_FLOWLABEL, self.flowlabel.to_be())?;
                nb.put_u32(FRA_FLOWLABEL_MASK, self.flowlabel_mask.to_be())?;
            }
            if self.sport != PortRange::default() {
                let mut pr = [0u8; 4];
                pr[0..2].copy_from_slice(&self.sport.start.to_ne_bytes());
                pr[2..4].copy_from_slice(&self.sport.end.to_ne_bytes());
                nb.put(FRA_SPORT_RANGE, &pr)?;
                if self.sport_mask != u16::MAX {
                    nb.put_u16(FRA_SPORT_MASK, self.sport_mask)?;
                }
            }
            if self.dport != PortRange::default() {
                let mut pr = [0u8; 4];
                pr[0..2].copy_from_slice(&self.dport.start.to_ne_bytes());
                pr[2..4].copy_from_slice(&self.dport.end.to_ne_bytes());
                nb.put(FRA_DPORT_RANGE, &pr)?;
                if self.dport_mask != u16::MAX {
                    nb.put_u16(FRA_DPORT_MASK, self.dport_mask)?;
                }
            }
            Ok(())
        })();
        match res {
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

    /// Serialize this rule as a `struct fib_rule_hdr` + attributes.
    pub fn fill_nlmsg(
        &self,
        msg_type: u16,
        seq: u32,
        portid: u32,
        nlflags: u16,
    ) -> Result<Vec<u8>, KernelError> {
        let cap = 512;
        let mut buf = nlmsg_new(cap)?;
        let mut nb = NlBuf::new(&mut buf, cap);
        self.fill_into(&mut nb, msg_type, nlflags, seq, portid)?;
        Ok(buf)
    }
}

/// Outcome of evaluating a rule step.
pub enum RuleAction {
    Table(u32),
    Error(KernelError),
}

/// Per-namespace IPv6 rule list.
pub struct Fib6Rules {
    list: RcuList<Fib6RuleList>,
    pub custom: AtomicBool,
}

impl Fib6Rules {
    pub fn new() -> Result<Self, KernelError> {
        let list = RcuList::new();
        list.push_back(try_arc(Fib6Rule::default_rule(0, RT_TABLE_LOCAL))?);
        list.push_back(try_arc(Fib6Rule::default_rule(0x7ffe, RT_TABLE_MAIN))?);
        Ok(Self {
            list,
            custom: AtomicBool::new(false),
        })
    }

    pub fn iter<'a>(&'a self, g: &'a RcuReadGuard) -> RcuIter<'a, Fib6RuleList> {
        self.list.iter(g)
    }

    pub fn snapshot(&self) -> Vec<Arc<Fib6Rule>> {
        self.list.snapshot()
    }

    /// Walk rules in priority order, invoking `try_table(rule, table_id)` on each
    /// matching `FR_ACT_TO_TBL` rule until one yields `Some(res)`.
    pub fn lookup<T>(
        &self,
        fl: &Flowi6,
        mut try_table: impl FnMut(&Fib6Rule, u32) -> Option<T>,
    ) -> Result<Option<T>, KernelError> {
        let g = crate::sync::rcu::read_lock();
        let mut jump_to: Option<u32> = None;
        for r in self.list.iter(&g) {
            if let Some(target) = jump_to {
                if r.pref < target {
                    continue;
                }
                jump_to = None;
            }
            if !r.matches(fl) {
                continue;
            }
            match r.action {
                FR_ACT_TO_TBL => {
                    if let Some(hit) = try_table(r, r.table) {
                        return Ok(Some(hit));
                    }
                }
                FR_ACT_GOTO => {
                    if r.target > r.pref {
                        jump_to = Some(r.target);
                    }
                }
                FR_ACT_NOP => continue,
                FR_ACT_UNREACHABLE => return Err(KernelError::NetworkUnreachable),
                FR_ACT_PROHIBIT => return Err(KernelError::PermissionDenied),
                FR_ACT_BLACKHOLE => return Err(KernelError::InvalidArgument),
                _ => return Err(KernelError::InvalidArgument),
            }
        }
        Ok(None)
    }

    /// Update `iifindex`/`oifindex` when a device registers.
    pub fn attach(&self, dev: &NetDevice) {
        let name = dev.name();
        let idx = dev.ifindex() as i32;
        let g = crate::sync::rcu::read_lock();
        for r in self.list.iter(&g) {
            if r.iifname[0] != 0 && name_str(&r.iifname) == &*name {
                r.iifindex.store(idx, Relaxed);
            }
            if r.oifname[0] != 0 && name_str(&r.oifname) == &*name {
                r.oifindex.store(idx, Relaxed);
            }
        }
    }

    /// Detach `iifindex`/`oifindex` when a device unregisters.
    pub fn detach(&self, dev: &NetDevice) {
        let idx = dev.ifindex() as i32;
        let g = crate::sync::rcu::read_lock();
        for r in self.list.iter(&g) {
            if r.iifindex.load(Relaxed) == idx {
                r.iifindex.store(-1, Relaxed);
            }
            if r.oifindex.load(Relaxed) == idx {
                r.oifindex.store(-1, Relaxed);
            }
        }
    }

    /// Parse a netlink rule payload (`struct fib_rule_hdr` + attrs) into a `Fib6Rule`.
    pub fn parse_nl(net: &NetNamespace, payload: &[u8]) -> Result<(Fib6Rule, bool), KernelError> {
        let hdr = payload.get(..12).ok_or(KernelError::InvalidArgument)?;
        let dst_len = hdr[1];
        let src_len = hdr[2];
        let tos = hdr[3];
        let hdr_table = hdr[4];
        let action = hdr[7];
        let flags = u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        if dst_len > 128 || src_len > 128 {
            return Err(KernelError::InvalidArgument);
        }
        let tb = Attrs::parse(&payload[12..], 30)?;
        let mut r = Fib6Rule::default_rule(0, 0);
        r.action = action;
        r.flags = flags & FIB_RULE_INVERT;
        r.dst_len = dst_len;
        r.src_len = src_len;
        r.table = tb.u32(FRA_TABLE)?.unwrap_or(u32::from(hdr_table));
        let has_pref = tb.has(FRA_PRIORITY);
        r.pref = tb.u32(FRA_PRIORITY)?.unwrap_or(0);
        if dst_len != 0 {
            r.dst = tb
                .in6_addr(FRA_DST)?
                .unwrap_or(Ipv6Addr::UNSPECIFIED)
                .prefix(dst_len);
        }
        if src_len != 0 {
            r.src = tb
                .in6_addr(FRA_SRC)?
                .unwrap_or(Ipv6Addr::UNSPECIFIED)
                .prefix(src_len);
        }
        if let Some(s) = tb.str(FRA_IIFNAME, IFNAMSIZ)? {
            store_name(&mut r.iifname, s);
            let idx = net.get_device(s).map(|d| d.ifindex() as i32).unwrap_or(-1);
            r.iifindex.store(idx, Relaxed);
        }
        if let Some(s) = tb.str(FRA_OIFNAME, IFNAMSIZ)? {
            store_name(&mut r.oifname, s);
            let idx = net.get_device(s).map(|d| d.ifindex() as i32).unwrap_or(-1);
            r.oifindex.store(idx, Relaxed);
        }
        if let Some(m) = tb.u32(FRA_FWMARK)? {
            r.mark = m;
            r.mark_mask = tb.u32(FRA_FWMASK)?.unwrap_or(u32::MAX);
        } else if let Some(mm) = tb.u32(FRA_FWMASK)? {
            r.mark_mask = mm;
        }
        if let Some(sp) = tb.u32(FRA_SUPPRESS_PREFIXLEN)? {
            r.suppress_prefixlen = sp as i32;
        }
        if let Some(sg) = tb.u32(FRA_SUPPRESS_IFGROUP)? {
            r.suppress_ifgroup = sg as i32;
        }
        if let Some(t) = tb.u32(FRA_GOTO)? {
            r.target = t;
        }
        if let Some(p) = tb.u8(FRA_PROTOCOL)? {
            r.proto = p;
        }
        if let Some(ip) = tb.u8(FRA_IP_PROTO)? {
            r.ip_proto = ip;
        }
        if let Some(d) = tb.u8(FRA_DSCP)? {
            if d > 63 {
                return Err(KernelError::InvalidArgument);
            }
            r.dscp = d << 2;
            r.dscp_mask = tb
                .u8(FRA_DSCP_MASK)?
                .map(|m| (m << 2) & INET_DSCP_MASK)
                .unwrap_or(INET_DSCP_MASK);
        } else if tos != 0 {
            r.dscp = tos & INET_DSCP_MASK;
            r.dscp_mask = INET_DSCP_MASK;
        }
        if let Some(fl) = tb.u32(FRA_FLOWLABEL)? {
            let v = u32::from_be(fl);
            if v > 0x000f_ffff {
                return Err(KernelError::InvalidArgument);
            }
            r.flowlabel = v;
            r.flowlabel_mask = tb
                .u32(FRA_FLOWLABEL_MASK)?
                .map(|m| u32::from_be(m) & 0x000f_ffff)
                .unwrap_or(0x000f_ffff);
        }
        if let Some(p) = tb.get(FRA_UID_RANGE)
            && p.len() >= 8
        {
            let s = u32::from_ne_bytes([p[0], p[1], p[2], p[3]]);
            let e = u32::from_ne_bytes([p[4], p[5], p[6], p[7]]);
            if s > e {
                return Err(KernelError::InvalidArgument);
            }
            r.uid_range = (s, e);
        }
        if let Some(p) = tb.get(FRA_SPORT_RANGE)
            && p.len() >= 4
        {
            r.sport = PortRange {
                start: u16::from_ne_bytes([p[0], p[1]]),
                end: u16::from_ne_bytes([p[2], p[3]]),
            };
            r.sport_mask = tb.u16(FRA_SPORT_MASK)?.unwrap_or(u16::MAX);
        }
        if let Some(p) = tb.get(FRA_DPORT_RANGE)
            && p.len() >= 4
        {
            r.dport = PortRange {
                start: u16::from_ne_bytes([p[0], p[1]]),
                end: u16::from_ne_bytes([p[2], p[3]]),
            };
            r.dport_mask = tb.u16(FRA_DPORT_MASK)?.unwrap_or(u16::MAX);
        }
        Ok((r, has_pref))
    }

    /// Add an IPv6 rule under RTNL.
    pub fn add(
        &self,
        _rtnl: &RtnlGuard,
        mut rule: Fib6Rule,
        has_pref: bool,
        nlflags: u16,
    ) -> Result<Arc<Fib6Rule>, KernelError> {
        if rule.action == 0 {
            return Err(KernelError::InvalidArgument);
        }
        if !has_pref {
            // Linux default priority: just before the first non-zero rule.
            let g = crate::sync::rcu::read_lock();
            let next = self
                .list
                .iter(&g)
                .find(|r| r.pref > 0)
                .map(|r| r.pref.saturating_sub(1))
                .unwrap_or(0x7ffd);
            rule.pref = next;
        }
        if nlflags & NLM_F_EXCL != 0
            && self
                .list
                .find(|r| r.pref == rule.pref && r.same_spec(&rule))
                .is_some()
        {
            return Err(KernelError::AlreadyExists);
        }
        let arc = try_arc(rule)?;
        let pref = arc.pref;
        self.list.insert_before(Arc::clone(&arc), |r| pref < r.pref);
        self.custom.store(true, Relaxed);
        Ok(arc)
    }

    /// Delete an IPv6 rule under RTNL.
    pub fn del(
        &self,
        _rtnl: &RtnlGuard,
        spec: &Fib6Rule,
        has_pref: bool,
    ) -> Result<Arc<Fib6Rule>, KernelError> {
        let found = self.list.find(|r| {
            (!has_pref || r.pref == spec.pref)
                && (spec.action == 0 || r.action == spec.action)
                && (spec.table == 0 || r.table == spec.table)
                && (spec.flags == 0 || r.flags == spec.flags)
                && (spec.src_len == 0 || (r.src_len == spec.src_len && r.src == spec.src))
                && (spec.dst_len == 0 || (r.dst_len == spec.dst_len && r.dst == spec.dst))
                && (spec.mark_mask == 0 || (r.mark == spec.mark && r.mark_mask == spec.mark_mask))
                && (spec.iifname[0] == 0 || r.iifname == spec.iifname)
                && (spec.oifname[0] == 0 || r.oifname == spec.oifname)
                && (spec.uid_range == UID_UNSET || r.uid_range == spec.uid_range)
                && (spec.ip_proto == 0 || r.ip_proto == spec.ip_proto)
                && (spec.dscp_mask == 0 || (r.dscp == spec.dscp && r.dscp_mask == spec.dscp_mask))
                && (spec.flowlabel_mask == 0
                    || (r.flowlabel == spec.flowlabel && r.flowlabel_mask == spec.flowlabel_mask))
                && (spec.sport == PortRange::default()
                    || (r.sport == spec.sport && r.sport_mask == spec.sport_mask))
                && (spec.dport == PortRange::default()
                    || (r.dport == spec.dport && r.dport_mask == spec.dport_mask))
                && (spec.suppress_prefixlen == -1
                    || r.suppress_prefixlen == spec.suppress_prefixlen)
                && (spec.suppress_ifgroup == -1 || r.suppress_ifgroup == spec.suppress_ifgroup)
                && (spec.target == 0 || r.target == spec.target)
        });
        let Some(arc) = found else {
            return Err(KernelError::NotFound);
        };
        let target = Arc::as_ptr(&arc);
        if let Some(removed) = self
            .list
            .remove_first(|r| core::ptr::eq(core::ptr::from_ref(r), target))
        {
            removed.defer();
        }
        self.custom.store(true, Relaxed);
        Ok(arc)
    }
}
