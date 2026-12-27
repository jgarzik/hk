//! IPv6 policy routing rules (Linux `net/ipv6/fib6_rules.c`).
//!
//! The IPv6 family plug-in for the shared rule engine (`net::core::fib_rules`):
//! source and destination IPv6 prefixes, traffic class / DSCP, flowlabel/mask,
//! IP protocol and ports, and table/error action dispatch. Every namespace
//! starts with Linux's two default IPv6 rules (`fib6_rules_net_init`):
//! - priority 0 -> `RT_TABLE_LOCAL` (255)
//! - priority 32766 (`0x7ffe`) -> `RT_TABLE_MAIN` (254)

use crate::net::NetNamespace;
use crate::net::core::device::NetDevice;
use crate::net::core::fib_rules::{
    FR_ACT_TO_TBL, FRA_DSCP, FRA_DSCP_MASK, FRA_DST, FRA_FLOWLABEL, FRA_FLOWLABEL_MASK, FRA_SRC,
    FibRule, FibRules, RuleFlow, RuleHdr, RulesOps,
};
use crate::net::core::rtnl::RtnlGuard;
use crate::net::inet6::ipv6::Ipv6Addr;
use crate::net::inet6::route::Flowi6;
use crate::net::netlink::ExtAck;
use crate::net::netlink::attr::{Attrs, NlBuf, attr_size};
use crate::net::uapi::{AF_INET6, RT_TABLE_LOCAL, RT_TABLE_MAIN};
use crate::util::error::KernelError;

/// Multicast group (`RTNLGRP_IPV6_RULE`).
pub const RTNLGRP_IPV6_RULE: u32 = 19;
/// Upper 6 bits of IPv6 traffic class (`INET_DSCP_MASK`).
const INET_DSCP_MASK: u8 = 0xfc;
/// Low 20 bits of an IPv6 flow label (`IPV6_FLOWLABEL_MASK` in host order).
const IPV6_FLOWLABEL_MASK: u32 = 0x000f_ffff;

/// The IPv6 part of a rule (Linux `struct fib6_rule`).
#[derive(Default)]
pub struct Fib6Rule {
    pub src: Ipv6Addr,
    pub src_len: u8,
    pub dst: Ipv6Addr,
    pub dst_len: u8,
    /// DS field bits selected (Linux `dscp`, shifted as a dsfield: `dscp << 2`).
    pub dscp: u8,
    pub dscp_mask: u8,
    /// Selected by `FRA_DSCP` rather than the header's `tos` (traffic class).
    pub dscp_full: bool,
    /// 20-bit flow label value (host byte order).
    pub flowlabel: u32,
    /// 20-bit flow label mask (host byte order; 0 means unset).
    pub flowlabel_mask: u32,
}

pub type Rule = FibRule<Fib6Rule>;

/// The IPv6 rules' operations (Linux `fib6_rules_ops_template`).
pub static FIB6_RULES_OPS: RulesOps<Fib6Rule> = RulesOps {
    family: AF_INET6 as u8,
    addr_size: 16,
    nlgroup: RTNLGRP_IPV6_RULE,
    configure: fib6_rule_configure,
    compare: fib6_rule_compare,
    fill: fib6_rule_fill,
    payload: 2 * attr_size(16) + 2 * attr_size(4) + 2 * attr_size(1),
};

/// A namespace's IPv6 rules with Linux's defaults (`fib6_rules_net_init`).
pub fn fib6_rules_init() -> Result<FibRules<Fib6Rule>, KernelError> {
    FibRules::new(
        &FIB6_RULES_OPS,
        &[(0, RT_TABLE_LOCAL), (0x7FFE, RT_TABLE_MAIN)],
    )
}

/// The common selectors' view of `fl`.
pub fn rule_flow(fl: &Flowi6) -> RuleFlow {
    RuleFlow {
        iif: fl.iif,
        oif: fl.oif,
        mark: fl.mark,
        uid: fl.uid,
    }
}

/// Linux `fib6_rule_match`: IPv6 prefixes, DSCP, flowlabel, protocol, ports.
pub fn fib6_rule_match(r: &Rule, fl: &Flowi6) -> bool {
    let a = &r.af;
    if a.src_len != 0 && !fl.saddr.prefix_eq(a.src, a.src_len) {
        return false;
    }
    if a.dst_len != 0 && !fl.daddr.prefix_eq(a.dst, a.dst_len) {
        return false;
    }
    let fl_dscp = fl.tclass & INET_DSCP_MASK;
    if a.dscp_mask != 0 && (a.dscp ^ fl_dscp) & a.dscp_mask != 0 {
        return false;
    }
    if a.flowlabel_mask != 0 && (fl.flowlabel ^ a.flowlabel) & a.flowlabel_mask != 0 {
        return false;
    }
    if r.ip_proto != 0 && r.ip_proto != fl.proto {
        return false;
    }
    r.sport.matches(r.sport_mask, fl.sport) && r.dport.matches(r.dport_mask, fl.dport)
}

/// Linux `fib6_rule_suppress`: pass over a result whose prefix is too short or
/// whose output device belongs to the suppressed group.
pub fn fib6_rule_suppress(r: &Rule, prefixlen: u8, dev: Option<&NetDevice>) -> bool {
    r.suppresses(prefixlen, dev)
}

/// Linux `fib6_rule_action`'s verdict before the table lookup.
pub fn fib6_rule_action(r: &Rule) -> Result<u32, KernelError> {
    r.action_table()
}

fn be32_attr(tb: &Attrs<'_>, t: u16) -> Result<Option<u32>, KernelError> {
    Ok(tb
        .min(t, 4)?
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])))
}

/// Linux `fib6_nl2rule_dscp` / `fib6_nl2rule_dscp_mask`.
fn nl2rule_dscp(a: &mut Fib6Rule, tb: &Attrs<'_>, ext: &ExtAck) -> Result<(), KernelError> {
    use KernelError::InvalidArgument as E;
    if let Some(d) = tb.u8(FRA_DSCP)? {
        if d > INET_DSCP_MASK >> 2 {
            ext.attr_msg(
                tb.get(FRA_DSCP).unwrap_or_default(),
                "Attribute failed policy validation",
            );
            return Err(KernelError::Range);
        }
        if a.dscp != 0 {
            ext.msg("Cannot specify both TOS and DSCP");
            return Err(E);
        }
        a.dscp = d << 2;
        a.dscp_mask = INET_DSCP_MASK;
        a.dscp_full = true;
    }
    if let Some(m) = tb.u8(FRA_DSCP_MASK)? {
        let at = tb.get(FRA_DSCP_MASK).unwrap_or_default();
        if !a.dscp_full {
            ext.attr_msg(at, "Cannot specify DSCP mask without DSCP value");
            return Err(E);
        }
        let mask = (m << 2) & INET_DSCP_MASK;
        if a.dscp & !mask != 0 {
            ext.attr_msg(at, "Invalid DSCP mask");
            return Err(E);
        }
        a.dscp_mask = mask;
    }
    Ok(())
}

/// Parse and validate `FRA_FLOWLABEL` / `FRA_FLOWLABEL_MASK`.
fn nl2rule_flowlabel(a: &mut Fib6Rule, tb: &Attrs<'_>, ext: &ExtAck) -> Result<(), KernelError> {
    use KernelError::InvalidArgument as E;
    if let Some(fl) = be32_attr(tb, FRA_FLOWLABEL)? {
        if fl & !IPV6_FLOWLABEL_MASK != 0 {
            ext.attr_msg(
                tb.get(FRA_FLOWLABEL).unwrap_or_default(),
                "Invalid flowlabel",
            );
            return Err(E);
        }
        a.flowlabel = fl;
        a.flowlabel_mask = IPV6_FLOWLABEL_MASK;
    }
    if let Some(m) = be32_attr(tb, FRA_FLOWLABEL_MASK)? {
        let at = tb.get(FRA_FLOWLABEL_MASK).unwrap_or_default();
        if a.flowlabel_mask == 0 {
            ext.attr_msg(at, "Cannot specify flowlabel mask without flowlabel");
            return Err(E);
        }
        if m & !IPV6_FLOWLABEL_MASK != 0 || a.flowlabel & !m != 0 {
            ext.attr_msg(at, "Invalid flowlabel mask");
            return Err(E);
        }
        a.flowlabel_mask = m;
    }
    Ok(())
}

/// Linux `fib6_rule_configure`: validate and store IPv6 selectors.
fn fib6_rule_configure(
    r: &mut Rule,
    _net: &NetNamespace,
    _rtnl: &RtnlGuard,
    h: &RuleHdr,
    tb: &Attrs<'_>,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    fib6_rule_configure_af(r, h, tb, ext)
}

fn fib6_rule_configure_af(
    r: &mut Rule,
    h: &RuleHdr,
    tb: &Attrs<'_>,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    use KernelError::InvalidArgument as E;
    if h.tos & !INET_DSCP_MASK != 0 {
        ext.msg("Invalid dsfield (tos): ECN bits must be 0");
        return Err(E);
    }
    if h.tos != 0 {
        r.af.dscp = h.tos & INET_DSCP_MASK;
        r.af.dscp_mask = INET_DSCP_MASK;
    }
    nl2rule_dscp(&mut r.af, tb, ext)?;
    nl2rule_flowlabel(&mut r.af, tb, ext)?;
    if r.table == 0 && r.l3mdev == 0 && r.action == FR_ACT_TO_TBL {
        ext.msg("Invalid table");
        return Err(E);
    }
    if h.src_len != 0 {
        r.af.src = tb
            .in6_addr(FRA_SRC)?
            .unwrap_or(Ipv6Addr::UNSPECIFIED)
            .prefix(h.src_len);
    }
    if h.dst_len != 0 {
        r.af.dst = tb
            .in6_addr(FRA_DST)?
            .unwrap_or(Ipv6Addr::UNSPECIFIED)
            .prefix(h.dst_len);
    }
    r.af.src_len = h.src_len;
    r.af.dst_len = h.dst_len;
    Ok(())
}

/// Linux `fib6_rule_compare`: match the IPv6 selectors named in the request.
fn fib6_rule_compare(r: &Rule, h: &RuleHdr, _nl: &Rule, tb: &Attrs<'_>) -> bool {
    let a = &r.af;
    if h.src_len != 0 && a.src_len != h.src_len {
        return false;
    }
    if h.dst_len != 0 && a.dst_len != h.dst_len {
        return false;
    }
    if h.tos != 0 && (a.dscp_full || a.dscp != h.tos) {
        return false;
    }
    if let Ok(Some(d)) = tb.u8(FRA_DSCP)
        && (!a.dscp_full || a.dscp != d << 2)
    {
        return false;
    }
    if let Ok(Some(m)) = tb.u8(FRA_DSCP_MASK)
        && (!a.dscp_full || a.dscp_mask != (m << 2) & INET_DSCP_MASK)
    {
        return false;
    }
    if let Ok(Some(fl)) = be32_attr(tb, FRA_FLOWLABEL)
        && (a.flowlabel_mask == 0 || a.flowlabel != fl)
    {
        return false;
    }
    if let Ok(Some(fm)) = be32_attr(tb, FRA_FLOWLABEL_MASK)
        && (a.flowlabel_mask == 0 || a.flowlabel_mask != fm)
    {
        return false;
    }
    if h.src_len != 0 {
        let Some(src) = tb.in6_addr(FRA_SRC).ok().flatten() else {
            return false;
        };
        if src.prefix(h.src_len) != a.src {
            return false;
        }
    }
    if h.dst_len != 0 {
        let Some(dst) = tb.in6_addr(FRA_DST).ok().flatten() else {
            return false;
        };
        if dst.prefix(h.dst_len) != a.dst {
            return false;
        }
    }
    true
}

/// Linux `fib6_rule_fill`: populate IPv6 header fields and attributes.
fn fib6_rule_fill(r: &Rule, h: &mut RuleHdr, nb: &mut NlBuf<'_>) -> Result<(), KernelError> {
    let a = &r.af;
    h.dst_len = a.dst_len;
    h.src_len = a.src_len;
    if a.dscp_full {
        h.tos = 0;
        nb.put(FRA_DSCP, &[a.dscp >> 2])?;
        nb.put(FRA_DSCP_MASK, &[a.dscp_mask >> 2])?;
    } else {
        h.tos = a.dscp;
    }
    if a.dst_len != 0 {
        nb.put(FRA_DST, &a.dst.octets())?;
    }
    if a.src_len != 0 {
        nb.put(FRA_SRC, &a.src.octets())?;
    }
    if a.flowlabel_mask != 0 {
        nb.put(FRA_FLOWLABEL, &a.flowlabel.to_be_bytes())?;
        nb.put(FRA_FLOWLABEL_MASK, &a.flowlabel_mask.to_be_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;
    use crate::net::core::fib_rules::{
        FIB_RULE_HDR_LEN, FIB_RULE_INVERT, FIB_RULE_PERMANENT, FIB_RULE_UNRESOLVED,
        FR_ACT_BLACKHOLE, FR_ACT_GOTO, FR_ACT_PROHIBIT, FR_ACT_UNREACHABLE, FRA_GOTO, FRA_PRIORITY,
        FRA_TABLE, PortRange, RTM_NEWRULE, fill_rule, rule_nlmsg_size,
    };
    use crate::net::netlink::attr::{NLMSG_HDRLEN, NlBuf, nlmsg_new};
    use crate::net::uapi::IFNAMSIZ;

    /// Build a raw `struct fib_rule_hdr` + attributes payload for `AF_INET6`.
    fn nl_payload(h: RuleHdr, attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut buf = nlmsg_new(512).unwrap();
        let mut nb = NlBuf::new(&mut buf, 512);
        let mut hdr = [0u8; FIB_RULE_HDR_LEN];
        hdr[..8].copy_from_slice(&[
            h.family, h.dst_len, h.src_len, h.tos, h.table, h.res1, h.res2, h.action,
        ]);
        hdr[8..12].copy_from_slice(&h.flags.to_ne_bytes());
        let m = nb.msg_put(RTM_NEWRULE, 0, 0, 0, &hdr).unwrap();
        for &(ty, data) in attrs {
            nb.put(ty, data).unwrap();
        }
        nb.msg_end(m);
        buf[NLMSG_HDRLEN..].to_vec()
    }

    fn hdr6(action: u8) -> RuleHdr {
        RuleHdr {
            family: AF_INET6 as u8,
            action,
            ..Default::default()
        }
    }

    fn lookup_table(
        rules: &FibRules<Fib6Rule>,
        fl: &Flowi6,
        skip: &[u32],
    ) -> Result<u32, KernelError> {
        rules.lookup(
            &rule_flow(fl),
            |r| fib6_rule_match(r, fl),
            |r| {
                let tbl = fib6_rule_action(r)?;
                Ok((!skip.contains(&tbl)).then_some(tbl))
            },
            |_, _| false,
        )
    }

    /// Permanent IPv6 rule deletion is rejected with `-EPERM` (`NotPermitted`)
    /// while non-existent deletion returns `-ENOENT` (`NotFound`), matching
    /// IPv4 and Linux.
    #[test]
    fn permanent_rule_del_rejected_and_missing_enoent() {
        let rules = fib6_rules_init().unwrap();

        // Insert a permanent IPv6 rule at pref 100 -> table 200.
        let mut perm = Rule::default_rule(100, 200);
        perm.flags = FIB_RULE_PERMANENT;
        rules.push_rule(perm);

        // Insert a normal (non-permanent) IPv6 rule at pref 150 -> table 201.
        rules.push_rule(Rule::default_rule(150, 201));

        let ext = ExtAck::default();
        let del_perm = nl_payload(
            hdr6(FR_ACT_TO_TBL),
            &[
                (FRA_PRIORITY, &100u32.to_ne_bytes()),
                (FRA_TABLE, &200u32.to_ne_bytes()),
            ],
        );
        assert_eq!(
            rules.del_from_nl(&del_perm, &ext),
            Err(KernelError::NotPermitted)
        );

        // Permanent rule must still be in the list.
        {
            let g = crate::sync::rcu::read_lock();
            assert!(rules.iter(&g).any(|r| r.pref == 100 && r.table == 200));
        }

        // Deleting a non-existent rule returns -ENOENT.
        let del_missing = nl_payload(
            hdr6(FR_ACT_TO_TBL),
            &[
                (FRA_PRIORITY, &999u32.to_ne_bytes()),
                (FRA_TABLE, &999u32.to_ne_bytes()),
            ],
        );
        assert_eq!(
            rules.del_from_nl(&del_missing, &ext),
            Err(KernelError::NotFound)
        );

        // Deleting the non-permanent rule succeeds and removes it.
        let del_normal = nl_payload(
            hdr6(FR_ACT_TO_TBL),
            &[
                (FRA_PRIORITY, &150u32.to_ne_bytes()),
                (FRA_TABLE, &201u32.to_ne_bytes()),
            ],
        );
        assert_eq!(rules.del_from_nl(&del_normal, &ext), Ok(()));
        {
            let g = crate::sync::rcu::read_lock();
            assert!(!rules.iter(&g).any(|r| r.pref == 150));
        }
    }

    /// A goto whose target priority does not exist is passed over (falls
    /// through to the next rule) instead of skipping intermediate priorities,
    /// and dumps carry `FIB_RULE_UNRESOLVED`.
    #[test]
    fn missing_goto_target_passes_over_instead_of_skipping_ahead() {
        let rules = FibRules::new(&FIB6_RULES_OPS, &[]).unwrap();

        let mut goto_missing = Rule::default_rule(10, 0);
        goto_missing.action = FR_ACT_GOTO;
        goto_missing.target = 25; // no rule at priority 25
        rules.push_rule(goto_missing);
        rules.push_rule(Rule::default_rule(20, 200));
        rules.push_rule(Rule::default_rule(30, 300));

        // Old IPv6 skipped pref 20 (table 200) and jumped to pref 30 (300);
        // the shared engine passes over the unresolved goto and hits 200.
        let fl = Flowi6::default();
        assert_eq!(lookup_table(&rules, &fl, &[]), Ok(200));

        // Dump of the unresolved goto rule sets FIB_RULE_UNRESOLVED.
        let size = rule_nlmsg_size(rules.ops);
        let mut buf = nlmsg_new(size).unwrap();
        let g = crate::sync::rcu::read_lock();
        let r0 = rules.iter(&g).next().unwrap();
        let mut nb = NlBuf::new(&mut buf, size);
        fill_rule(
            &mut nb,
            &rules,
            &g,
            r0,
            RTM_NEWRULE,
            0,
            crate::net::netlink::NlInfo::default(),
        )
        .unwrap();
        let flags =
            u32::from_ne_bytes(buf[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 12].try_into().unwrap());
        assert_ne!(flags & FIB_RULE_UNRESOLVED, 0);
        drop(g);

        // Once a rule at the target priority exists, goto jumps straight to it
        // (skipping intermediate pref 20) and FIB_RULE_UNRESOLVED clears.
        rules.push_rule(Rule::default_rule(25, 250));
        assert_eq!(lookup_table(&rules, &fl, &[]), Ok(250));

        let mut buf2 = nlmsg_new(size).unwrap();
        let g = crate::sync::rcu::read_lock();
        let r0 = rules.iter(&g).next().unwrap();
        let mut nb2 = NlBuf::new(&mut buf2, size);
        fill_rule(
            &mut nb2,
            &rules,
            &g,
            r0,
            RTM_NEWRULE,
            0,
            crate::net::netlink::NlInfo::default(),
        )
        .unwrap();
        let flags2 = u32::from_ne_bytes(
            buf2[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 12]
                .try_into()
                .unwrap(),
        );
        assert_eq!(flags2 & FIB_RULE_UNRESOLVED, 0);
    }

    /// Invalid IPv6 netlink rule attributes are rejected with policy/extack
    /// errors through the shared engine.
    #[test]
    fn invalid_netlink_attrs_rejected_with_extack() {
        let rules = fib6_rules_init().unwrap();

        // 1. Short FRA_PRIORITY (2 bytes instead of 4) fails RULE_POLICY.
        let ext = ExtAck::default();
        let bad_prio = nl_payload(hdr6(FR_ACT_TO_TBL), &[(FRA_PRIORITY, &[1, 2])]);
        assert_eq!(
            rules.parse_nl_for_test(&bad_prio, &ext),
            Err(KernelError::Range)
        );
        assert!(ext.get_msg().is_some());

        // 2. Out-of-range FRA_DSCP (64 > 0x3f) fails RULE_POLICY.
        let ext = ExtAck::default();
        let bad_dscp = nl_payload(hdr6(FR_ACT_TO_TBL), &[(FRA_DSCP, &[64])]);
        assert_eq!(
            rules.parse_nl_for_test(&bad_dscp, &ext),
            Err(KernelError::Range)
        );
        assert!(ext.get_msg().is_some());

        // 3. Wrong FRA_SRC length (4 bytes instead of 16 for AF_INET6).
        let ext = ExtAck::default();
        let mut h = hdr6(FR_ACT_TO_TBL);
        h.src_len = 64;
        let bad_src = nl_payload(h, &[(FRA_SRC, &[1, 2, 3, 4])]);
        assert_eq!(
            rules.parse_nl_for_test(&bad_src, &ext),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(ext.get_msg(), Some("Invalid source address"));

        // 4. Backward goto (target <= pref) rejected with extack.
        let ext = ExtAck::default();
        let bad_goto = nl_payload(
            hdr6(FR_ACT_GOTO),
            &[
                (FRA_PRIORITY, &50u32.to_ne_bytes()),
                (FRA_GOTO, &50u32.to_ne_bytes()),
            ],
        );
        assert_eq!(
            rules.parse_nl_for_test(&bad_goto, &ext),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(ext.get_msg(), Some("Backward goto not supported"));

        // 5. Missing FRA_GOTO for FR_ACT_GOTO rejected with extack.
        let ext = ExtAck::default();
        let missing_goto = nl_payload(hdr6(FR_ACT_GOTO), &[(FRA_PRIORITY, &50u32.to_ne_bytes())]);
        assert_eq!(
            rules.parse_nl_for_test(&missing_goto, &ext),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(ext.get_msg(), Some("Missing goto target for action goto"));

        // 6. Out-of-range FRA_FLOWLABEL (> 20 bits) rejected in IPv6 configure.
        let ext = ExtAck::default();
        let mut r = Rule::default_rule(100, 100);
        let h = hdr6(FR_ACT_TO_TBL);
        let bad_fl_payload = nl_payload(
            h,
            &[
                (FRA_TABLE, &100u32.to_ne_bytes()),
                (FRA_FLOWLABEL, &0x0010_0000u32.to_be_bytes()),
            ],
        );
        let tb = Attrs::parse(&bad_fl_payload[FIB_RULE_HDR_LEN..], 30).unwrap();
        assert_eq!(
            fib6_rule_configure_af(&mut r, &h, &tb, &ext),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(ext.get_msg(), Some("Invalid flowlabel"));
    }

    /// IPv6 `src`, `dst`, `iif`, `oif`, `fwmark`, `goto`, `invert`, and error
    /// actions work through the shared `FibRules<Fib6Rule>` engine.
    #[test]
    fn ipv6_rule_lookup_selectors_and_goto() {
        let rules = fib6_rules_init().unwrap();

        let src_pfx = Ipv6Addr::from_segments([0x2001, 0xdb8, 1, 0, 0, 0, 0, 0]);
        let dst_pfx = Ipv6Addr::from_segments([0x2001, 0xdb8, 2, 0, 0, 0, 0, 0]);

        // pref 10: fwmark 0x40/0xf0 -> goto pref 500
        let mut r_goto = Rule::default_rule(10, 0);
        r_goto.action = FR_ACT_GOTO;
        r_goto.target = 500;
        r_goto.mark = 0x40;
        r_goto.mark_mask = 0xf0;
        rules.push_rule(r_goto);

        // pref 20: src 2001:db8:1::/48 -> table 101
        let mut r_src = Rule::default_rule(20, 101);
        r_src.af.src = src_pfx;
        r_src.af.src_len = 48;
        rules.push_rule(r_src);

        // pref 30: dst 2001:db8:2::/48 -> table 102
        let mut r_dst = Rule::default_rule(30, 102);
        r_dst.af.dst = dst_pfx;
        r_dst.af.dst_len = 48;
        rules.push_rule(r_dst);

        // pref 40: iif index 5 -> table 103
        let r_iif = Rule::default_rule(40, 103);
        r_iif.set_iifindex(5);
        rules.push_rule(r_iif);

        // pref 50: oif index 7 -> table 104
        let r_oif = Rule::default_rule(50, 104);
        r_oif.set_oifindex(7);
        rules.push_rule(r_oif);

        // pref 60: fwmark 0x10/0xf0 -> table 105
        let mut r_mark = Rule::default_rule(60, 105);
        r_mark.mark = 0x10;
        r_mark.mark_mask = 0xf0;
        rules.push_rule(r_mark);

        // pref 70: fwmark 0x80 -> PROHIBIT; 0x90 -> UNREACHABLE; 0xa0 -> BLACKHOLE
        for (pref, mark, act) in [
            (70, 0x80, FR_ACT_PROHIBIT),
            (71, 0x90, FR_ACT_UNREACHABLE),
            (72, 0xa0, FR_ACT_BLACKHOLE),
        ] {
            let mut r = Rule::default_rule(pref, 0);
            r.action = act;
            r.mark = mark;
            r.mark_mask = u32::MAX;
            rules.push_rule(r);
        }

        // pref 500: goto landing -> table 500
        rules.push_rule(Rule::default_rule(500, 500));

        // Skip default local table (255) so lookups reach our custom rules.
        let skip = &[RT_TABLE_LOCAL];

        // src match
        let fl_src = Flowi6 {
            saddr: Ipv6Addr::from_segments([0x2001, 0xdb8, 1, 0xabcd, 0, 0, 0, 1]),
            ..Flowi6::default()
        };
        assert_eq!(lookup_table(&rules, &fl_src, skip), Ok(101));

        // dst match
        let fl_dst = Flowi6 {
            daddr: Ipv6Addr::from_segments([0x2001, 0xdb8, 2, 0x1234, 0, 0, 0, 9]),
            ..Flowi6::default()
        };
        assert_eq!(lookup_table(&rules, &fl_dst, skip), Ok(102));

        // iif match
        let fl_iif = Flowi6 {
            iif: 5,
            ..Flowi6::default()
        };
        assert_eq!(lookup_table(&rules, &fl_iif, skip), Ok(103));

        // oif match
        let fl_oif = Flowi6 {
            oif: 7,
            ..Flowi6::default()
        };
        assert_eq!(lookup_table(&rules, &fl_oif, skip), Ok(104));

        // fwmark/mask match (0x13 & 0xf0 == 0x10)
        let fl_mark = Flowi6 {
            mark: 0x13,
            ..Flowi6::default()
        };
        assert_eq!(lookup_table(&rules, &fl_mark, skip), Ok(105));

        // goto skips src/dst/iif/oif/mark rules and lands at pref 500
        let fl_goto = Flowi6 {
            saddr: fl_src.saddr,
            mark: 0x45,
            ..Flowi6::default()
        };
        assert_eq!(lookup_table(&rules, &fl_goto, skip), Ok(500));

        // error actions
        assert_eq!(
            lookup_table(
                &rules,
                &Flowi6 {
                    mark: 0x80,
                    ..Flowi6::default()
                },
                skip
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            lookup_table(
                &rules,
                &Flowi6 {
                    mark: 0x90,
                    ..Flowi6::default()
                },
                skip
            ),
            Err(KernelError::NetworkUnreachable)
        );
        assert_eq!(
            lookup_table(
                &rules,
                &Flowi6 {
                    mark: 0xa0,
                    ..Flowi6::default()
                },
                skip
            ),
            Err(KernelError::InvalidArgument)
        );

        // Unmatched flow falls through to pref 500, and when table 500 has no
        // route, continues to the default RT_TABLE_MAIN rule (pref 0x7ffe).
        assert_eq!(lookup_table(&rules, &Flowi6::default(), skip), Ok(500));
        assert_eq!(
            lookup_table(&rules, &Flowi6::default(), &[RT_TABLE_LOCAL, 500]),
            Ok(RT_TABLE_MAIN)
        );

        // INVERT rule matches when selector does NOT match.
        let inv_rules = FibRules::new(&FIB6_RULES_OPS, &[]).unwrap();
        let mut r_inv = Rule::default_rule(10, 42);
        r_inv.flags = FIB_RULE_INVERT;
        r_inv.af.src = src_pfx;
        r_inv.af.src_len = 48;
        inv_rules.push_rule(r_inv);
        inv_rules.push_rule(Rule::default_rule(20, 99));
        assert_eq!(lookup_table(&inv_rules, &fl_src, &[]), Ok(99));
        assert_eq!(lookup_table(&inv_rules, &Flowi6::default(), &[]), Ok(42));
    }

    /// A fully populated IPv6 rule fits in `rule_nlmsg_size(&FIB6_RULES_OPS)`.
    #[test]
    fn full_rule6_fits() {
        let mut r = Rule::default_rule(10, 100);
        r.action = FR_ACT_GOTO;
        r.target = 30;
        r.iifname = [b'i'; IFNAMSIZ];
        r.iifname[IFNAMSIZ - 1] = 0;
        r.oifname = [b'o'; IFNAMSIZ];
        r.oifname[IFNAMSIZ - 1] = 0;
        (r.mark, r.mark_mask, r.tun_id, r.l3mdev) = (1, 1, 1, 1);
        (r.uid_range, r.ip_proto) = ((1, 2), 6);
        r.sport = PortRange { start: 1, end: 2 };
        r.dport = PortRange { start: 1, end: 2 };
        (r.sport_mask, r.dport_mask, r.suppress_ifgroup) = (1, 1, 1);
        let a = &mut r.af;
        a.dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 1, 0, 0, 0, 0, 0]);
        a.dst_len = 64;
        a.src = Ipv6Addr::from_segments([0x2001, 0xdb8, 2, 0, 0, 0, 0, 0]);
        a.src_len = 64;
        (a.dscp_full, a.dscp, a.dscp_mask) = (true, 0x28, 0xfc);
        (a.flowlabel, a.flowlabel_mask) = (0x12345, 0x000f_ffff);

        let rs = FibRules::new(&FIB6_RULES_OPS, &[]).unwrap();
        let size = rule_nlmsg_size(rs.ops);
        let mut v = nlmsg_new(size).unwrap();
        let g = crate::sync::rcu::read_lock();
        let mut nb = NlBuf::new(&mut v, size);
        assert!(
            fill_rule(
                &mut nb,
                &rs,
                &g,
                &r,
                RTM_NEWRULE,
                0,
                crate::net::netlink::NlInfo::default()
            )
            .is_ok()
        );
    }
}
