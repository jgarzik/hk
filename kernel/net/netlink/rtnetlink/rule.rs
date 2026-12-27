//! Thin `RTM_{NEW,DEL,GET}RULE` wrappers and family-neutral FIB rule dump
//! cursor delegating to `net::core::fib_rules`.

use super::{ChainCursor, DumpCtx, DumpCursor, DumpStart, RTM_NEWRULE};
use crate::net::core::fib_rules::{self, FibRules};
use crate::net::core::rtnl;
use crate::net::netlink::attr::{Hdr, NlBuf};
use crate::net::netlink::{ExtAck, NlInfo, NlSock, sflags};
use crate::net::uapi::{AF_INET, AF_INET6};
use crate::util::error::KernelError;

pub(super) fn newrule(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let r = rtnl::lock();
    fib_rules::newrule(&r, sk.net(), h.flags, p, nl, ext)
}

pub(super) fn delrule(
    sk: &NlSock,
    _h: &Hdr,
    p: &[u8],
    nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let r = rtnl::lock();
    fib_rules::delrule(&r, sk.net(), p, nl, ext)
}

fn fill_rules<A>(
    rules: &FibRules<A>,
    nb: &mut NlBuf<'_>,
    ctx: &mut DumpCtx,
) -> Result<bool, KernelError> {
    let g = crate::sync::rcu::read_lock();
    let f = ctx.flags;
    let nl = NlInfo {
        portid: ctx.pid,
        seq: ctx.seq,
        report: false,
    };
    ctx.take(nb, rules.iter(&g).map(|r| ([0, 0, 0, 0], r)), |nb, r| {
        fib_rules::fill_rule(nb, rules, &g, r, RTM_NEWRULE, f, nl)
    })
}

struct RuleCursor<const FAMILY: u16>;

impl<const FAMILY: u16> DumpCursor for RuleCursor<FAMILY> {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        let net = sk.net();
        match FAMILY {
            AF_INET => fill_rules(&net.fib.rules, nb, ctx),
            AF_INET6 => fill_rules(&net.fib6.rules, nb, ctx),
            _ => Ok(true),
        }
    }
}

pub(super) fn dump_start_v4(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    match fib_rules::dump_req(p, sk.has_flag(sflags::STRICT_CHK)) {
        Ok(()) => DumpStart::new(RuleCursor::<AF_INET>, 0),
        Err((e, m)) => DumpStart::error(e, m),
    }
}

pub(super) fn dump_start_v6(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    match fib_rules::dump_req(p, sk.has_flag(sflags::STRICT_CHK)) {
        Ok(()) => DumpStart::new(RuleCursor::<AF_INET6>, 0),
        Err((e, m)) => DumpStart::error(e, m),
    }
}

pub(super) fn dump_start_unspec(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    match fib_rules::dump_req(p, sk.has_flag(sflags::STRICT_CHK)) {
        Ok(()) => DumpStart::new(
            ChainCursor::new(RuleCursor::<AF_INET>, RuleCursor::<AF_INET6>),
            0,
        ),
        Err((e, m)) => DumpStart::error(e, m),
    }
}
