//! Thin `RTM_{NEW,DEL,GET}NEIGH` wrappers and family-neutral neighbour dump
//! cursor delegating to `net::core::neigh_nl`.

use super::{ChainCursor, DumpCtx, DumpCursor, DumpStart, RTM_NEWNEIGH, reply};
use crate::net::core::neigh_nl::{self, NeighFilter};
use crate::net::core::rtnl;
use crate::net::netlink::attr::{Hdr, NlBuf};
use crate::net::netlink::{ExtAck, NlInfo, NlSock, sflags};
use crate::net::uapi::{AF_INET, AF_INET6, AF_UNSPEC};
use crate::util::error::KernelError;

pub(super) fn newneigh(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let _r = rtnl::lock();
    neigh_nl::newneigh(sk, h.flags, p, ext)
}

pub(super) fn delneigh(
    sk: &NlSock,
    _h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let _r = rtnl::lock();
    neigh_nl::delneigh(sk, p, ext)
}

pub(super) fn getneigh(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    reply(sk, neigh_nl::getneigh(sk, h.seq, p, ext)?);
    Ok(())
}

struct NeighCursor {
    family: u8,
    filter: NeighFilter,
}

impl DumpCursor for NeighCursor {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        let net = sk.net();
        let (f, seq, pid, family, nf) = (ctx.flags, ctx.seq, ctx.pid, self.family, self.filter);
        let g = crate::sync::rcu::read_lock();
        if nf.proxy {
            let Some(ns) = neigh_nl::dump_pneighs(family, &g, net, nf) else {
                return Ok(true);
            };
            ctx.take(nb, ns.map(|(b, n)| ([b, 0, 0, 0], n)), |nb, n| {
                neigh_nl::fill_pneigh(nb, family, n, RTM_NEWNEIGH, f, seq, pid)
            })
        } else {
            let now = crate::time::monotonic_ms();
            let Some(ns) = neigh_nl::dump_neighs(family, &g, net, nf) else {
                return Ok(true);
            };
            ctx.take(nb, ns.map(|(b, n)| ([b, 0, 0, 0], n)), |nb, n| {
                neigh_nl::fill_neigh(nb, &n.info(now), RTM_NEWNEIGH, f, seq, pid)
            })
        }
    }
}

fn parse_neigh_dump(
    sk: &NlSock,
    p: &[u8],
) -> Result<(NeighFilter, u16), (KernelError, Option<&'static str>)> {
    let ext = ExtAck::default();
    match neigh_nl::dump_req(p, sk.has_flag(sflags::STRICT_CHK), &ext) {
        Ok(nf) => Ok((nf, nf.nlflags())),
        Err(e) => Err((e, ext.get_msg())),
    }
}

pub(super) fn dump_start_v4(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    match parse_neigh_dump(sk, p) {
        Ok((filter, extra)) => DumpStart::new(
            NeighCursor {
                family: AF_INET as u8,
                filter,
            },
            extra,
        ),
        Err((e, m)) => DumpStart::error(e, m),
    }
}

pub(super) fn dump_start_v6(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    match parse_neigh_dump(sk, p) {
        Ok((filter, extra)) => DumpStart::new(
            NeighCursor {
                family: AF_INET6 as u8,
                filter,
            },
            extra,
        ),
        Err((e, m)) => DumpStart::error(e, m),
    }
}

pub(super) fn dump_start_unspec(
    sk: &NlSock,
    _h: &Hdr,
    family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    if u16::from(family) != AF_UNSPEC {
        return DumpStart::empty();
    }
    match parse_neigh_dump(sk, p) {
        Ok((filter, extra)) => DumpStart::new(
            ChainCursor::new(
                NeighCursor {
                    family: AF_INET as u8,
                    filter,
                },
                NeighCursor {
                    family: AF_INET6 as u8,
                    filter,
                },
            ),
            extra,
        ),
        Err((e, m)) => DumpStart::error(e, m),
    }
}
