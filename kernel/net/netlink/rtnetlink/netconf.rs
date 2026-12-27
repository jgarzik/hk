//! `RTM_GETNETCONF` handlers and IPv4/IPv6 netconf dump cursors.

use super::{ChainCursor, DumpCtx, DumpCursor, DumpStart, reply};
use crate::net::NetNamespace;
use crate::net::core::device::NetDevice;
use crate::net::inet::netconf;
use crate::net::inet6::rtnetlink as inet6_rtnl;
use crate::net::netlink::attr::{Hdr, NlBuf};
use crate::net::netlink::{ExtAck, NlInfo, NlSock, sflags};
use crate::util::error::KernelError;

pub(super) fn getnetconf4(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    ext: &ExtAck,
) -> Result<(), KernelError> {
    let strict = sk.has_flag(sflags::STRICT_CHK);
    reply(
        sk,
        netconf::get(sk.net(), p, strict, h.seq, sk.portid(), ext)?,
    );
    Ok(())
}

pub(super) fn getnetconf6(
    sk: &NlSock,
    h: &Hdr,
    p: &[u8],
    _nl: NlInfo,
    _ext: &ExtAck,
) -> Result<(), KernelError> {
    reply(
        sk,
        inet6_rtnl::getnetconf6(sk.net(), p, h.seq, sk.portid())?,
    );
    Ok(())
}

/// Shared device + "all" + "default" netconf dump iteration.
fn fill_netconf<C>(
    net: &NetNamespace,
    nb: &mut NlBuf<'_>,
    ctx: &mut DumpCtx,
    dev_cnf: impl Fn(&NetDevice) -> &C,
    all_cnf: &C,
    dflt_cnf: &C,
    emit: impl Fn(&mut NlBuf<'_>, i32, &C) -> Result<(), KernelError>,
) -> Result<bool, KernelError> {
    let g = crate::sync::rcu::read_lock();
    let devs = net.devices_rcu(&g).map(|d| {
        let i = d.ifindex();
        ([i, 0, 0, 0], (i.cast_signed(), dev_cnf(d)))
    });
    let fixed = [
        ([u32::MAX, 0, 0, 0], (netconf::IFINDEX_ALL, all_cnf)),
        ([u32::MAX, 1, 0, 0], (netconf::IFINDEX_DEFAULT, dflt_cnf)),
    ];
    ctx.take(nb, devs.chain(fixed), |nb, (ifindex, c)| {
        emit(nb, ifindex, c)
    })
}

struct Netconf4Cursor;

impl DumpCursor for Netconf4Cursor {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        let net = sk.net();
        let (f, seq, pid) = (ctx.flags, ctx.seq, ctx.pid);
        fill_netconf(
            net,
            nb,
            ctx,
            |d| &d.in_dev().cnf,
            &net.devconf_all,
            &net.devconf_dflt,
            |nb, ifindex, c| {
                let about = netconf::About {
                    ifindex,
                    cnf: Some(c),
                    which: netconf::Which::All,
                };
                netconf::fill(nb, about, netconf::RTM_NEWNETCONF, f, seq, pid)
            },
        )
    }
}

struct Netconf6Cursor;

impl DumpCursor for Netconf6Cursor {
    fn fill(
        &mut self,
        sk: &NlSock,
        nb: &mut NlBuf<'_>,
        ctx: &mut DumpCtx,
    ) -> Result<bool, KernelError> {
        let net = sk.net();
        let (f, seq, pid) = (ctx.flags, ctx.seq, ctx.pid);
        fill_netconf(
            net,
            nb,
            ctx,
            |d| &d.in6_dev().cnf,
            &net.devconf6_all,
            &net.devconf6_dflt,
            |nb, ifindex, c| inet6_rtnl::fill_netconf6(nb, ifindex, c, f, seq, pid),
        )
    }
}

fn check_dump_req(sk: &NlSock, p: &[u8]) -> Result<(), &'static str> {
    if sk.has_flag(sflags::STRICT_CHK) {
        netconf::dump_req(p)?;
    }
    Ok(())
}

pub(super) fn dump_start_v4(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    match check_dump_req(sk, p) {
        Ok(()) => DumpStart::new(Netconf4Cursor, 0),
        Err(m) => DumpStart::bad(KernelError::InvalidArgument, m),
    }
}

pub(super) fn dump_start_v6(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    match check_dump_req(sk, p) {
        Ok(()) => DumpStart::new(Netconf6Cursor, 0),
        Err(m) => DumpStart::bad(KernelError::InvalidArgument, m),
    }
}

pub(super) fn dump_start_unspec(
    sk: &NlSock,
    _h: &Hdr,
    _family: u8,
    p: &[u8],
) -> Result<DumpStart, KernelError> {
    match check_dump_req(sk, p) {
        Ok(()) => DumpStart::new(ChainCursor::new(Netconf4Cursor, Netconf6Cursor), 0),
        Err(m) => DumpStart::bad(KernelError::InvalidArgument, m),
    }
}
