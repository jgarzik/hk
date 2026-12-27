//! `RTM_GETNETCONF` handlers and IPv4/IPv6 netconf dump cursors.

use super::{DumpCtx, DumpCursor, DumpStart, fill_netconf_dev, reply};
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
        fill_netconf_dev(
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
        fill_netconf_dev(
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
