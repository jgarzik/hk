//! NETLINK_SOCK_DIAG (Linux net/core/sock_diag.c): what `ss` reads
//!
//! - `inet`: TCP, UDP and raw sockets (inet_diag.c), filtered by the
//!   programs of `bc`; AF_INET6 is empty while there is no IPv6.
//! - The other families fill their own messages: `net::unix::diag`,
//!   `net::packet::diag`, `netlink::diag`.
//!
//! A dump goes on from a bucket and the sockets it passed there
//! (`Pos`, as Linux's cb->args), so sockets that come and go elsewhere
//! hide none.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;

use super::attr::{Attrs, Hdr, NLMSG_HDRLEN, NlBuf, align, nlmsg_new};
use super::{
    Creds, DumpCb, NLM_F_ACK, NLM_F_DUMP, NLM_F_MULTI, NLM_F_REQUEST, NLMSG_MIN_TYPE, NlSock, ack,
    fit, kernel_skb,
};
use crate::net::sock::Sock;
use crate::task::CAP_NET_ADMIN;
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;
use crate::util::pod::FromBytes;

mod bc;
mod inet;

pub(crate) use inet::{FullSock, InetDiagEntry, InetWant};

// Message types (Linux include/uapi/linux/sock_diag.h, inet_diag.h)
const TCPDIAG_GETSOCK: u16 = 18;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;

const AF_UNIX: u8 = 1;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const AF_NETLINK: u8 = 16;
const AF_PACKET: u8 = 17;
const AF_MAX: u8 = 46;

/// struct unix_diag_req
#[repr(C)]
#[derive(Clone, Copy)]
struct UnixDiagReq {
    family: u8,
    protocol: u8,
    pad: u16,
    states: u32,
    ino: u32,
    show: u32,
    cookie: [u32; 2],
}

/// struct packet_diag_req, struct netlink_diag_req
#[repr(C)]
#[derive(Clone, Copy)]
struct ShowReq {
    family: u8,
    protocol: u8,
    pad: u16,
    ino: u32,
    show: u32,
    cookie: [u32; 2],
}

/// The SK_MEMINFO_* array (Linux sk_get_meminfo)
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SkMemInfo {
    pub rmem_alloc: u32,
    pub rcvbuf: u32,
    pub wmem_alloc: u32,
    pub sndbuf: u32,
    pub fwd_alloc: u32,
    pub wmem_queued: u32,
    pub optmem: u32,
    pub backlog: u32,
    pub drops: u32,
}

crate::pod!(
    UnixDiagReq { family, protocol, pad, states, ino, show, cookie };
    ShowReq { family, protocol, pad, ino, show, cookie };
    SkMemInfo {
        rmem_alloc, rcvbuf, wmem_alloc, sndbuf, fwd_alloc,
        wmem_queued, optmem, backlog, drops
    };
);

const _: () = {
    assert!(size_of::<UnixDiagReq>() == 24);
    assert!(size_of::<ShowReq>() == 20);
    assert!(size_of::<SkMemInfo>() == 36);
};

impl SkMemInfo {
    /// `sk`'s limits with the memory its protocol counts as received
    /// and as being sent
    pub fn of(sk: &Sock, rmem: usize, wmem: usize) -> Self {
        Self {
            rmem_alloc: rmem as u32,
            rcvbuf: sk.rcvbuf(),
            wmem_alloc: wmem as u32,
            sndbuf: sk.sndbuf(),
            fwd_alloc: 0,
            wmem_queued: 0,
            optmem: 0,
            backlog: 0,
            drops: sk.drops.load(core::sync::atomic::Ordering::Relaxed),
        }
    }
}

/// How far a walk of a socket table is (Linux cb->args): which table,
/// its bucket, and the sockets passed there
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Pos {
    pub table: usize,
    pub slot: usize,
    pub num: usize,
}

impl Pos {
    pub fn next_slot(&mut self) {
        self.slot += 1;
        self.num = 0;
    }

    pub fn next_table(&mut self) {
        *self = Self {
            table: self.table + 1,
            ..Self::default()
        };
    }
}

/// Sockets referenced at a time for work done outside the table's lock
/// (Linux SKARR_SZ)
pub(crate) const BATCH: usize = 16;

/// Those sockets, each with its number in its bucket
pub(crate) type Batch<T> = [Option<(usize, T)>; BATCH];

/// Show a batch: from the first socket that does not fit on, nothing,
/// and its number
pub(crate) fn emit_batch<T>(b: Batch<T>, emit: &mut dyn FnMut(&T) -> bool) -> Option<usize> {
    let mut full = None;
    for (num, s) in b.into_iter().flatten() {
        if full.is_none() && !emit(&s) {
            full = Some(num);
        }
    }
    full
}

/// The header fields of every message of a reply
#[derive(Clone, Copy)]
pub(crate) struct Reply {
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

impl Reply {
    /// One message: `hdr`, then what `attrs` adds; none of it if it
    /// does not fit
    pub fn put(
        &self,
        nb: &mut NlBuf<'_>,
        hdr: &[u8],
        attrs: impl FnOnce(&mut NlBuf<'_>) -> Result<(), KernelError>,
    ) -> Result<(), KernelError> {
        let m = nb.msg_put(self.ty, self.flags, self.seq, self.pid, hdr)?;
        if let Err(e) = attrs(nb) {
            nb.msg_cancel(m);
            return Err(e);
        }
        nb.msg_end(m);
        Ok(())
    }
}

/// A socket's cookie: what SO_COOKIE reads (Linux sock_gen_cookie)
pub(crate) fn cookie(ino: u64) -> [u32; 2] {
    [ino as u32, (ino >> 32) as u32]
}

/// Linux sock_diag_check_cookie; all ones (INET_DIAG_NOCOOKIE) is any
fn cookie_ok(want: [u32; 2], ino: u64) -> bool {
    want == [u32::MAX; 2] || want == cookie(ino)
}

enum DiagKind {
    Inet(inet::InetReq),
    Unix { states: u32, show: u32 },
    Packet { show: u32 },
    Netlink { protocol: u8, show: u32 },
}

struct DiagDump {
    kind: DiagKind,
    reply: Reply,
    pos: Pos,
    /// CAP_NET_ADMIN when the dump was asked for
    net_admin: bool,
}

impl DumpCb for DiagDump {
    fn fill(&mut self, sk: &NlSock, nb: &mut NlBuf<'_>) -> Result<bool, KernelError> {
        let (net, r, pos, admin) = (sk.net(), self.reply, &mut self.pos, self.net_admin);
        // Set by what stopped the walk: no room (false), or an error
        let mut end = Ok(true);
        let mut room = |nb: &NlBuf<'_>, res| {
            end = fit(nb, res);
            end == Ok(true)
        };
        match &self.kind {
            DiagKind::Inet(q) => q.walk(net, pos, &mut |e| {
                let res = q.fill(nb, &r, e, admin);
                room(nb, res)
            })?,
            DiagKind::Unix { states, show } => net.unix.walk_diag(pos, *states, &mut |s| {
                let res = s.diag_fill(nb, &r, *show);
                room(nb, res)
            }),
            DiagKind::Packet { show } => crate::net::packet::diag::walk(net, pos, &mut |s| {
                let res = s.diag_fill(nb, &r, *show, admin);
                room(nb, res)
            }),
            DiagKind::Netlink { protocol, show } => {
                super::diag::walk(net, pos, *protocol, &mut |s| {
                    let res = s.diag_fill(nb, &r, *show);
                    room(nb, res)
                })?;
            }
        }
        end
    }
}

/// A single reply of the size it needs: `fill` again with more room
/// until a page (Linux unix_diag_get_exact)
fn unicast(
    sk: &Arc<NlSock>,
    fill: impl Fn(&mut NlBuf<'_>) -> Result<(), KernelError>,
) -> Result<(), KernelError> {
    let mut size = 512;
    loop {
        let mut buf: Vec<u8> = nlmsg_new(size)?;
        match fill(&mut NlBuf::new(&mut buf, size)) {
            Ok(()) => {
                sk.unicast(kernel_skb(buf, 0));
                return Ok(());
            }
            Err(KernelError::MessageTooLong) if size < 4096 => size *= 2,
            Err(e) => return Err(e),
        }
    }
}

/// Linux unix_diag_get_exact
fn unix_one(sk: &Arc<NlSock>, r: &Reply, q: &UnixDiagReq) -> Result<(), KernelError> {
    if q.ino == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let s = sk
        .net()
        .unix
        .by_ino(u64::from(q.ino))
        .ok_or(KernelError::NotFound)?;
    if !cookie_ok(q.cookie, u64::from(q.ino)) {
        return Err(KernelError::StaleHandle);
    }
    unicast(sk, |nb| s.diag_fill(nb, r, q.show))
}

/// SOCK_DESTROY: no protocol has a destroy (Linux: TCP, UDP and raw do,
/// with CONFIG_INET_DIAG_DESTROY)
fn destroy(sk: &NlSock, family: u8, explicit: bool) -> KernelError {
    match family {
        AF_INET | AF_INET6 if !sk.net_capable(CAP_NET_ADMIN, explicit) => KernelError::NotPermitted,
        AF_INET | AF_INET6 | AF_UNIX | AF_PACKET | AF_NETLINK => KernelError::OperationNotSupported,
        _ => KernelError::NotFound,
    }
}

/// One request (Linux sock_diag_rcv_msg); true: a dump answers it
fn dispatch(sk: &Arc<NlSock>, h: &Hdr, p: &[u8], explicit: bool) -> Result<bool, KernelError> {
    const E: KernelError = KernelError::InvalidArgument;
    // Either bit of it (Linux sock_diag handlers: flags & NLM_F_DUMP)
    let dump = h.flags & NLM_F_DUMP != 0;
    let net_admin = sk.net_capable(CAP_NET_ADMIN, explicit);
    let reply = Reply {
        ty: h.ty,
        flags: if dump { NLM_F_MULTI } else { 0 },
        seq: h.seq,
        pid: sk.portid(),
    };
    let start = |kind| {
        let cb: Box<dyn DumpCb> = try_box(DiagDump {
            kind,
            reply,
            pos: Pos::default(),
            net_admin,
        })?;
        sk.dump_start(cb, h.seq).map(|()| true)
    };
    let inet = |q: inet::InetReq| {
        if dump {
            q.audit(net_admin)?;
            return start(DiagKind::Inet(q));
        }
        q.one(sk.net(), &mut |e| {
            unicast(sk, |nb| q.fill(nb, &reply, e, net_admin))
        })
        .map(|()| false)
    };
    if h.ty == TCPDIAG_GETSOCK {
        return inet(inet::InetReq::compat(p, dump)?);
    }
    if h.ty != SOCK_DIAG_BY_FAMILY && h.ty != SOCK_DESTROY {
        return Err(E);
    }
    let &[family, protocol, ..] = p else {
        return Err(E);
    };
    if family >= AF_MAX {
        return Err(E);
    }
    if h.ty == SOCK_DESTROY {
        return Err(destroy(sk, family, explicit));
    }
    match family {
        AF_INET | AF_INET6 => inet(inet::InetReq::parse(p)?),
        AF_UNIX => {
            let q = UnixDiagReq::read_from(p).ok_or(E)?;
            if !dump {
                return unix_one(sk, &reply, &q).map(|()| false);
            }
            start(DiagKind::Unix {
                states: q.states,
                show: q.show,
            })
        }
        // Linux has no single lookups for these two
        AF_PACKET | AF_NETLINK => {
            let q = ShowReq::read_from(p).ok_or(E)?;
            if family == AF_PACKET && protocol != 0 {
                return Err(E);
            }
            if !dump {
                return Err(KernelError::OperationNotSupported);
            }
            start(if family == AF_PACKET {
                DiagKind::Packet { show: q.show }
            } else {
                DiagKind::Netlink {
                    protocol,
                    show: q.show,
                }
            })
        }
        _ => Err(KernelError::NotFound),
    }
}

/// Kernel receiver for `NETLINK_SOCK_DIAG` (Linux `sock_diag_rcv`)
pub fn rcv(sk: &Arc<NlSock>, mut data: &[u8], explicit: bool, _creds: &Creds) {
    while data.len() >= NLMSG_HDRLEN {
        let Some(h) = Hdr::parse(data) else {
            return;
        };
        let len = h.len as usize;
        if len < NLMSG_HDRLEN || data.len() < len {
            return;
        }
        let msg = &data[..len];
        let res = if h.flags & NLM_F_REQUEST == 0 || h.ty < NLMSG_MIN_TYPE {
            Ok(false)
        } else {
            dispatch(sk, &h, &msg[NLMSG_HDRLEN..], explicit)
        };
        match res {
            Ok(true) => {}
            Ok(false) if h.flags & NLM_F_ACK != 0 => ack(sk, &h, msg, 0),
            Ok(false) => {}
            Err(e) => ack(sk, &h, msg, -e.errno()),
        }
        data = &data[align(len).min(data.len())..];
    }
}
