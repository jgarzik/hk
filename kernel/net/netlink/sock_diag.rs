//! NETLINK_SOCK_DIAG (Linux net/core/sock_diag.c, inet_diag.c, unix/diag.c,
//! packet/diag.c, netlink/diag.c)
//!
//! Answers `ss` and socket diagnostic tools for `AF_INET` (TCP, UDP, RAW),
//! `AF_INET6` (empty dumps while IPv6 is absent), `AF_UNIX`, `AF_PACKET`, and
//! `AF_NETLINK` via zero-allocation `NlBuf` resumable dumps under RCU /
//! existing bucket locks.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;

use super::attr::{Hdr, NLMSG_HDRLEN, NlBuf, align, nlmsg_new};
use super::rtnetlink::DUMP_SIZE;
use super::{
    Creds, DumpCb, NLM_F_ACK, NLM_F_DUMP, NLM_F_MULTI, NLM_F_REQUEST, NLMSG_MIN_TYPE, NlSock, ack,
    kernel_skb,
};
use crate::net::ipv4::Ipv4Addr;
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;
use crate::util::pod::{FromBytes, IntoBytes};

// Message types (Linux include/uapi/linux/sock_diag.h, inet_diag.h)
const TCPDIAG_GETSOCK: u16 = 18;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;

// Families
const AF_UNIX: u8 = 1;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const AF_NETLINK: u8 = 16;
const AF_PACKET: u8 = 17;
const AF_MAX: u8 = 46;

// IP protocols
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_RAW: u8 = 255;

// inet_diag attributes / extension bits (Linux include/uapi/linux/inet_diag.h)
const INET_DIAG_MEMINFO: u16 = 1;
const INET_DIAG_SKMEMINFO: u16 = 7;

// unix_diag show flags & attrs (Linux include/uapi/linux/unix_diag.h)
const UDIAG_SHOW_NAME: u32 = 0x0000_0001;
const UDIAG_SHOW_RQLEN: u32 = 0x0000_0010;
const UDIAG_SHOW_MEMINFO: u32 = 0x0000_0020;
const UDIAG_SHOW_UID: u32 = 0x0000_0040;
const UNIX_DIAG_NAME: u16 = 0;
const UNIX_DIAG_RQLEN: u16 = 4;
const UNIX_DIAG_MEMINFO: u16 = 5;
const UNIX_DIAG_SHUTDOWN: u16 = 6;
const UNIX_DIAG_UID: u16 = 7;

// packet_diag show flags & attrs (Linux include/uapi/linux/packet_diag.h)
const PACKET_SHOW_INFO: u32 = 0x0000_0001;
const PACKET_SHOW_MEMINFO: u32 = 0x0000_0010;
const PACKET_DIAG_INFO: u16 = 0;
const PACKET_DIAG_UID: u16 = 5;
const PACKET_DIAG_MEMINFO: u16 = 6;

// netlink_diag show flags & attrs (Linux include/uapi/linux/netlink_diag.h)
const NDIAG_SHOW_MEMINFO: u32 = 0x0000_0001;
const NDIAG_PROTO_ALL: u8 = 0xff;
const NETLINK_DIAG_MEMINFO: u16 = 0;

// Linux UAPI sock_diag structures, verified zero-padding via `pod!` and exact
// ABI sizes at compile time.

#[repr(C)]
#[derive(Clone, Copy)]
struct InetDiagSockId {
    sport: [u8; 2],
    dport: [u8; 2],
    src: [[u8; 4]; 4],
    dst: [[u8; 4]; 4],
    idiag_if: u32,
    cookie: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct InetDiagReq {
    family: u8,
    src_len: u8,
    dst_len: u8,
    ext: u8,
    id: InetDiagSockId,
    states: u32,
    dbs: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct InetDiagReqV2 {
    family: u8,
    protocol: u8,
    ext: u8,
    pad: u8,
    states: u32,
    id: InetDiagSockId,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct InetDiagMsg {
    family: u8,
    state: u8,
    timer: u8,
    retrans: u8,
    id: InetDiagSockId,
    expires: u32,
    rqueue: u32,
    wqueue: u32,
    uid: u32,
    inode: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct InetDiagMemInfo {
    rmem: u32,
    wmem: u32,
    fmem: u32,
    tmem: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SkMemInfo {
    rmem_alloc: u32,
    rcvbuf: u32,
    wmem_alloc: u32,
    sndbuf: u32,
    fwd_alloc: u32,
    wmem_queued: u32,
    optmem: u32,
    backlog: u32,
    drops: u32,
}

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

#[repr(C)]
#[derive(Clone, Copy)]
struct UnixDiagMsg {
    family: u8,
    stype: u8,
    state: u8,
    pad: u8,
    ino: u32,
    cookie: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UnixDiagRqLen {
    rqueue: u32,
    wqueue: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PacketDiagReq {
    family: u8,
    protocol: u8,
    pad: u16,
    ino: u32,
    show: u32,
    cookie: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PacketDiagMsg {
    family: u8,
    stype: u8,
    num: u16,
    ino: u32,
    cookie: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PacketDiagInfo {
    index: u32,
    version: u32,
    reserve: u32,
    copy_thresh: u32,
    tstamp: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NetlinkDiagReq {
    family: u8,
    protocol: u8,
    pad: u16,
    ino: u32,
    show: u32,
    cookie: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NetlinkDiagMsg {
    family: u8,
    stype: u8,
    protocol: u8,
    state: u8,
    portid: u32,
    dst_portid: u32,
    dst_group: u32,
    ino: u32,
    cookie: [u32; 2],
}

crate::pod!(
    InetDiagSockId { sport, dport, src, dst, idiag_if, cookie };
    InetDiagReq { family, src_len, dst_len, ext, id, states, dbs };
    InetDiagReqV2 { family, protocol, ext, pad, states, id };
    InetDiagMsg { family, state, timer, retrans, id, expires, rqueue, wqueue, uid, inode };
    InetDiagMemInfo { rmem, wmem, fmem, tmem };
    SkMemInfo {
        rmem_alloc, rcvbuf, wmem_alloc, sndbuf, fwd_alloc,
        wmem_queued, optmem, backlog, drops
    };
    UnixDiagReq { family, protocol, pad, states, ino, show, cookie };
    UnixDiagMsg { family, stype, state, pad, ino, cookie };
    UnixDiagRqLen { rqueue, wqueue };
    PacketDiagReq { family, protocol, pad, ino, show, cookie };
    PacketDiagMsg { family, stype, num, ino, cookie };
    PacketDiagInfo { index, version, reserve, copy_thresh, tstamp, flags };
    NetlinkDiagReq { family, protocol, pad, ino, show, cookie };
    NetlinkDiagMsg {
        family, stype, protocol, state, portid, dst_portid, dst_group, ino, cookie
    };
);

const _: () = {
    assert!(size_of::<InetDiagSockId>() == 48);
    assert!(size_of::<InetDiagReq>() == 60);
    assert!(size_of::<InetDiagReqV2>() == 56);
    assert!(size_of::<InetDiagMsg>() == 72);
    assert!(size_of::<InetDiagMemInfo>() == 16);
    assert!(size_of::<SkMemInfo>() == 36);
    assert!(size_of::<UnixDiagReq>() == 24);
    assert!(size_of::<UnixDiagMsg>() == 16);
    assert!(size_of::<UnixDiagRqLen>() == 8);
    assert!(size_of::<PacketDiagReq>() == 20);
    assert!(size_of::<PacketDiagMsg>() == 16);
    assert!(size_of::<PacketDiagInfo>() == 24);
    assert!(size_of::<NetlinkDiagReq>() == 20);
    assert!(size_of::<NetlinkDiagMsg>() == 28);
};

/// Snapshot of one IPv4 socket (TCP, UDP, or RAW) for `inet_diag_msg`
#[derive(Clone, Copy)]
pub(crate) struct InetDiagEntry {
    pub state: u8,
    pub timer: u8,
    pub retrans: u8,
    pub sport: u16,
    pub dport: u16,
    pub saddr: Ipv4Addr,
    pub daddr: Ipv4Addr,
    pub bound_if: u32,
    pub expires: u32,
    pub rqueue: u32,
    pub wqueue: u32,
    pub uid: u32,
    pub ino: u32,
    pub rmem: u32,
    pub rcvbuf: u32,
    pub wmem: u32,
    pub sndbuf: u32,
    pub drops: u32,
    pub proto: u16,
}

/// Snapshot of one AF_UNIX socket for `unix_diag_msg`
pub(crate) struct UnixDiagEntry<'a> {
    pub stype: u8,
    pub state: u8,
    pub ino: u32,
    pub name: Option<&'a [u8]>,
    pub rqueue: u32,
    pub wqueue: u32,
    pub shutdown: u8,
    pub uid: u32,
    pub rmem: u32,
    pub rcvbuf: u32,
    pub wmem: u32,
    pub sndbuf: u32,
    pub drops: u32,
}

/// Snapshot of one AF_PACKET socket for `packet_diag_msg`
#[derive(Clone, Copy)]
pub(crate) struct PacketDiagEntry {
    pub stype: u8,
    pub num: u16,
    pub ifindex: u32,
    pub ino: u32,
    pub uid: u32,
    pub rmem: u32,
    pub rcvbuf: u32,
    pub wmem: u32,
    pub sndbuf: u32,
    pub drops: u32,
}

/// Snapshot of one AF_NETLINK socket for `netlink_diag_msg`
#[derive(Clone, Copy)]
pub(crate) struct NlDiagEntry {
    pub stype: u8,
    pub protocol: u8,
    pub state: u8,
    pub portid: u32,
    pub dst_portid: u32,
    pub dst_group: u32,
    pub ino: u32,
    pub rmem: u32,
    pub rcvbuf: u32,
    pub sndbuf: u32,
    pub drops: u32,
}

#[derive(Clone, Copy)]
enum DiagKind {
    Empty,
    Inet {
        proto: u8,
        raw_proto: u8,
        ext: u8,
        states: u32,
    },
    Unix {
        states: u32,
        show: u32,
    },
    Packet {
        show: u32,
    },
    Netlink {
        protocol: u8,
        show: u32,
    },
}

struct DiagDump {
    kind: DiagKind,
    msg_type: u16,
    flags: u16,
    seq: u32,
    pid: u32,
    skip: usize,
}

fn sk_meminfo(rmem: u32, rcvbuf: u32, wmem: u32, sndbuf: u32, drops: u32) -> SkMemInfo {
    SkMemInfo {
        rmem_alloc: rmem,
        rcvbuf,
        wmem_alloc: wmem,
        sndbuf,
        fwd_alloc: 0,
        wmem_queued: 0,
        optmem: 0,
        backlog: 0,
        drops,
    }
}

fn fill_inet(
    nb: &mut NlBuf<'_>,
    e: &InetDiagEntry,
    ext: u8,
    msg_type: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let mut id = InetDiagSockId::zeroed();
    id.sport = e.sport.to_be_bytes();
    id.dport = e.dport.to_be_bytes();
    id.src[0] = e.saddr.to_be_bytes();
    id.dst[0] = e.daddr.to_be_bytes();
    id.idiag_if = e.bound_if;
    id.cookie = [e.ino, 0];

    let hdr = InetDiagMsg {
        family: AF_INET,
        state: e.state,
        timer: e.timer,
        retrans: e.retrans,
        id,
        expires: e.expires,
        rqueue: e.rqueue,
        wqueue: e.wqueue,
        uid: e.uid,
        inode: e.ino,
    };

    let m = nb.msg_put(msg_type, flags, seq, pid, hdr.as_bytes())?;
    if ext & (1 << (INET_DIAG_MEMINFO - 1)) != 0 {
        let mi = InetDiagMemInfo {
            rmem: e.rmem,
            wmem: e.wmem,
            fmem: 0,
            tmem: 0,
        };
        if let Err(err) = nb.put(INET_DIAG_MEMINFO, mi.as_bytes()) {
            nb.msg_cancel(m);
            return Err(err);
        }
    }
    if ext & (1 << (INET_DIAG_SKMEMINFO - 1)) != 0 {
        let sm = sk_meminfo(e.rmem, e.rcvbuf, e.wmem, e.sndbuf, e.drops);
        if let Err(err) = nb.put(INET_DIAG_SKMEMINFO, sm.as_bytes()) {
            nb.msg_cancel(m);
            return Err(err);
        }
    }
    nb.msg_end(m);
    Ok(())
}

fn fill_unix(
    nb: &mut NlBuf<'_>,
    e: &UnixDiagEntry<'_>,
    show: u32,
    msg_type: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let hdr = UnixDiagMsg {
        family: AF_UNIX,
        stype: e.stype,
        state: e.state,
        pad: 0,
        ino: e.ino,
        cookie: [e.ino, 0],
    };

    let m = nb.msg_put(msg_type, flags, seq, pid, hdr.as_bytes())?;
    if show & UDIAG_SHOW_NAME != 0
        && let Some(name) = e.name
        && let Err(err) = nb.put(UNIX_DIAG_NAME, name)
    {
        nb.msg_cancel(m);
        return Err(err);
    }
    if show & UDIAG_SHOW_RQLEN != 0 {
        let rq = UnixDiagRqLen {
            rqueue: e.rqueue,
            wqueue: e.wqueue,
        };
        if let Err(err) = nb.put(UNIX_DIAG_RQLEN, rq.as_bytes()) {
            nb.msg_cancel(m);
            return Err(err);
        }
    }
    if show & UDIAG_SHOW_MEMINFO != 0 {
        let sm = sk_meminfo(e.rmem, e.rcvbuf, e.wmem, e.sndbuf, e.drops);
        if let Err(err) = nb.put(UNIX_DIAG_MEMINFO, sm.as_bytes()) {
            nb.msg_cancel(m);
            return Err(err);
        }
    }
    if let Err(err) = nb.put(UNIX_DIAG_SHUTDOWN, &[e.shutdown]) {
        nb.msg_cancel(m);
        return Err(err);
    }
    if show & UDIAG_SHOW_UID != 0
        && let Err(err) = nb.put_u32(UNIX_DIAG_UID, e.uid)
    {
        nb.msg_cancel(m);
        return Err(err);
    }
    nb.msg_end(m);
    Ok(())
}

fn fill_packet(
    nb: &mut NlBuf<'_>,
    e: &PacketDiagEntry,
    show: u32,
    msg_type: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let hdr = PacketDiagMsg {
        family: AF_PACKET,
        stype: e.stype,
        num: e.num,
        ino: e.ino,
        cookie: [e.ino, 0],
    };

    let m = nb.msg_put(msg_type, flags, seq, pid, hdr.as_bytes())?;
    if show & PACKET_SHOW_INFO != 0 {
        let mut info = PacketDiagInfo::zeroed();
        info.index = e.ifindex;
        if let Err(err) = nb.put(PACKET_DIAG_INFO, info.as_bytes()) {
            nb.msg_cancel(m);
            return Err(err);
        }
        if let Err(err) = nb.put_u32(PACKET_DIAG_UID, e.uid) {
            nb.msg_cancel(m);
            return Err(err);
        }
    }
    if show & PACKET_SHOW_MEMINFO != 0 {
        let sm = sk_meminfo(e.rmem, e.rcvbuf, e.wmem, e.sndbuf, e.drops);
        if let Err(err) = nb.put(PACKET_DIAG_MEMINFO, sm.as_bytes()) {
            nb.msg_cancel(m);
            return Err(err);
        }
    }
    nb.msg_end(m);
    Ok(())
}

fn fill_netlink(
    nb: &mut NlBuf<'_>,
    e: &NlDiagEntry,
    show: u32,
    msg_type: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Result<(), KernelError> {
    let hdr = NetlinkDiagMsg {
        family: AF_NETLINK,
        stype: e.stype,
        protocol: e.protocol,
        state: e.state,
        portid: e.portid,
        dst_portid: e.dst_portid,
        dst_group: e.dst_group,
        ino: e.ino,
        cookie: [e.ino, 0],
    };

    let m = nb.msg_put(msg_type, flags, seq, pid, hdr.as_bytes())?;
    if show & NDIAG_SHOW_MEMINFO != 0 {
        let sm = sk_meminfo(e.rmem, e.rcvbuf, 0, e.sndbuf, e.drops);
        if let Err(err) = nb.put(NETLINK_DIAG_MEMINFO, sm.as_bytes()) {
            nb.msg_cancel(m);
            return Err(err);
        }
    }
    nb.msg_end(m);
    Ok(())
}

impl DumpCb for DiagDump {
    fn fill(&mut self, sk: &NlSock, buf: &mut Vec<u8>) -> Result<bool, KernelError> {
        let net = sk.net();
        let (mt, f, seq, pid) = (self.msg_type, self.flags, self.seq, self.pid);
        let mut nb = NlBuf::new(buf, DUMP_SIZE);
        let mut idx = 0usize;
        let mut full = false;

        match self.kind {
            DiagKind::Empty => return Ok(true),
            DiagKind::Inet {
                proto,
                raw_proto,
                ext,
                states,
            } => {
                let mut emit = |e: InetDiagEntry| -> bool {
                    if proto == IPPROTO_RAW && raw_proto != 0 && e.proto != u16::from(raw_proto) {
                        return true;
                    }
                    let bit = 1u32.checked_shl(u32::from(e.state)).unwrap_or(0);
                    if states & bit == 0 {
                        return true;
                    }
                    if idx < self.skip {
                        idx += 1;
                        return true;
                    }
                    match fill_inet(&mut nb, &e, ext, mt, f, seq, pid) {
                        Ok(()) => {
                            idx += 1;
                            self.skip = idx;
                            true
                        }
                        Err(_) => {
                            full = true;
                            false
                        }
                    }
                };
                match proto {
                    IPPROTO_TCP => crate::net::tcp::info::walk_diag(net, &mut emit),
                    IPPROTO_UDP => crate::net::udp::walk_diag(net, &mut emit),
                    IPPROTO_RAW => crate::net::raw::walk_diag(net, &mut emit),
                    _ => return Err(KernelError::NotFound),
                }
            }
            DiagKind::Unix { states, show } => {
                net.unix.walk_diag(|e| {
                    let bit = 1u32.checked_shl(u32::from(e.state)).unwrap_or(0);
                    if states & bit == 0 {
                        return true;
                    }
                    if idx < self.skip {
                        idx += 1;
                        return true;
                    }
                    match fill_unix(&mut nb, &e, show, mt, f, seq, pid) {
                        Ok(()) => {
                            idx += 1;
                            self.skip = idx;
                            true
                        }
                        Err(_) => {
                            full = true;
                            false
                        }
                    }
                });
            }
            DiagKind::Packet { show } => {
                crate::net::packet::walk_diag(net, |e| {
                    if idx < self.skip {
                        idx += 1;
                        return true;
                    }
                    match fill_packet(&mut nb, &e, show, mt, f, seq, pid) {
                        Ok(()) => {
                            idx += 1;
                            self.skip = idx;
                            true
                        }
                        Err(_) => {
                            full = true;
                            false
                        }
                    }
                });
            }
            DiagKind::Netlink { protocol, show } => {
                super::walk_diag(net, |e| {
                    if protocol != NDIAG_PROTO_ALL && e.protocol != protocol {
                        return true;
                    }
                    if idx < self.skip {
                        idx += 1;
                        return true;
                    }
                    match fill_netlink(&mut nb, &e, show, mt, f, seq, pid) {
                        Ok(()) => {
                            idx += 1;
                            self.skip = idx;
                            true
                        }
                        Err(_) => {
                            full = true;
                            false
                        }
                    }
                });
            }
        }
        Ok(!full)
    }
}

/// Non-dump exact IPv4 socket query (Linux `inet_diag_get_exact`)
fn inet_get_exact(
    sk: &Arc<NlSock>,
    h: &Hdr,
    proto: u8,
    raw_proto: u8,
    ext: u8,
    id: &InetDiagSockId,
) -> Result<(), KernelError> {
    let sport = u16::from_be_bytes(id.sport);
    let dport = u16::from_be_bytes(id.dport);
    let saddr = Ipv4Addr::from_be_bytes(id.src[0]);
    let daddr = Ipv4Addr::from_be_bytes(id.dst[0]);
    let check_cookie = id.cookie != [u32::MAX, u32::MAX];

    let mut found: Option<InetDiagEntry> = None;
    let mut check = |e: InetDiagEntry| -> bool {
        if proto == IPPROTO_RAW && raw_proto != 0 && e.proto != u16::from(raw_proto) {
            return true;
        }
        if id.idiag_if != 0 && e.bound_if != id.idiag_if {
            return true;
        }
        if check_cookie && id.cookie != [e.ino, 0] {
            return true;
        }
        if e.sport == sport && e.dport == dport && e.saddr == saddr && e.daddr == daddr {
            found = Some(e);
            return false;
        }
        true
    };
    let net = sk.net();
    match proto {
        IPPROTO_TCP => crate::net::tcp::info::walk_diag(net, &mut check),
        IPPROTO_UDP => crate::net::udp::walk_diag(net, &mut check),
        IPPROTO_RAW => crate::net::raw::walk_diag(net, &mut check),
        _ => return Err(KernelError::NotFound),
    }
    let e = found.ok_or(KernelError::NotFound)?;
    let mut buf = nlmsg_new(256)?;
    let mut nb = NlBuf::new(&mut buf, 256);
    fill_inet(&mut nb, &e, ext, h.ty, 0, h.seq, sk.portid())?;
    sk.unicast(kernel_skb(buf, 0));
    Ok(())
}

fn dispatch(sk: &Arc<NlSock>, h: &Hdr, payload: &[u8]) -> Result<bool, KernelError> {
    let dump = h.flags & NLM_F_DUMP == NLM_F_DUMP;
    match h.ty {
        TCPDIAG_GETSOCK => {
            let req = InetDiagReq::read_from(payload).ok_or(KernelError::InvalidArgument)?;
            let kind = match req.family {
                AF_INET => DiagKind::Inet {
                    proto: IPPROTO_TCP,
                    raw_proto: 0,
                    ext: req.ext,
                    states: req.states,
                },
                AF_INET6 => DiagKind::Empty,
                _ => return Err(KernelError::NotFound),
            };
            if !dump {
                if req.family == AF_INET6 {
                    return Err(KernelError::NotFound);
                }
                inet_get_exact(sk, h, IPPROTO_TCP, 0, req.ext, &req.id)?;
                return Ok(false);
            }
            start_dump(sk, h, kind)?;
            Ok(true)
        }
        SOCK_DESTROY => {
            if payload.len() < 2 || payload[0] >= AF_MAX {
                return Err(KernelError::InvalidArgument);
            }
            if !matches!(
                payload[0],
                AF_INET | AF_INET6 | AF_UNIX | AF_PACKET | AF_NETLINK
            ) {
                return Err(KernelError::NotFound);
            }
            if !crate::task::capable(crate::task::CAP_NET_ADMIN) {
                return Err(KernelError::NotPermitted);
            }
            Err(KernelError::OperationNotSupported)
        }
        SOCK_DIAG_BY_FAMILY => {
            if payload.len() < 2 {
                return Err(KernelError::InvalidArgument);
            }
            let fam = payload[0];
            if fam >= AF_MAX {
                return Err(KernelError::InvalidArgument);
            }
            match fam {
                AF_INET | AF_INET6 => {
                    let req =
                        InetDiagReqV2::read_from(payload).ok_or(KernelError::InvalidArgument)?;
                    if !matches!(req.protocol, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_RAW) {
                        return Err(KernelError::NotFound);
                    }
                    if fam == AF_INET6 {
                        return if dump {
                            start_dump(sk, h, DiagKind::Empty)?;
                            Ok(true)
                        } else {
                            Err(KernelError::NotFound)
                        };
                    }
                    if !dump {
                        inet_get_exact(sk, h, req.protocol, req.pad, req.ext, &req.id)?;
                        return Ok(false);
                    }
                    start_dump(
                        sk,
                        h,
                        DiagKind::Inet {
                            proto: req.protocol,
                            raw_proto: req.pad,
                            ext: req.ext,
                            states: req.states,
                        },
                    )?;
                    Ok(true)
                }
                AF_UNIX => {
                    let req =
                        UnixDiagReq::read_from(payload).ok_or(KernelError::InvalidArgument)?;
                    if !dump {
                        return Err(KernelError::OperationNotSupported);
                    }
                    start_dump(
                        sk,
                        h,
                        DiagKind::Unix {
                            states: req.states,
                            show: req.show,
                        },
                    )?;
                    Ok(true)
                }
                AF_PACKET => {
                    let req =
                        PacketDiagReq::read_from(payload).ok_or(KernelError::InvalidArgument)?;
                    if !dump {
                        return Err(KernelError::OperationNotSupported);
                    }
                    start_dump(sk, h, DiagKind::Packet { show: req.show })?;
                    Ok(true)
                }
                AF_NETLINK => {
                    let req =
                        NetlinkDiagReq::read_from(payload).ok_or(KernelError::InvalidArgument)?;
                    if !dump {
                        return Err(KernelError::OperationNotSupported);
                    }
                    start_dump(
                        sk,
                        h,
                        DiagKind::Netlink {
                            protocol: req.protocol,
                            show: req.show,
                        },
                    )?;
                    Ok(true)
                }
                _ => Err(KernelError::NotFound),
            }
        }
        _ => Err(KernelError::InvalidArgument),
    }
}

fn start_dump(sk: &Arc<NlSock>, h: &Hdr, kind: DiagKind) -> Result<(), KernelError> {
    let cb: Box<dyn DumpCb> = try_box(DiagDump {
        kind,
        msg_type: h.ty,
        flags: NLM_F_MULTI,
        seq: h.seq,
        pid: sk.portid(),
        skip: 0,
    })?;
    sk.dump_start(cb, h.seq)
}

/// Kernel receiver for `NETLINK_SOCK_DIAG` (Linux `sock_diag_rcv`)
pub fn rcv(sk: &Arc<NlSock>, mut data: &[u8], _explicit: bool, _creds: &Creds) {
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
            dispatch(sk, &h, &msg[NLMSG_HDRLEN..])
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
