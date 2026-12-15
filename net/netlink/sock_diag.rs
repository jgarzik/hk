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

use super::attr::{Hdr, NLMSG_HDRLEN, NlBuf, align, nlmsg_new};
use super::rtnetlink::DUMP_SIZE;
use super::{
    Creds, DumpCb, NLM_F_ACK, NLM_F_DUMP, NLM_F_MULTI, NLM_F_REQUEST, NLMSG_MIN_TYPE, NlSock, ack,
    kernel_skb,
};
use crate::net::ipv4::Ipv4Addr;
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;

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

fn sk_meminfo(rmem: u32, rcvbuf: u32, wmem: u32, sndbuf: u32, drops: u32) -> [u8; 36] {
    let mut b = [0u8; 36];
    b[0..4].copy_from_slice(&rmem.to_ne_bytes()); // SK_MEMINFO_RMEM_ALLOC
    b[4..8].copy_from_slice(&rcvbuf.to_ne_bytes()); // SK_MEMINFO_RCVBUF
    b[8..12].copy_from_slice(&wmem.to_ne_bytes()); // SK_MEMINFO_WMEM_ALLOC
    b[12..16].copy_from_slice(&sndbuf.to_ne_bytes()); // SK_MEMINFO_SNDBUF
    // FWD_ALLOC [16..20], WMEM_QUEUED [20..24], OPTMEM [24..28], BACKLOG [28..32]: 0
    b[32..36].copy_from_slice(&drops.to_ne_bytes()); // SK_MEMINFO_DROPS
    b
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
    let mut hdr = [0u8; 72];
    hdr[0] = AF_INET;
    hdr[1] = e.state;
    hdr[2] = e.timer;
    hdr[3] = e.retrans;
    // struct inet_diag_sockid (48 bytes at [4..52])
    hdr[4..6].copy_from_slice(&e.sport.to_be_bytes());
    hdr[6..8].copy_from_slice(&e.dport.to_be_bytes());
    hdr[8..12].copy_from_slice(&e.saddr.to_be_bytes());
    hdr[24..28].copy_from_slice(&e.daddr.to_be_bytes());
    hdr[40..44].copy_from_slice(&e.bound_if.to_ne_bytes());
    hdr[44..48].copy_from_slice(&e.ino.to_ne_bytes());
    hdr[48..52].copy_from_slice(&0u32.to_ne_bytes());
    hdr[52..56].copy_from_slice(&e.expires.to_ne_bytes());
    hdr[56..60].copy_from_slice(&e.rqueue.to_ne_bytes());
    hdr[60..64].copy_from_slice(&e.wqueue.to_ne_bytes());
    hdr[64..68].copy_from_slice(&e.uid.to_ne_bytes());
    hdr[68..72].copy_from_slice(&e.ino.to_ne_bytes());

    let m = nb.msg_put(msg_type, flags, seq, pid, &hdr)?;
    if ext & (1 << (INET_DIAG_MEMINFO - 1)) != 0 {
        let mut mi = [0u8; 16];
        mi[0..4].copy_from_slice(&e.rmem.to_ne_bytes());
        mi[4..8].copy_from_slice(&e.wmem.to_ne_bytes());
        if let Err(err) = nb.put(INET_DIAG_MEMINFO, &mi) {
            nb.msg_cancel(m);
            return Err(err);
        }
    }
    if ext & (1 << (INET_DIAG_SKMEMINFO - 1)) != 0 {
        let sm = sk_meminfo(e.rmem, e.rcvbuf, e.wmem, e.sndbuf, e.drops);
        if let Err(err) = nb.put(INET_DIAG_SKMEMINFO, &sm) {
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
    let mut hdr = [0u8; 16];
    hdr[0] = AF_UNIX;
    hdr[1] = e.stype;
    hdr[2] = e.state;
    hdr[3] = 0;
    hdr[4..8].copy_from_slice(&e.ino.to_ne_bytes());
    hdr[8..12].copy_from_slice(&e.ino.to_ne_bytes());
    hdr[12..16].copy_from_slice(&0u32.to_ne_bytes());

    let m = nb.msg_put(msg_type, flags, seq, pid, &hdr)?;
    if show & UDIAG_SHOW_NAME != 0
        && let Some(name) = e.name
        && let Err(err) = nb.put(UNIX_DIAG_NAME, name)
    {
        nb.msg_cancel(m);
        return Err(err);
    }
    if show & UDIAG_SHOW_RQLEN != 0 {
        let mut rq = [0u8; 8];
        rq[0..4].copy_from_slice(&e.rqueue.to_ne_bytes());
        rq[4..8].copy_from_slice(&e.wqueue.to_ne_bytes());
        if let Err(err) = nb.put(UNIX_DIAG_RQLEN, &rq) {
            nb.msg_cancel(m);
            return Err(err);
        }
    }
    if show & UDIAG_SHOW_MEMINFO != 0 {
        let sm = sk_meminfo(e.rmem, e.rcvbuf, e.wmem, e.sndbuf, e.drops);
        if let Err(err) = nb.put(UNIX_DIAG_MEMINFO, &sm) {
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
    let mut hdr = [0u8; 16];
    hdr[0] = AF_PACKET;
    hdr[1] = e.stype;
    hdr[2..4].copy_from_slice(&e.num.to_ne_bytes());
    hdr[4..8].copy_from_slice(&e.ino.to_ne_bytes());
    hdr[8..12].copy_from_slice(&e.ino.to_ne_bytes());
    hdr[12..16].copy_from_slice(&0u32.to_ne_bytes());

    let m = nb.msg_put(msg_type, flags, seq, pid, &hdr)?;
    if show & PACKET_SHOW_INFO != 0 {
        let mut info = [0u8; 24];
        info[0..4].copy_from_slice(&e.ifindex.to_ne_bytes());
        if let Err(err) = nb.put(PACKET_DIAG_INFO, &info) {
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
        if let Err(err) = nb.put(PACKET_DIAG_MEMINFO, &sm) {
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
    let mut hdr = [0u8; 28];
    hdr[0] = AF_NETLINK;
    hdr[1] = e.stype;
    hdr[2] = e.protocol;
    hdr[3] = e.state;
    hdr[4..8].copy_from_slice(&e.portid.to_ne_bytes());
    hdr[8..12].copy_from_slice(&e.dst_portid.to_ne_bytes());
    hdr[12..16].copy_from_slice(&e.dst_group.to_ne_bytes());
    hdr[16..20].copy_from_slice(&e.ino.to_ne_bytes());
    hdr[20..24].copy_from_slice(&e.ino.to_ne_bytes());
    hdr[24..28].copy_from_slice(&0u32.to_ne_bytes());

    let m = nb.msg_put(msg_type, flags, seq, pid, &hdr)?;
    if show & NDIAG_SHOW_MEMINFO != 0 {
        let sm = sk_meminfo(e.rmem, e.rcvbuf, 0, e.sndbuf, e.drops);
        if let Err(err) = nb.put(NETLINK_DIAG_MEMINFO, &sm) {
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
    id: &[u8],
) -> Result<(), KernelError> {
    let sport = u16::from_be_bytes([id[0], id[1]]);
    let dport = u16::from_be_bytes([id[2], id[3]]);
    let saddr = Ipv4Addr::new(id[4], id[5], id[6], id[7]);
    let daddr = Ipv4Addr::new(id[20], id[21], id[22], id[23]);
    let idiag_if = u32::from_ne_bytes([id[36], id[37], id[38], id[39]]);
    let cookie0 = u32::from_ne_bytes([id[40], id[41], id[42], id[43]]);
    let cookie1 = u32::from_ne_bytes([id[44], id[45], id[46], id[47]]);
    let check_cookie = cookie0 != u32::MAX || cookie1 != u32::MAX;

    let mut found: Option<InetDiagEntry> = None;
    let mut check = |e: InetDiagEntry| -> bool {
        if proto == IPPROTO_RAW && raw_proto != 0 && e.proto != u16::from(raw_proto) {
            return true;
        }
        if idiag_if != 0 && e.bound_if != idiag_if {
            return true;
        }
        if check_cookie && (cookie0 != e.ino || cookie1 != 0) {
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
    sk.queue(kernel_skb(buf, 0));
    Ok(())
}

fn dispatch(sk: &Arc<NlSock>, h: &Hdr, payload: &[u8]) -> Result<bool, KernelError> {
    let dump = h.flags & NLM_F_DUMP == NLM_F_DUMP;
    match h.ty {
        TCPDIAG_GETSOCK => {
            // Legacy struct inet_diag_req (60 bytes)
            if payload.len() < 60 {
                return Err(KernelError::InvalidArgument);
            }
            let fam = payload[0];
            let ext = payload[3];
            let states = u32::from_ne_bytes(payload[52..56].try_into().unwrap());
            let kind = match fam {
                AF_INET => DiagKind::Inet {
                    proto: IPPROTO_TCP,
                    raw_proto: 0,
                    ext,
                    states,
                },
                AF_INET6 => DiagKind::Empty,
                _ => return Err(KernelError::NotFound),
            };
            if !dump {
                if fam == AF_INET6 {
                    return Err(KernelError::NotFound);
                }
                inet_get_exact(sk, h, IPPROTO_TCP, 0, ext, &payload[4..52])?;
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
                    // struct inet_diag_req_v2 (56 bytes)
                    if payload.len() < 56 {
                        return Err(KernelError::InvalidArgument);
                    }
                    let proto = payload[1];
                    let ext = payload[2];
                    let pad = payload[3];
                    let states = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
                    if !matches!(proto, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_RAW) {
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
                        inet_get_exact(sk, h, proto, pad, ext, &payload[8..56])?;
                        return Ok(false);
                    }
                    start_dump(
                        sk,
                        h,
                        DiagKind::Inet {
                            proto,
                            raw_proto: pad,
                            ext,
                            states,
                        },
                    )?;
                    Ok(true)
                }
                AF_UNIX => {
                    // struct unix_diag_req (24 bytes)
                    if payload.len() < 24 {
                        return Err(KernelError::InvalidArgument);
                    }
                    if !dump {
                        return Err(KernelError::OperationNotSupported);
                    }
                    let states = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
                    let show = u32::from_ne_bytes(payload[12..16].try_into().unwrap());
                    start_dump(sk, h, DiagKind::Unix { states, show })?;
                    Ok(true)
                }
                AF_PACKET => {
                    // struct packet_diag_req (20 bytes)
                    if payload.len() < 20 {
                        return Err(KernelError::InvalidArgument);
                    }
                    if !dump {
                        return Err(KernelError::OperationNotSupported);
                    }
                    let show = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
                    start_dump(sk, h, DiagKind::Packet { show })?;
                    Ok(true)
                }
                AF_NETLINK => {
                    // struct netlink_diag_req (20 bytes)
                    if payload.len() < 20 {
                        return Err(KernelError::InvalidArgument);
                    }
                    if !dump {
                        return Err(KernelError::OperationNotSupported);
                    }
                    let protocol = payload[1];
                    let show = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
                    start_dump(sk, h, DiagKind::Netlink { protocol, show })?;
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
