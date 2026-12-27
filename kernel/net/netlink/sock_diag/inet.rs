//! TCP, UDP and raw sockets (Linux `net/ipv4/inet_diag.c`, `tcp_diag.c`,
//! `udp_diag.c`, `raw_diag.c`).

use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::Ordering;

use super::{AF_INET, AF_INET6, Attrs, NlBuf, Pos, Reply, SkMemInfo, bc, cookie, cookie_ok};
use crate::net::NetNamespace;
use crate::net::core::sock::Sock;
use crate::net::inet::af_inet::{Inet, ipf};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet6::ipv6::Ipv6Addr;
use crate::net::uapi::{IPPROTO_RAW, IPPROTO_TCP, IPPROTO_UDP, IpAddr};
use crate::util::error::KernelError;
use crate::util::pod::{FromBytes, IntoBytes};

// Request attributes
const INET_DIAG_REQ_BYTECODE: u16 = 1;
const INET_DIAG_REQ_PROTOCOL: u16 = 3;

// Reply attributes; the first eight are asked for by their bit in
// `ext`, SHUTDOWN always comes
const INET_DIAG_MEMINFO: u16 = 1;
const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_CONG: u16 = 4;
const INET_DIAG_TOS: u16 = 5;
const INET_DIAG_TCLASS: u16 = 6;
const INET_DIAG_SKMEMINFO: u16 = 7;
const INET_DIAG_SHUTDOWN: u16 = 8;
const INET_DIAG_PROTOCOL: u16 = 10;
const INET_DIAG_MARK: u16 = 15;
const INET_DIAG_CLASS_ID: u16 = 17;
const INET_DIAG_SOCKOPT: u16 = 22;

/// `TCP_LISTEN`'s bit in `states`
const TCPF_LISTEN: u32 = 1 << 10;

/// `struct inet_diag_sockid`
#[repr(C)]
#[derive(Clone, Copy)]
struct SockId {
    sport: [u8; 2],
    dport: [u8; 2],
    src: [[u8; 4]; 4],
    dst: [[u8; 4]; 4],
    idiag_if: u32,
    cookie: [u32; 2],
}

/// `struct inet_diag_req`, of `TCPDIAG_GETSOCK`
#[repr(C)]
#[derive(Clone, Copy)]
struct CompatReq {
    family: u8,
    src_len: u8,
    dst_len: u8,
    ext: u8,
    id: SockId,
    states: u32,
    dbs: u32,
}

/// `struct inet_diag_req_v2` (`raw_protocol`: `inet_diag_req_raw`)
#[repr(C)]
#[derive(Clone, Copy)]
struct ReqV2 {
    family: u8,
    protocol: u8,
    ext: u8,
    raw_protocol: u8,
    states: u32,
    id: SockId,
}

/// `struct inet_diag_msg`
#[repr(C)]
#[derive(Clone, Copy)]
struct Msg {
    family: u8,
    state: u8,
    timer: u8,
    retrans: u8,
    id: SockId,
    expires: u32,
    rqueue: u32,
    wqueue: u32,
    uid: u32,
    inode: u32,
}

/// `struct inet_diag_meminfo`
#[repr(C)]
#[derive(Clone, Copy)]
struct MemInfo {
    rmem: u32,
    wmem: u32,
    fmem: u32,
    tmem: u32,
}

crate::pod!(
    SockId { sport, dport, src, dst, idiag_if, cookie };
    CompatReq { family, src_len, dst_len, ext, id, states, dbs };
    ReqV2 { family, protocol, ext, raw_protocol, states, id };
    Msg { family, state, timer, retrans, id, expires, rqueue, wqueue, uid, inode };
    MemInfo { rmem, wmem, fmem, tmem };
);

const _: () = {
    assert!(size_of::<SockId>() == 48);
    assert!(size_of::<CompatReq>() == 60);
    assert!(size_of::<ReqV2>() == 56);
    assert!(size_of::<Msg>() == 72);
    assert!(size_of::<MemInfo>() == 16);
};

/// Encode a family-neutral [`IpAddr`] into a `struct inet_diag_sockid`
/// 4x4-byte address slot (`id.src` / `id.dst`).
fn encode_ip(addr: IpAddr) -> [[u8; 4]; 4] {
    let mut out = [[0u8; 4]; 4];
    match addr {
        IpAddr::V4(v4) => out[0] = v4.to_be_bytes(),
        IpAddr::V6(v6) => {
            let b = v6.octets();
            for (dst, chunk) in out.iter_mut().zip(b.as_chunks::<4>().0) {
                *dst = *chunk;
            }
        }
    }
    out
}

/// Decode a `struct inet_diag_sockid` 4x4-byte address slot for `family`.
fn decode_ip(family: u8, raw: &[[u8; 4]; 4]) -> Result<IpAddr, KernelError> {
    match u16::from(family) {
        AF_INET => Ok(IpAddr::V4(Ipv4Addr::from_be_bytes(raw[0]))),
        AF_INET6 => {
            let mut b = [0u8; 16];
            for (i, word) in raw.iter().enumerate() {
                b[4 * i..4 * i + 4].copy_from_slice(word);
            }
            Ok(IpAddr::V6(Ipv6Addr::from_bytes(b)))
        }
        _ => Err(KernelError::InvalidArgument),
    }
}

/// What a full socket has beyond a request or `TIME_WAIT` one (Linux
/// `sk_fullsock`).
pub(crate) struct FullSock<'a> {
    pub sk: &'a Sock,
    pub inet: &'a Inet,
    pub mem: SkMemInfo,
    /// A raw socket's protocol
    pub raw: Option<u8>,
    pub tcp: Option<&'a crate::net::tcp::TcpSock>,
}

/// One `AF_INET` or `AF_INET6` socket as a walk finds it.
#[derive(Default)]
pub(crate) struct InetDiagEntry<'a> {
    pub state: u8,
    pub timer: u8,
    pub retrans: u8,
    pub sport: u16,
    pub dport: u16,
    pub saddr: IpAddr,
    pub daddr: IpAddr,
    /// Fallback UID when `full` is `None`.
    pub uid: u32,
    /// Fallback inode when `full` is `None`.
    pub ino: u64,
    pub bound_if: u32,
    pub mark: u32,
    /// ms until the timer ends
    pub expires: u32,
    pub rqueue: u32,
    pub wqueue: u32,
    pub full: Option<FullSock<'a>>,
}

impl InetDiagEntry<'_> {
    fn family(&self) -> u8 {
        self.saddr.family().as_u8()
    }

    fn ino(&self) -> u64 {
        self.full
            .as_ref()
            .map_or(self.ino, |f| f.sk.ino.load(Ordering::Relaxed))
    }

    fn uid(&self) -> u32 {
        self.full
            .as_ref()
            .map_or(self.uid, |f| f.sk.cred.fsuid.raw())
    }
}

/// Build the family-neutral `struct inet_diag_msg` header for `e`.
fn build_diag_msg(e: &InetDiagEntry<'_>) -> Msg {
    debug_assert_eq!(e.saddr.family(), e.daddr.family());
    let ino = e.ino();
    Msg {
        family: e.family(),
        state: e.state,
        timer: e.timer,
        retrans: e.retrans,
        id: SockId {
            sport: e.sport.to_be_bytes(),
            dport: e.dport.to_be_bytes(),
            src: encode_ip(e.saddr),
            dst: encode_ip(e.daddr),
            idiag_if: e.bound_if,
            cookie: cookie(ino),
        },
        expires: e.expires,
        rqueue: e.rqueue,
        wqueue: e.wqueue,
        uid: e.uid(),
        inode: ino as u32,
    }
}

/// Which sockets a dump lists, asked before a reference is taken.
pub(crate) struct InetWant {
    states: u32,
    sport: u16,
    dport: u16,
    /// `INET_DIAG_REQ_BYTECODE`
    bc: Option<Vec<u8>>,
}

impl InetWant {
    /// Listeners (Linux `tcp_diag_dump`: none with a peer's port)
    pub fn listeners(&self) -> bool {
        self.states & TCPF_LISTEN != 0 && self.dport == 0
    }

    /// Others than listeners
    pub fn others(&self) -> bool {
        self.states & !TCPF_LISTEN != 0
    }

    pub fn matches(&self, e: &InetDiagEntry<'_>) -> bool {
        self.states & 1u32.checked_shl(e.state.into()).unwrap_or(0) != 0
            && (self.sport == 0 || self.sport == e.sport)
            && (self.dport == 0 || self.dport == e.dport)
            && self.bc.as_deref().is_none_or(|b| bc::run(b, e))
    }
}

/// A protocol's walk of its sockets that pass the [`InetWant`], from `Pos` on.
type Walk = fn(&NetNamespace, &mut Pos, &InetWant, &mut dyn FnMut(&InetDiagEntry<'_>) -> bool);

/// A parsed request.
pub(super) struct InetReq {
    /// Address family (`AF_INET` or `AF_INET6`)
    family: u8,
    /// `INET_DIAG_REQ_PROTOCOL`, else the header's
    protocol: u32,
    raw_protocol: u8,
    ext: u8,
    id: SockId,
    want: InetWant,
}

impl InetReq {
    /// `SOCK_DIAG_BY_FAMILY` (Linux `inet_diag_handler_cmd`)
    pub fn parse(p: &[u8]) -> Result<Self, KernelError> {
        let q = ReqV2::read_from(p).ok_or(KernelError::InvalidArgument)?;
        Self::new(q, &p[size_of::<ReqV2>()..])
    }

    /// `TCPDIAG_GETSOCK` (Linux `inet_diag_rcv_msg_compat`), whose dump is
    /// of every family
    pub fn compat(p: &[u8], dump: bool) -> Result<Self, KernelError> {
        let q = CompatReq::read_from(p).ok_or(KernelError::InvalidArgument)?;
        let v2 = ReqV2 {
            family: if dump { AF_INET as u8 } else { q.family },
            protocol: IPPROTO_TCP,
            ext: q.ext,
            raw_protocol: 0,
            states: q.states,
            id: q.id,
        };
        Self::new(v2, &p[size_of::<CompatReq>()..])
    }

    /// With the attributes `a` (Linux `inet_diag_parse_attrs`)
    fn new(q: ReqV2, a: &[u8]) -> Result<Self, KernelError> {
        let a = Attrs::parse_lenient(a, INET_DIAG_REQ_PROTOCOL);
        let protocol = match a.get(INET_DIAG_REQ_PROTOCOL) {
            None => u32::from(q.protocol),
            Some(b) => {
                let b = b.try_into().map_err(|_| KernelError::InvalidArgument)?;
                u32::from_ne_bytes(b)
            }
        };
        let bc = match a.get(INET_DIAG_REQ_BYTECODE) {
            Some(b) => Some(crate::util::kmem::try_to_vec(b)?),
            None => None,
        };
        Ok(Self {
            family: q.family,
            protocol,
            raw_protocol: q.raw_protocol,
            ext: q.ext,
            id: q.id,
            want: InetWant {
                states: q.states,
                sport: u16::from_be_bytes(q.id.sport),
                dport: u16::from_be_bytes(q.id.dport),
                bc,
            },
        })
    }

    /// Check a dump's filter before it runs
    pub fn audit(&self, net_admin: bool) -> Result<(), KernelError> {
        match &self.want.bc {
            Some(b) => bc::audit(b, net_admin),
            None => Ok(()),
        }
    }

    /// Show the sockets asked for from `pos` on, until `emit` has no
    /// room; `ENOENT` for a protocol without a table (Linux `__inet_diag_dump`).
    pub fn walk(
        &self,
        net: &NetNamespace,
        pos: &mut Pos,
        emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
    ) -> Result<(), KernelError> {
        let walk: Walk = match (u16::from(self.family), u8::try_from(self.protocol).ok()) {
            (AF_INET, Some(IPPROTO_TCP)) => crate::net::tcp::diag::walk,
            (AF_INET, Some(IPPROTO_UDP)) => crate::net::udp::walk_diag,
            (AF_INET, Some(IPPROTO_RAW)) => crate::net::inet::raw::walk_diag,
            (AF_INET6, Some(IPPROTO_TCP)) => crate::net::tcp::diag::walk6,
            (AF_INET6, Some(IPPROTO_UDP)) => crate::net::udp::walk_diag6,
            (AF_INET6, Some(IPPROTO_RAW)) => crate::net::inet::raw::walk_diag6,
            (_, Some(IPPROTO_TCP | IPPROTO_UDP | IPPROTO_RAW)) => return Ok(()),
            _ => return Err(KernelError::NotFound),
        };
        walk(net, pos, &self.want, emit);
        Ok(())
    }

    /// The one socket the request names (Linux `inet_diag_cmd_exact` ->
    /// `dump_one`).
    pub fn one(
        &self,
        net: &NetNamespace,
        f: &mut dyn FnMut(&InetDiagEntry<'_>) -> Result<(), KernelError>,
    ) -> Result<(), KernelError> {
        let (sport, dport, dif) = (self.want.sport, self.want.dport, self.id.idiag_if);
        let proto = u8::try_from(self.protocol).ok();
        let known = matches!(proto, Some(IPPROTO_TCP | IPPROTO_UDP | IPPROTO_RAW));
        if !known {
            return Err(KernelError::NotFound);
        }
        let checked = |stale| {
            move |e: &InetDiagEntry<'_>| {
                if cookie_ok(self.id.cookie, e.ino()) {
                    Ok(())
                } else {
                    Err(stale)
                }
            }
        };
        let src = decode_ip(self.family, &self.id.src)?;
        let dst = decode_ip(self.family, &self.id.dst)?;
        match (src, dst) {
            (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
                if proto != Some(IPPROTO_TCP) {
                    return Err(KernelError::NotFound);
                }
                let ok = checked(KernelError::NotFound);
                let tuple = crate::net::tcp::output::Tuple::v6(src6, sport, dst6, dport);
                crate::net::tcp::diag::one6(net, &tuple, dif, &mut |e| ok(e).and_then(|()| f(e)))
                    .unwrap_or(Err(KernelError::NotFound))
            }
            (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
                let r = match proto {
                    Some(IPPROTO_TCP) => {
                        let ok = checked(KernelError::NotFound);
                        let tuple = crate::net::tcp::output::Tuple::v4(src4, sport, dst4, dport);
                        crate::net::tcp::diag::one(net, &tuple, dif, &mut |e| {
                            ok(e).and_then(|()| f(e))
                        })
                    }
                    Some(IPPROTO_UDP) => {
                        let ok = checked(KernelError::StaleHandle);
                        crate::net::udp::diag_one(
                            net,
                            (src4, sport),
                            (dst4, dport),
                            dif,
                            &mut |e| ok(e).and_then(|()| f(e)),
                        )
                    }
                    _ => {
                        crate::net::inet::raw::diag_one(net, self.raw_protocol, dst4, src4, dif, f)
                    }
                };
                r.unwrap_or(Err(KernelError::NotFound))
            }
            _ => Err(KernelError::InvalidArgument),
        }
    }

    fn asks(&self, ext: u16) -> bool {
        self.ext & (1 << (ext - 1)) != 0
    }

    /// The message of one socket (Linux `inet_sk_diag_fill`,
    /// `tcp_twsk_diag_fill`, `tcp_req_diag_fill`).
    pub fn fill(
        &self,
        nb: &mut NlBuf<'_>,
        r: &Reply,
        e: &InetDiagEntry<'_>,
        net_admin: bool,
    ) -> Result<(), KernelError> {
        let hdr = build_diag_msg(e);
        r.put(nb, hdr.as_bytes(), |nb| {
            if let Some(f) = &e.full {
                nb.put(INET_DIAG_SHUTDOWN, &[f.sk.shutdown()])?;
                if self.asks(INET_DIAG_TOS) {
                    nb.put(INET_DIAG_TOS, &[f.inet.tos()])?;
                }
            }
            if net_admin {
                nb.put_u32(INET_DIAG_MARK, e.mark)?;
            }
            match &e.full {
                Some(f) => self.fill_full(nb, f),
                None => Ok(()),
            }
        })
    }

    /// The other attributes (Linux `inet_diag_msg_attrs_fill`, then
    /// `inet_sk_diag_fill`).
    fn fill_full(&self, nb: &mut NlBuf<'_>, f: &FullSock<'_>) -> Result<(), KernelError> {
        if self.asks(INET_DIAG_TCLASS) {
            nb.put_u32(INET_DIAG_CLASS_ID, f.sk.priority.load(Ordering::Relaxed))?;
        }
        nb.put(INET_DIAG_SOCKOPT, &sockopt(f))?;
        if self.asks(INET_DIAG_MEMINFO) {
            let m = MemInfo {
                rmem: f.mem.rmem_alloc,
                wmem: f.mem.wmem_queued,
                fmem: f.mem.fwd_alloc,
                tmem: f.mem.wmem_alloc,
            };
            nb.put(INET_DIAG_MEMINFO, m.as_bytes())?;
        }
        if self.asks(INET_DIAG_SKMEMINFO) {
            nb.put(INET_DIAG_SKMEMINFO, f.mem.as_bytes())?;
        }
        if let Some(p) = f.raw {
            nb.put(INET_DIAG_PROTOCOL, &[p])?;
        }
        if let Some(t) = f.tcp
            && (self.asks(INET_DIAG_INFO) || self.asks(INET_DIAG_CONG))
        {
            let (info, cong) = t.diag_info();
            if self.asks(INET_DIAG_INFO) {
                nb.put(INET_DIAG_INFO, &info)?;
            }
            if self.asks(INET_DIAG_CONG) {
                nb.put_str(INET_DIAG_CONG, cong)?;
            }
        }
        Ok(())
    }
}

/// `struct inet_diag_sockopt`: two bytes of flags.
fn sockopt(f: &FullSock<'_>) -> [u8; 2] {
    let bit = |on: bool, n: u32| u8::from(on) << n;
    let i = f.inet;
    [
        bit(i.flag(ipf::RECVERR), 0)
            | bit(f.tcp.is_some(), 1)
            | bit(i.flag(ipf::FREEBIND), 2)
            | bit(i.flag(ipf::HDRINCL), 3)
            | bit(i.flag(ipf::MC_LOOP), 4)
            | bit(i.flag(ipf::TRANSPARENT), 5)
            // IP_MULTICAST_ALL, which cannot be cleared here
            | bit(true, 6),
        bit(i.flag(ipf::BIND_NO_PORT), 0) | bit(f.tcp.is_some_and(|t| t.defer_connect()), 2),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::netlink::attr::{Hdr, NLMSG_HDRLEN, nlmsg_new};

    #[test]
    fn ip_encode_decode_roundtrip_v4_and_v6() {
        let v4 = IpAddr::V4(Ipv4Addr::from_be_bytes([192, 0, 2, 10]));
        let enc4 = encode_ip(v4);
        assert_eq!(enc4[0], [192, 0, 2, 10]);
        assert_eq!(enc4[1..], [[0; 4]; 3]);
        assert_eq!(decode_ip(AF_INET as u8, &enc4), Ok(v4));

        let v6_bytes = [
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x42,
        ];
        let v6 = IpAddr::V6(Ipv6Addr::from_bytes(v6_bytes));
        let enc6 = encode_ip(v6);
        assert_eq!(decode_ip(AF_INET6 as u8, &enc6), Ok(v6));
        assert_eq!(decode_ip(99, &enc6), Err(KernelError::InvalidArgument));
    }

    #[test]
    fn fill_encodes_v4_and_v6_diag_msg() {
        let reply = Reply {
            ty: super::super::SOCK_DIAG_BY_FAMILY,
            flags: 0,
            seq: 42,
            pid: 7,
        };
        let req = InetReq {
            family: AF_INET as u8,
            protocol: u32::from(IPPROTO_TCP),
            raw_protocol: 0,
            ext: 0,
            id: SockId::zeroed(),
            want: InetWant {
                states: !0,
                sport: 0,
                dport: 0,
                bc: None,
            },
        };

        // IPv4 entry
        let s4 = Ipv4Addr::from_be_bytes([10, 0, 0, 1]);
        let d4 = Ipv4Addr::from_be_bytes([10, 0, 0, 2]);
        let e4 = InetDiagEntry {
            state: 1,
            sport: 443,
            dport: 51234,
            saddr: IpAddr::V4(s4),
            daddr: IpAddr::V4(d4),
            uid: 1000,
            ino: 0x0001_0002_0003_0004,
            bound_if: 2,
            mark: 0x99,
            rqueue: 12,
            wqueue: 34,
            ..InetDiagEntry::default()
        };
        let mut buf4 = nlmsg_new(256).unwrap();
        {
            let mut nb = NlBuf::new(&mut buf4, 256);
            req.fill(&mut nb, &reply, &e4, true).unwrap();
        }
        let h4 = Hdr::parse(&buf4).unwrap();
        assert_eq!(h4.seq, 42);
        let msg4 = Msg::read_from(&buf4[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(u16::from(msg4.family), AF_INET);
        assert_eq!(msg4.state, 1);
        assert_eq!(u16::from_be_bytes(msg4.id.sport), 443);
        assert_eq!(u16::from_be_bytes(msg4.id.dport), 51234);
        assert_eq!(decode_ip(AF_INET as u8, &msg4.id.src), Ok(IpAddr::V4(s4)));
        assert_eq!(decode_ip(AF_INET as u8, &msg4.id.dst), Ok(IpAddr::V4(d4)));
        assert_eq!(msg4.id.idiag_if, 2);
        assert_eq!(msg4.id.cookie, cookie(e4.ino));
        assert_eq!(msg4.uid, 1000);
        assert_eq!(msg4.inode, e4.ino as u32);
        assert_eq!(msg4.rqueue, 12);
        assert_eq!(msg4.wqueue, 34);

        // IPv6 entry
        let s6 = Ipv6Addr::from_bytes([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let d6 = Ipv6Addr::from_bytes([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let e6 = InetDiagEntry {
            state: 10,
            sport: 8080,
            dport: 0,
            saddr: IpAddr::V6(s6),
            daddr: IpAddr::V6(d6),
            uid: 0,
            ino: 77,
            bound_if: 5,
            ..InetDiagEntry::default()
        };
        let mut buf6 = nlmsg_new(256).unwrap();
        {
            let mut nb = NlBuf::new(&mut buf6, 256);
            req.fill(&mut nb, &reply, &e6, false).unwrap();
        }
        let msg6 = Msg::read_from(&buf6[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(u16::from(msg6.family), AF_INET6);
        assert_eq!(msg6.state, 10);
        assert_eq!(u16::from_be_bytes(msg6.id.sport), 8080);
        assert_eq!(u16::from_be_bytes(msg6.id.dport), 0);
        assert_eq!(decode_ip(AF_INET6 as u8, &msg6.id.src), Ok(IpAddr::V6(s6)));
        assert_eq!(decode_ip(AF_INET6 as u8, &msg6.id.dst), Ok(IpAddr::V6(d6)));
        assert_eq!(msg6.id.idiag_if, 5);
        assert_eq!(msg6.id.cookie, cookie(77));
        assert_eq!(msg6.inode, 77);
    }
}
