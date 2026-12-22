//! TCP, UDP and raw sockets (Linux net/ipv4/inet_diag.c, tcp_diag.c,
//! udp_diag.c, raw_diag.c)

use alloc::vec::Vec;
use core::mem::size_of;

use super::{AF_INET, AF_INET6, Attrs, NlBuf, Pos, Reply, SkMemInfo, bc, cookie, cookie_ok};
use crate::net::NetNamespace;
use crate::net::inet::af_inet::{Inet, ipf};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::sock::Sock;
use crate::util::error::KernelError;
use crate::util::pod::{FromBytes, IntoBytes};
use core::sync::atomic::Ordering;

pub(super) const IPPROTO_TCP: u32 = 6;
const IPPROTO_UDP: u32 = 17;
const IPPROTO_RAW: u32 = 255;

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

/// TCP_LISTEN's bit in `states`
const TCPF_LISTEN: u32 = 1 << 10;

/// struct inet_diag_sockid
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

/// struct inet_diag_req, of TCPDIAG_GETSOCK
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

/// struct inet_diag_req_v2 (`raw_protocol`: inet_diag_req_raw)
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

/// struct inet_diag_msg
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

/// struct inet_diag_meminfo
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

/// What a full socket has beyond a request or TIME_WAIT one (Linux
/// sk_fullsock)
pub(crate) struct FullSock<'a> {
    pub sk: &'a Sock,
    pub inet: &'a Inet,
    pub mem: SkMemInfo,
    /// A raw socket's protocol
    pub raw: Option<u8>,
    pub tcp: Option<&'a crate::net::tcp::TcpSock>,
}

/// One AF_INET/AF_INET6 socket as a walk finds it
#[derive(Default)]
pub(crate) struct InetDiagEntry<'a> {
    pub state: u8,
    pub timer: u8,
    pub retrans: u8,
    pub sport: u16,
    pub dport: u16,
    pub saddr: Ipv4Addr,
    pub daddr: Ipv4Addr,
    pub saddr6: Option<crate::net::Ipv6Addr>,
    pub daddr6: Option<crate::net::Ipv6Addr>,
    pub uid6: u32,
    pub ino6: u64,
    pub bound_if: u32,
    pub mark: u32,
    /// ms until the timer ends
    pub expires: u32,
    pub rqueue: u32,
    pub wqueue: u32,
    pub full: Option<FullSock<'a>>,
}

impl InetDiagEntry<'_> {
    fn ino(&self) -> u64 {
        let f = self.full.as_ref();
        f.map_or(self.ino6, |f| f.sk.ino.load(Ordering::Relaxed))
    }
}

/// Which sockets a dump lists, asked before a reference is taken
pub(crate) struct InetWant {
    states: u32,
    sport: u16,
    dport: u16,
    /// INET_DIAG_REQ_BYTECODE
    bc: Option<Vec<u8>>,
}

impl InetWant {
    /// Listeners (Linux tcp_diag_dump: none with a peer's port)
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

/// A protocol's walk of its sockets that pass the `InetWant`, from the
/// `Pos` on
type Walk = fn(&NetNamespace, &mut Pos, &InetWant, &mut dyn FnMut(&InetDiagEntry<'_>) -> bool);

/// A parsed request
pub(super) struct InetReq {
    /// Address family (`AF_INET` or `AF_INET6`)
    family: u8,
    /// INET_DIAG_REQ_PROTOCOL, else the header's
    protocol: u32,
    raw_protocol: u8,
    ext: u8,
    id: SockId,
    want: InetWant,
}

impl InetReq {
    /// SOCK_DIAG_BY_FAMILY (Linux inet_diag_handler_cmd)
    pub fn parse(p: &[u8]) -> Result<Self, KernelError> {
        let q = ReqV2::read_from(p).ok_or(KernelError::InvalidArgument)?;
        Self::new(q, &p[size_of::<ReqV2>()..])
    }

    /// TCPDIAG_GETSOCK (Linux inet_diag_rcv_msg_compat), whose dump is
    /// of every family
    pub fn compat(p: &[u8], dump: bool) -> Result<Self, KernelError> {
        let q = CompatReq::read_from(p).ok_or(KernelError::InvalidArgument)?;
        let v2 = ReqV2 {
            family: if dump { AF_INET } else { q.family },
            protocol: IPPROTO_TCP as u8,
            ext: q.ext,
            raw_protocol: 0,
            states: q.states,
            id: q.id,
        };
        Self::new(v2, &p[size_of::<CompatReq>()..])
    }

    /// With the attributes `a` (Linux inet_diag_parse_attrs)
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
    /// room; ENOENT for a protocol without a table (Linux
    /// __inet_diag_dump)
    pub fn walk(
        &self,
        net: &NetNamespace,
        pos: &mut Pos,
        emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
    ) -> Result<(), KernelError> {
        if self.family == AF_INET6 {
            return self.walk6(net, pos, emit);
        }
        let walk: Walk = match self.protocol {
            IPPROTO_TCP => crate::net::tcp::diag::walk,
            IPPROTO_UDP => crate::net::udp::walk_diag,
            IPPROTO_RAW => crate::net::inet::raw::walk_diag,
            _ => return Err(KernelError::NotFound),
        };
        if self.family == AF_INET {
            walk(net, pos, &self.want, emit);
        }
        Ok(())
    }

    fn walk6(
        &self,
        net: &NetNamespace,
        pos: &mut Pos,
        emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
    ) -> Result<(), KernelError> {
        let skip = pos.slot;
        match self.protocol {
            IPPROTO_TCP => {
                let rows = crate::net::inet6::tcp6::snapshot_diag(net);
                for (i, r) in rows.iter().enumerate().skip(skip) {
                    let e = InetDiagEntry {
                        state: r.state,
                        sport: r.lport,
                        dport: r.rport,
                        saddr6: Some(r.laddr),
                        daddr6: Some(r.raddr),
                        uid6: r.uid,
                        ino6: r.ino,
                        rqueue: r.rxq as u32,
                        wqueue: r.txq as u32,
                        ..Default::default()
                    };
                    if self.want.matches(&e) && !emit(&e) {
                        pos.slot = i;
                        return Ok(());
                    }
                    pos.slot = i + 1;
                }
            }
            IPPROTO_UDP => {
                let rows = crate::net::inet6::udp6::snapshot_diag(net);
                for (i, r) in rows.iter().enumerate().skip(skip) {
                    let e = InetDiagEntry {
                        state: if r.connected { 1 } else { 7 },
                        sport: r.lport,
                        dport: r.rport,
                        saddr6: Some(r.laddr),
                        daddr6: Some(r.raddr),
                        uid6: r.uid,
                        ino6: r.ino,
                        rqueue: r.rxq_bytes as u32,
                        ..Default::default()
                    };
                    if self.want.matches(&e) && !emit(&e) {
                        pos.slot = i;
                        return Ok(());
                    }
                    pos.slot = i + 1;
                }
            }
            IPPROTO_RAW => {
                let rows = crate::net::inet6::raw6::snapshot_diag(net);
                for (i, r) in rows.iter().enumerate().skip(skip) {
                    let e = InetDiagEntry {
                        state: 7,
                        sport: u16::from(r.proto),
                        saddr6: Some(r.laddr),
                        daddr6: Some(r.raddr),
                        uid6: r.uid,
                        ino6: r.ino,
                        rqueue: r.rxq_bytes as u32,
                        ..Default::default()
                    };
                    if self.want.matches(&e) && !emit(&e) {
                        pos.slot = i;
                        return Ok(());
                    }
                    pos.slot = i + 1;
                }
            }
            _ => return Err(KernelError::NotFound),
        }
        Ok(())
    }

    /// The one socket the request names (Linux inet_diag_cmd_exact ->
    /// dump_one), each protocol by its own lookup: TCP's local address
    /// is the request's source, UDP's the destination ("swapped for
    /// historical reasons")
    pub fn one(
        &self,
        net: &NetNamespace,
        f: &mut dyn FnMut(&InetDiagEntry<'_>) -> Result<(), KernelError>,
    ) -> Result<(), KernelError> {
        let (src, dst) = (
            Ipv4Addr::from_be_bytes(self.id.src[0]),
            Ipv4Addr::from_be_bytes(self.id.dst[0]),
        );
        let (sport, dport, dif) = (self.want.sport, self.want.dport, self.id.idiag_if);
        let known = matches!(self.protocol, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_RAW);
        if !known || self.family == AF_INET6 {
            return Err(KernelError::NotFound);
        }
        if self.family != AF_INET {
            return Err(KernelError::InvalidArgument);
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
        let r = match self.protocol {
            IPPROTO_TCP => {
                let ok = checked(KernelError::NotFound);
                let tuple = crate::net::tcp::output::Tuple {
                    laddr: src,
                    lport: sport,
                    raddr: dst,
                    rport: dport,
                };
                crate::net::tcp::diag::one(net, &tuple, dif, &mut |e| ok(e).and_then(|()| f(e)))
            }
            IPPROTO_UDP => {
                let ok = checked(KernelError::StaleHandle);
                crate::net::udp::diag_one(net, (src, sport), (dst, dport), dif, &mut |e| {
                    ok(e).and_then(|()| f(e))
                })
            }
            _ => crate::net::inet::raw::diag_one(net, self.raw_protocol, dst, src, dif, f),
        };
        r.unwrap_or(Err(KernelError::NotFound))
    }

    fn asks(&self, ext: u16) -> bool {
        self.ext & (1 << (ext - 1)) != 0
    }

    /// The message of one socket (Linux inet_sk_diag_fill,
    /// tcp_twsk_diag_fill, tcp_req_diag_fill)
    pub fn fill(
        &self,
        nb: &mut NlBuf<'_>,
        r: &Reply,
        e: &InetDiagEntry<'_>,
        net_admin: bool,
    ) -> Result<(), KernelError> {
        let mut id = SockId::zeroed();
        id.sport = e.sport.to_be_bytes();
        id.dport = e.dport.to_be_bytes();
        id.src[0] = e.saddr.to_be_bytes();
        let family = if let (Some(s6), Some(d6)) = (e.saddr6, e.daddr6) {
            let sb = s6.octets();
            let db = d6.octets();
            for i in 0..4 {
                id.src[i].copy_from_slice(&sb[4 * i..4 * i + 4]);
                id.dst[i].copy_from_slice(&db[4 * i..4 * i + 4]);
            }
            AF_INET6
        } else {
            id.src[0] = e.saddr.to_be_bytes();
            id.dst[0] = e.daddr.to_be_bytes();
            AF_INET
        };
        id.idiag_if = e.bound_if;
        id.cookie = cookie(e.ino());
        let hdr = Msg {
            family,
            state: e.state,
            timer: e.timer,
            retrans: e.retrans,
            id,
            expires: e.expires,
            rqueue: e.rqueue,
            wqueue: e.wqueue,
            uid: e.full.as_ref().map_or(e.uid6, |f| f.sk.cred.fsuid),
            inode: e.ino() as u32,
        };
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

    /// The other attributes (Linux inet_diag_msg_attrs_fill, then
    /// inet_sk_diag_fill)
    fn fill_full(&self, nb: &mut NlBuf<'_>, f: &FullSock<'_>) -> Result<(), KernelError> {
        // INET_DIAG_CLASS_ID's own bit does not fit in `ext`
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

/// struct inet_diag_sockopt: two bytes of flags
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
