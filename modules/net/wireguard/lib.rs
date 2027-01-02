//! Loadable WireGuard L3 VPN module (`wireguard.ko`).
//!
//! Implements the Linux WireGuard protocol (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`),
//! cryptokey routing (`AllowedIPs` for IPv4 + IPv6), RTNL link kind `"wireguard"`
//! (`ARPHRD_NONE` / `IFF_NOARP` / `IFF_POINTOPOINT`), and `NETLINK_GENERIC` family
//! `"wireguard"` (`WG_CMD_GET_DEVICE`, `WG_CMD_SET_DEVICE`) compatible with
//! standard `wg(8)` and `wg-quick(8)`.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    test,
    allow(
        dead_code,
        unused_imports,
        reason = "module entrypoints are cfg(not(test))"
    )
)]

extern crate alloc;

mod allowedips;
mod crypto;
mod noise;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use hk_mod::define_module;
use hk_mod::drv_abi::{
    HK_LINK_INFO_NONE, HkGenlOp, HkNetDev, HkNetDevOps, HkNlSock, HkRtnlLinkOps, HkSkb,
    HkVirtNetDevOps,
};
use hk_mod::err::{EEXIST, EINVAL, ENODEV, ENOENT, ENOMEM, ModResult};
use hk_mod::ksock::{AF_INET, AF_INET6, IPPROTO_UDP, KSock, SOCK_DGRAM, sockaddr_in, sockaddr_in6};
use hk_mod::net::{NetDevBorrow, NetDevWeak, Skb};
use hk_mod::net_ext::{
    GenlFamilyReg, netdev_alloc_rtnl, netdev_ifindex, netif_rx, nl_unicast, rtnl_register_link_ops,
    rtnl_unregister_link_ops, skb_linearize, skb_set_csum_unnecessary, skb_set_dev,
};
use hk_mod::sync::{SleepMutex, SpinLock, current_time, monotonic_ns};
use hk_mod::work::{DelayedWork, HK_WQ_UNBOUND, Work, Workqueue};
use hk_mod::{ModuleSlot, get_random_bytes, try_arc, try_vec};

use crate::allowedips::{AllowedIp, AllowedIpAddr, AllowedIps};
use crate::crypto::{encode_tai64n, is_zero_key, x25519_base, zeroize};
use crate::noise::{
    COOKIE_REPLY_LEN, HANDSHAKE_INIT_LEN, HANDSHAKE_RESP_LEN, Keypair, MSG_COOKIE_REPLY,
    MSG_HANDSHAKE_INIT, MSG_HANDSHAKE_RESP, MSG_TRANSPORT_DATA, PendingHandshake,
    REKEY_AFTER_MESSAGES, REKEY_AFTER_TIME_NS, consume_cookie_reply, consume_initiation,
    consume_response, create_initiation, create_response,
};

// ============================================================================
// WireGuard UAPI constants (include/uapi/linux/wireguard.h)
// ============================================================================

const WG_GENL_NAME: &str = "wireguard";
const WG_GENL_VERSION: u8 = 1;

const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;

const GENL_CMD_CAP_DO: u32 = 0x02;
const GENL_CMD_CAP_DUMP: u32 = 0x04;
const GENL_UNS_ADMIN_PERM: u32 = 0x10;

const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 0x02;
const NLM_F_DUMP: u16 = 0x300;
const NLA_F_NESTED: u16 = 0x8000;

const WGDEVICE_F_REPLACE_PEERS: u32 = 1;

const WGPEER_F_REMOVE_ME: u32 = 1;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
const WGPEER_F_UPDATE_ONLY: u32 = 4;

const WGALLOWEDIP_F_REMOVE_ME: u32 = 1;

const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_FWMARK: u16 = 7;
const WGDEVICE_A_PEERS: u16 = 8;

const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_PRESHARED_KEY: u16 = 2;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_A_PROTOCOL_VERSION: u16 = 10;

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;
const WGALLOWEDIP_A_FLAGS: u16 = 4;

const TX_QUEUE_CAP: usize = 256;
const RX_QUEUE_CAP: usize = 256;
const STAGED_PER_PEER_CAP: usize = 64;
const REKEY_TIMEOUT_NS: u64 = 5_000_000_000;
const TIMER_TICK_MS: u64 = 1000;

// ============================================================================
// Netlink attribute parsing and building helpers (host-endian WireGuard NLA)
// ============================================================================

struct NlaIter<'a> {
    buf: &'a [u8],
}

impl<'a> NlaIter<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
}

impl<'a> Iterator for NlaIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.len() < 4 {
            return None;
        }
        let len = usize::from(u16::from_ne_bytes([self.buf[0], self.buf[1]]));
        let ty = u16::from_ne_bytes([self.buf[2], self.buf[3]]) & 0x3fff;
        if len < 4 || len > self.buf.len() {
            self.buf = &[];
            return None;
        }
        let val = &self.buf[4..len];
        let step = (len + 3) & !3;
        self.buf = &self.buf[step.min(self.buf.len())..];
        Some((ty, val))
    }
}

fn nla_u8(v: &[u8]) -> Option<u8> {
    v.first().copied()
}

fn nla_u16(v: &[u8]) -> Option<u16> {
    v.get(..2).map(|b| u16::from_ne_bytes([b[0], b[1]]))
}

fn nla_u32(v: &[u8]) -> Option<u32> {
    v.get(..4)
        .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

fn nla_str(v: &[u8]) -> String {
    let end = v.iter().position(|&b| b == 0).unwrap_or(v.len());
    String::from(core::str::from_utf8(&v[..end]).unwrap_or(""))
}

struct NlBuilder {
    buf: Vec<u8>,
}

impl NlBuilder {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn begin_genl(&mut self, fam_id: u16, flags: u16, seq: u32, portid: u32, cmd: u8) -> usize {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u32.to_ne_bytes());
        self.buf.extend_from_slice(&fam_id.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&seq.to_ne_bytes());
        self.buf.extend_from_slice(&portid.to_ne_bytes());
        self.buf.push(cmd);
        self.buf.push(WG_GENL_VERSION);
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        start
    }

    fn end_msg(&mut self, start: usize) {
        let len = (self.buf.len() - start) as u32;
        self.buf[start..start + 4].copy_from_slice(&len.to_ne_bytes());
        while self.buf.len() & 3 != 0 {
            self.buf.push(0);
        }
    }

    fn push_done(&mut self, seq: u32, portid: u32) {
        let start = self.buf.len();
        self.buf.extend_from_slice(&20u32.to_ne_bytes());
        self.buf.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        self.buf.extend_from_slice(&NLM_F_MULTI.to_ne_bytes());
        self.buf.extend_from_slice(&seq.to_ne_bytes());
        self.buf.extend_from_slice(&portid.to_ne_bytes());
        self.buf.extend_from_slice(&0i32.to_ne_bytes());
        self.end_msg(start);
    }

    fn put_attr(&mut self, ty: u16, val: &[u8]) {
        let len = (4 + val.len()) as u16;
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(val);
        while self.buf.len() & 3 != 0 {
            self.buf.push(0);
        }
    }

    fn put_u8(&mut self, ty: u16, v: u8) {
        self.put_attr(ty, &[v]);
    }

    fn put_u16(&mut self, ty: u16, v: u16) {
        self.put_attr(ty, &v.to_ne_bytes());
    }

    fn put_u32(&mut self, ty: u16, v: u32) {
        self.put_attr(ty, &v.to_ne_bytes());
    }

    fn put_u64(&mut self, ty: u16, v: u64) {
        self.put_attr(ty, &v.to_ne_bytes());
    }

    fn put_str(&mut self, ty: u16, s: &str) {
        let start = self.buf.len();
        let len = (4 + s.len() + 1) as u16;
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        while (self.buf.len() - start) & 3 != 0 {
            self.buf.push(0);
        }
    }

    fn nest_start(&mut self, ty: u16) -> usize {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
        start
    }

    fn nest_end(&mut self, start: usize) {
        let len = (self.buf.len() - start) as u16;
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

// ============================================================================
// Endpoint & Peer State
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Endpoint {
    V4([u8; 4], u16),
    V6([u8; 16], u16, u32),
}

impl Endpoint {
    fn from_sockaddr(raw: &[u8]) -> Option<Self> {
        if raw.len() < 2 {
            return None;
        }
        let fam = i32::from(u16::from_ne_bytes([raw[0], raw[1]]));
        if fam == AF_INET && raw.len() >= 16 {
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let mut ip = [0u8; 4];
            ip.copy_from_slice(&raw[4..8]);
            Some(Self::V4(ip, port))
        } else if fam == AF_INET6 && raw.len() >= 28 {
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&raw[8..24]);
            let scope = u32::from_ne_bytes([raw[24], raw[25], raw[26], raw[27]]);
            Some(Self::V6(ip, port, scope))
        } else {
            None
        }
    }

    fn encode_to(&self, b: &mut NlBuilder, ty: u16) {
        match *self {
            Self::V4(ip, port) => {
                let sa = sockaddr_in(ip, port);
                b.put_attr(ty, &sa);
            }
            Self::V6(ip, port, scope) => {
                let sa = sockaddr_in6(ip, port, scope);
                b.put_attr(ty, &sa);
            }
        }
    }
}

struct Peer {
    id: u64,
    public_key: [u8; 32],
    preshared_key: [u8; 32],
    endpoint: Option<Endpoint>,
    persistent_keepalive: u16,
    last_handshake_sec: i64,
    last_handshake_nsec: i64,
    last_handshake_ns: u64,
    last_sent_init_ns: u64,
    last_sent_data_ns: u64,
    last_rx_ns: u64,
    last_init_ts: [u8; 12],
    last_sent_ts: [u8; 12],
    cookie: Option<[u8; 16]>,
    pending: Option<PendingHandshake>,
    current_kp: Option<Keypair>,
    previous_kp: Option<Keypair>,
    next_kp: Option<Keypair>,
    rx_bytes: u64,
    tx_bytes: u64,
    staged: VecDeque<Vec<u8>>,
}

impl Peer {
    fn new(id: u64, public_key: [u8; 32]) -> Self {
        Self {
            id,
            public_key,
            preshared_key: [0u8; 32],
            endpoint: None,
            persistent_keepalive: 0,
            last_handshake_sec: 0,
            last_handshake_nsec: 0,
            last_handshake_ns: 0,
            last_sent_init_ns: 0,
            last_sent_data_ns: 0,
            last_rx_ns: 0,
            last_init_ts: [0u8; 12],
            last_sent_ts: [0u8; 12],
            cookie: None,
            pending: None,
            current_kp: None,
            previous_kp: None,
            next_kp: None,
            rx_bytes: 0,
            tx_bytes: 0,
            staged: VecDeque::new(),
        }
    }

    fn next_tai64n(&mut self) -> [u8; 12] {
        let now = current_time();
        let mut ts = encode_tai64n(now.sec, now.nsec);
        if ts <= self.last_sent_ts {
            // Ensure strictly increasing timestamp across rapid back-to-back handshakes.
            let mut nsec = u32::from_be_bytes([
                self.last_sent_ts[8],
                self.last_sent_ts[9],
                self.last_sent_ts[10],
                self.last_sent_ts[11],
            ]);
            let mut sec = u64::from_be_bytes([
                self.last_sent_ts[0],
                self.last_sent_ts[1],
                self.last_sent_ts[2],
                self.last_sent_ts[3],
                self.last_sent_ts[4],
                self.last_sent_ts[5],
                self.last_sent_ts[6],
                self.last_sent_ts[7],
            ]);
            nsec = nsec.wrapping_add(1);
            if nsec >= 1_000_000_000 {
                nsec = 0;
                sec = sec.wrapping_add(1);
            }
            ts[0..8].copy_from_slice(&sec.to_be_bytes());
            ts[8..12].copy_from_slice(&nsec.to_be_bytes());
        }
        self.last_sent_ts = ts;
        ts
    }
}

struct RxFrame {
    skb: Skb,
    src: Endpoint,
}

struct OutboundDatagram {
    sock: Arc<KSock>,
    ep: Endpoint,
    data: Vec<u8>,
}

impl OutboundDatagram {
    fn send(self) {
        match self.ep {
            Endpoint::V4(ip, port) => {
                let sa = sockaddr_in(ip, port);
                let _ = self.sock.sendto(&self.data, 0, &sa);
            }
            Endpoint::V6(ip, port, scope) => {
                let sa = sockaddr_in6(ip, port, scope);
                let _ = self.sock.sendto(&self.data, 0, &sa);
            }
        }
    }
}

struct WgCore {
    ifname: String,
    ifindex: u32,
    dev_weak: Option<NetDevWeak>,
    has_priv: bool,
    private_key: [u8; 32],
    public_key: [u8; 32],
    listen_port: u16,
    fwmark: u32,
    is_up: bool,
    sock4: Option<Arc<KSock>>,
    sock6: Option<Arc<KSock>>,
    peers: Vec<Peer>,
    allowedips: AllowedIps,
    next_peer_id: u64,
    timer_work: Option<DelayedWork>,
}

impl WgCore {
    fn sock_for(&self, ep: Endpoint) -> Option<Arc<KSock>> {
        match ep {
            Endpoint::V4(_, _) => self.sock4.as_ref().map(Arc::clone),
            Endpoint::V6(_, _, _) => self.sock6.as_ref().map(Arc::clone),
        }
    }

    fn alloc_idx(&self) -> u32 {
        let mut b = [0u8; 4];
        loop {
            get_random_bytes(&mut b);
            let idx = u32::from_ne_bytes(b);
            if idx == 0 {
                continue;
            }
            let collision = self.peers.iter().any(|p| {
                p.pending.as_ref().is_some_and(|h| h.local_idx == idx)
                    || p.current_kp.as_ref().is_some_and(|k| k.local_idx == idx)
                    || p.previous_kp.as_ref().is_some_and(|k| k.local_idx == idx)
                    || p.next_kp.as_ref().is_some_and(|k| k.local_idx == idx)
            });
            if !collision {
                return idx;
            }
        }
    }

    fn build_initiation(&mut self, peer_pos: usize, now_ns: u64) -> Option<OutboundDatagram> {
        if !self.has_priv || !self.is_up {
            return None;
        }
        let ep = self.peers[peer_pos].endpoint?;
        let sock = self.sock_for(ep)?;
        let local_idx = self.alloc_idx();
        let mut eph = [0u8; 32];
        get_random_bytes(&mut eph);
        let ts = self.peers[peer_pos].next_tai64n();
        let peer_pub = self.peers[peer_pos].public_key;
        let cookie = self.peers[peer_pos].cookie;
        let (msg, pending) = create_initiation(
            &self.private_key,
            &self.public_key,
            &peer_pub,
            eph,
            local_idx,
            &ts,
            cookie.as_ref(),
        )?;
        self.peers[peer_pos].pending = Some(pending);
        self.peers[peer_pos].last_sent_init_ns = now_ns;
        let mut data = Vec::new();
        data.try_reserve_exact(HANDSHAKE_INIT_LEN).ok()?;
        data.extend_from_slice(&msg);
        Some(OutboundDatagram { sock, ep, data })
    }
}

struct WorkHandles {
    tx_work: Option<Work>,
    rx_work: Option<Work>,
}

struct WgDevice {
    netns_id: u64,
    active: AtomicBool,
    core: SleepMutex<WgCore>,
    tx_q: SpinLock<VecDeque<Skb>>,
    rx_q: SpinLock<VecDeque<RxFrame>>,
    works: SpinLock<WorkHandles>,
}

impl WgDevice {
    fn try_new(netns_id: u64, ifname: String) -> ModResult<Arc<Self>> {
        let mut tx_q = VecDeque::new();
        tx_q.try_reserve_exact(TX_QUEUE_CAP).map_err(|_| ENOMEM)?;
        let mut rx_q = VecDeque::new();
        rx_q.try_reserve_exact(RX_QUEUE_CAP).map_err(|_| ENOMEM)?;

        let core = SleepMutex::try_new(
            WgCore {
                ifname,
                ifindex: 0,
                dev_weak: None,
                has_priv: false,
                private_key: [0u8; 32],
                public_key: [0u8; 32],
                listen_port: 0,
                fwmark: 0,
                is_up: false,
                sock4: None,
                sock6: None,
                peers: Vec::new(),
                allowedips: AllowedIps::default(),
                next_peer_id: 1,
                timer_work: None,
            },
            51,
        )?;
        let tx_q = SpinLock::try_new(tx_q, 52)?;
        let rx_q = SpinLock::try_new(rx_q, 53)?;
        let works = SpinLock::try_new(
            WorkHandles {
                tx_work: None,
                rx_work: None,
            },
            54,
        )?;
        try_arc(Self {
            netns_id,
            active: AtomicBool::new(false),
            core,
            tx_q,
            rx_q,
            works,
        })
    }

    fn install_sockets(self: &Arc<Self>, req_port: u16) -> ModResult<()> {
        let ctx = Arc::as_ptr(self) as *mut c_void;

        let s4 = KSock::create(self.netns_id, AF_INET, SOCK_DGRAM, IPPROTO_UDP)?;
        let _ = s4.set_reuseaddr(true);
        s4.bind(&sockaddr_in([0; 4], req_port))?;
        let mut bound_port = req_port;
        if bound_port == 0 {
            let mut sa = [0u8; 16];
            if s4.getname(false, &mut sa).is_ok() {
                bound_port = u16::from_be_bytes([sa[2], sa[3]]);
            }
        }
        // SAFETY: `ctx` stays valid until `close_sockets` clears `encap_rcv`.
        unsafe { s4.set_udp_encap(Some(wg_udp_encap_rcv), ctx)? };
        let s4_arc = try_arc(s4)?;

        let s6_arc = KSock::create(self.netns_id, AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
            .ok()
            .and_then(|s6| {
                let _ = s6.set_reuseaddr(true);
                let _ = s6.set_v6only(true);
                s6.bind(&sockaddr_in6([0; 16], bound_port, 0)).ok()?;
                // SAFETY: `ctx` stays valid until `close_sockets` clears `encap_rcv`.
                unsafe { s6.set_udp_encap(Some(wg_udp_encap_rcv), ctx) }.ok()?;
                try_arc(s6).ok()
            });

        let (old4, old6) = {
            let mut c = self.core.lock();
            c.listen_port = bound_port;
            let o4 = c.sock4.replace(s4_arc);
            let o6 = core::mem::replace(&mut c.sock6, s6_arc);
            (o4, o6)
        };
        if let Some(s) = old4 {
            // SAFETY: clear encap callback before releasing old socket.
            let _ = unsafe { s.set_udp_encap(None, core::ptr::null_mut()) };
        }
        if let Some(s) = old6 {
            // SAFETY: clear encap callback before releasing old socket.
            let _ = unsafe { s.set_udp_encap(None, core::ptr::null_mut()) };
        }
        Ok(())
    }

    fn close_sockets(&self) {
        let (old4, old6) = {
            let mut c = self.core.lock();
            (c.sock4.take(), c.sock6.take())
        };
        if let Some(s) = old4 {
            // SAFETY: clear encap callback before dropping socket.
            let _ = unsafe { s.set_udp_encap(None, core::ptr::null_mut()) };
        }
        if let Some(s) = old6 {
            // SAFETY: clear encap callback before dropping socket.
            let _ = unsafe { s.set_udp_encap(None, core::ptr::null_mut()) };
        }
    }

    fn drain_tx(&self) {
        loop {
            let skb = self.tx_q.lock().pop_front();
            let Some(mut skb) = skb else {
                break;
            };
            // SAFETY: workqueue thread context; linearize full L3 packet.
            if !unsafe { skb_linearize(skb.as_raw_mut()) } {
                continue;
            }
            let pkt = skb.data();
            if pkt.len() < 20 {
                continue;
            }
            let now_ns = monotonic_ns();
            let mut to_send: Vec<OutboundDatagram> = Vec::new();
            {
                let mut c = self.core.lock();
                if !c.is_up || !c.has_priv {
                    continue;
                }
                let Some(peer_id) = c.allowedips.lookup_dst(pkt) else {
                    continue;
                };
                let Some(pos) = c.peers.iter().position(|p| p.id == peer_id) else {
                    continue;
                };
                let Some(ep) = c.peers[pos].endpoint else {
                    continue;
                };
                let Some(sock) = c.sock_for(ep) else {
                    continue;
                };

                let mut need_rekey = false;
                let mut encrypted: Option<Vec<u8>> = None;
                if let Some(kp) = c.peers[pos].current_kp.as_mut() {
                    let age = now_ns.saturating_sub(kp.created_ns);
                    if age >= REKEY_AFTER_TIME_NS || kp.sending_counter >= REKEY_AFTER_MESSAGES {
                        need_rekey = true;
                    }
                    encrypted = kp.encrypt_transport(pkt);
                }

                if let Some(wire) = encrypted {
                    let nbytes = wire.len() as u64;
                    c.peers[pos].tx_bytes = c.peers[pos].tx_bytes.saturating_add(nbytes);
                    c.peers[pos].last_sent_data_ns = now_ns;
                    to_send.push(OutboundDatagram {
                        sock,
                        ep,
                        data: wire,
                    });
                    if need_rekey
                        && now_ns.saturating_sub(c.peers[pos].last_sent_init_ns) >= REKEY_TIMEOUT_NS
                        && let Some(init) = c.build_initiation(pos, now_ns)
                    {
                        to_send.push(init);
                    }
                } else {
                    // No active session yet: stage packet and initiate handshake.
                    if c.peers[pos].staged.len() >= STAGED_PER_PEER_CAP {
                        c.peers[pos].staged.pop_front();
                    }
                    if let Ok(mut copy) = try_vec(pkt.len(), 0u8) {
                        copy.copy_from_slice(pkt);
                        c.peers[pos].staged.push_back(copy);
                    }
                    if (c.peers[pos].pending.is_none()
                        || now_ns.saturating_sub(c.peers[pos].last_sent_init_ns)
                            >= REKEY_TIMEOUT_NS)
                        && let Some(init) = c.build_initiation(pos, now_ns)
                    {
                        to_send.push(init);
                    }
                }
            }
            for dg in to_send {
                dg.send();
            }
        }
    }

    fn drain_rx(&self) {
        loop {
            let frame = self.rx_q.lock().pop_front();
            let Some(mut frame) = frame else {
                break;
            };
            // SAFETY: workqueue thread context; linearize full WireGuard UDP payload.
            if !unsafe { skb_linearize(frame.skb.as_raw_mut()) } {
                continue;
            }
            let wire = frame.skb.data();
            if wire.len() < 4 {
                continue;
            }
            let msg_type = wire[0];
            let now_ns = monotonic_ns();
            let mut to_send: Vec<OutboundDatagram> = Vec::new();
            let mut rx_deliver: Option<Skb> = None;

            match msg_type {
                MSG_HANDSHAKE_INIT if wire.len() == HANDSHAKE_INIT_LEN => {
                    let mut c = self.core.lock();
                    if !c.is_up || !c.has_priv {
                        continue;
                    }
                    let Some(init) = consume_initiation(&c.private_key, &c.public_key, wire) else {
                        continue;
                    };
                    let Some(pos) = c.peers.iter().position(|p| p.public_key == init.peer_pub)
                    else {
                        continue;
                    };
                    // Strict TAI64N replay protection.
                    if init.timestamp <= c.peers[pos].last_init_ts {
                        continue;
                    }
                    c.peers[pos].last_init_ts = init.timestamp;
                    c.peers[pos].endpoint = Some(frame.src);
                    c.peers[pos].rx_bytes = c.peers[pos].rx_bytes.saturating_add(wire.len() as u64);
                    c.peers[pos].last_rx_ns = now_ns;

                    let local_idx = c.alloc_idx();
                    let mut eph = [0u8; 32];
                    get_random_bytes(&mut eph);
                    let psk = c.peers[pos].preshared_key;
                    let cookie = c.peers[pos].cookie;
                    let Some((resp, kp)) =
                        create_response(&init, &psk, eph, local_idx, now_ns, cookie.as_ref())
                    else {
                        continue;
                    };
                    c.peers[pos].next_kp = Some(kp);
                    let ts = current_time();
                    c.peers[pos].last_handshake_sec = ts.sec;
                    c.peers[pos].last_handshake_nsec = ts.nsec;
                    c.peers[pos].last_handshake_ns = now_ns;

                    if let Some(sock) = c.sock_for(frame.src)
                        && let Ok(mut data) = try_vec(HANDSHAKE_RESP_LEN, 0u8)
                    {
                        data.copy_from_slice(&resp);
                        c.peers[pos].tx_bytes =
                            c.peers[pos].tx_bytes.saturating_add(data.len() as u64);
                        to_send.push(OutboundDatagram {
                            sock,
                            ep: frame.src,
                            data,
                        });
                    }
                }
                MSG_HANDSHAKE_RESP if wire.len() == HANDSHAKE_RESP_LEN => {
                    let receiver_idx = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
                    let mut c = self.core.lock();
                    if !c.is_up || !c.has_priv {
                        continue;
                    }
                    let Some(pos) = c.peers.iter().position(|p| {
                        p.pending
                            .as_ref()
                            .is_some_and(|h| h.local_idx == receiver_idx)
                    }) else {
                        continue;
                    };
                    let Some(pending) = c.peers[pos].pending.clone() else {
                        continue;
                    };
                    let psk = c.peers[pos].preshared_key;
                    let Some(kp) = consume_response(
                        &pending,
                        &c.private_key,
                        &c.public_key,
                        &psk,
                        wire,
                        now_ns,
                    ) else {
                        continue;
                    };
                    c.peers[pos].pending = None;
                    c.peers[pos].endpoint = Some(frame.src);
                    c.peers[pos].rx_bytes = c.peers[pos].rx_bytes.saturating_add(wire.len() as u64);
                    c.peers[pos].last_rx_ns = now_ns;
                    let ts = current_time();
                    c.peers[pos].last_handshake_sec = ts.sec;
                    c.peers[pos].last_handshake_nsec = ts.nsec;
                    c.peers[pos].last_handshake_ns = now_ns;

                    let old_cur = c.peers[pos].current_kp.replace(kp);
                    if old_cur.is_some() {
                        c.peers[pos].previous_kp = old_cur;
                    }

                    // Flush staged packets or send an empty keepalive to confirm session on responder.
                    if let Some(sock) = c.sock_for(frame.src) {
                        let mut sent_any = false;
                        while let Some(pkt) = c.peers[pos].staged.pop_front() {
                            if let Some(enc) = c.peers[pos]
                                .current_kp
                                .as_mut()
                                .and_then(|k| k.encrypt_transport(&pkt))
                            {
                                c.peers[pos].tx_bytes =
                                    c.peers[pos].tx_bytes.saturating_add(enc.len() as u64);
                                c.peers[pos].last_sent_data_ns = now_ns;
                                to_send.push(OutboundDatagram {
                                    sock: Arc::clone(&sock),
                                    ep: frame.src,
                                    data: enc,
                                });
                                sent_any = true;
                            }
                        }
                        if !sent_any
                            && let Some(enc) = c.peers[pos]
                                .current_kp
                                .as_mut()
                                .and_then(|k| k.encrypt_transport(&[]))
                        {
                            c.peers[pos].tx_bytes =
                                c.peers[pos].tx_bytes.saturating_add(enc.len() as u64);
                            c.peers[pos].last_sent_data_ns = now_ns;
                            to_send.push(OutboundDatagram {
                                sock,
                                ep: frame.src,
                                data: enc,
                            });
                        }
                    }
                }
                MSG_COOKIE_REPLY if wire.len() == COOKIE_REPLY_LEN => {
                    let receiver_idx = u32::from_le_bytes([wire[4], wire[5], wire[6], wire[7]]);
                    let mut c = self.core.lock();
                    if let Some(peer) = c.peers.iter_mut().find(|p| {
                        p.pending
                            .as_ref()
                            .is_some_and(|h| h.local_idx == receiver_idx)
                    }) && let Some(ref pend) = peer.pending
                        && let Some(cookie) =
                            consume_cookie_reply(&peer.public_key, &pend.last_mac1, wire)
                    {
                        peer.cookie = Some(cookie);
                    }
                }
                MSG_TRANSPORT_DATA => {
                    if wire.len() < 32 {
                        continue;
                    }
                    let receiver_idx = u32::from_le_bytes([wire[4], wire[5], wire[6], wire[7]]);
                    let mut c = self.core.lock();
                    if !c.is_up {
                        continue;
                    }
                    let mut decrypted: Option<(usize, Vec<u8>)> = None;
                    for (pos, peer) in c.peers.iter_mut().enumerate() {
                        if let Some(kp) = peer.current_kp.as_mut()
                            && kp.local_idx == receiver_idx
                        {
                            if let Some(pt) = kp.decrypt_transport(wire) {
                                decrypted = Some((pos, pt));
                            }
                            break;
                        }
                        if let Some(kp) = peer.next_kp.as_mut()
                            && kp.local_idx == receiver_idx
                        {
                            if let Some(pt) = kp.decrypt_transport(wire) {
                                // Promote confirmed responder session `next_kp -> current_kp`.
                                let promoted = peer.next_kp.take();
                                let old = core::mem::replace(&mut peer.current_kp, promoted);
                                if old.is_some() {
                                    peer.previous_kp = old;
                                }
                                decrypted = Some((pos, pt));
                            }
                            break;
                        }
                        if let Some(kp) = peer.previous_kp.as_mut()
                            && kp.local_idx == receiver_idx
                        {
                            if let Some(pt) = kp.decrypt_transport(wire) {
                                decrypted = Some((pos, pt));
                            }
                            break;
                        }
                    }
                    let Some((pos, pt)) = decrypted else {
                        continue;
                    };
                    // Authenticated packet: update roaming endpoint and stats.
                    c.peers[pos].endpoint = Some(frame.src);
                    c.peers[pos].rx_bytes = c.peers[pos].rx_bytes.saturating_add(wire.len() as u64);
                    c.peers[pos].last_rx_ns = now_ns;

                    // Flush any staged packets waiting on responder confirmation.
                    if !c.peers[pos].staged.is_empty()
                        && let Some(sock) = c.sock_for(frame.src)
                    {
                        while let Some(pkt) = c.peers[pos].staged.pop_front() {
                            if let Some(enc) = c.peers[pos]
                                .current_kp
                                .as_mut()
                                .and_then(|k| k.encrypt_transport(&pkt))
                            {
                                c.peers[pos].tx_bytes =
                                    c.peers[pos].tx_bytes.saturating_add(enc.len() as u64);
                                c.peers[pos].last_sent_data_ns = now_ns;
                                to_send.push(OutboundDatagram {
                                    sock: Arc::clone(&sock),
                                    ep: frame.src,
                                    data: enc,
                                });
                            }
                        }
                    }

                    // Empty plaintext is a valid WireGuard keepalive.
                    if pt.is_empty() {
                        continue;
                    }
                    let Some(inner_len) = inner_ip_len(&pt) else {
                        continue;
                    };
                    let peer_id = c.peers[pos].id;
                    if !c.allowedips.verify_src(peer_id, &pt[..inner_len]) {
                        continue;
                    }
                    let Some(dev_ref) = c.dev_weak.as_ref().and_then(NetDevWeak::upgrade) else {
                        continue;
                    };
                    if let Some(mut new_skb) = Skb::alloc(0, inner_len, false)
                        && let Some(dst) = new_skb.put_mut(inner_len)
                    {
                        dst.copy_from_slice(&pt[..inner_len]);
                        // SAFETY: attaching live WireGuard `NetDevice` to new skb.
                        unsafe {
                            skb_set_dev(new_skb.as_raw_mut(), dev_ref.borrow().as_raw());
                            skb_set_csum_unnecessary(new_skb.as_raw_mut());
                        }
                        rx_deliver = Some(new_skb);
                    }
                }
                _ => {}
            }

            for dg in to_send {
                dg.send();
            }
            if let Some(skb) = rx_deliver {
                let _ = netif_rx(skb);
            }
        }
    }

    fn on_timer(&self) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let now_ns = monotonic_ns();
        let mut to_send: Vec<OutboundDatagram> = Vec::new();
        {
            let mut c = self.core.lock();
            if !c.is_up {
                return;
            }
            let n_peers = c.peers.len();
            for pos in 0..n_peers {
                let Some(ep) = c.peers[pos].endpoint else {
                    continue;
                };
                // Retransmit pending handshake initiation every 5 seconds.
                if c.peers[pos].pending.is_some()
                    && now_ns.saturating_sub(c.peers[pos].last_sent_init_ns) >= REKEY_TIMEOUT_NS
                    && let Some(init) = c.build_initiation(pos, now_ns)
                {
                    to_send.push(init);
                    continue;
                }
                // Persistent keepalive timer.
                let ka_secs = u64::from(c.peers[pos].persistent_keepalive);
                if ka_secs > 0 {
                    let ka_ns = ka_secs * 1_000_000_000;
                    let idle = now_ns.saturating_sub(c.peers[pos].last_sent_data_ns);
                    if idle >= ka_ns
                        && let Some(sock) = c.sock_for(ep)
                    {
                        if let Some(enc) = c.peers[pos]
                            .current_kp
                            .as_mut()
                            .and_then(|k| k.encrypt_transport(&[]))
                        {
                            c.peers[pos].tx_bytes =
                                c.peers[pos].tx_bytes.saturating_add(enc.len() as u64);
                            c.peers[pos].last_sent_data_ns = now_ns;
                            to_send.push(OutboundDatagram {
                                sock,
                                ep,
                                data: enc,
                            });
                        } else if c.peers[pos].pending.is_none()
                            && let Some(init) = c.build_initiation(pos, now_ns)
                        {
                            to_send.push(init);
                        }
                    }
                }
            }
            if let Some(ref tw) = c.timer_work {
                STATE.with(|st| {
                    st.wq.mod_delayed_ms(tw, TIMER_TICK_MS);
                });
            }
        }
        for dg in to_send {
            dg.send();
        }
    }
}

/// Trim WireGuard's 16-byte plaintext padding back to the exact IPv4/IPv6 packet length.
fn inner_ip_len(pt: &[u8]) -> Option<usize> {
    if pt.len() >= 20 && (pt[0] >> 4) == 4 {
        let len = usize::from(u16::from_be_bytes([pt[2], pt[3]]));
        (len >= 20 && len <= pt.len()).then_some(len)
    } else if pt.len() >= 40 && (pt[0] >> 4) == 6 {
        let plen = usize::from(u16::from_be_bytes([pt[4], pt[5]]));
        let len = 40usize.checked_add(plen)?;
        (len <= pt.len()).then_some(len)
    } else {
        None
    }
}

// ============================================================================
// Global Registry
// ============================================================================

struct WgGlobal {
    wq: Workqueue,
    devices: SleepMutex<Vec<Arc<WgDevice>>>,
    genl_id: AtomicU32,
    _genl: GenlFamilyReg,
    _seq: AtomicU64,
}

static STATE: ModuleSlot<WgGlobal> = ModuleSlot::new();

// ============================================================================
// UDP Encap RX & NetDevice Callbacks
// ============================================================================

/// UDP encapsulation callback invoked by kernel UDP RX.
/// Never sleeps and never allocates: pushes `(skb, src)` to pre-allocated `rx_q`.
///
/// # Safety
/// `ctx` is a live `WgDevice` pointer; `raw_skb` is owned by this callback on return <= 0.
unsafe extern "C" fn wg_udp_encap_rcv(
    ctx: *mut c_void,
    raw_skb: *mut HkSkb,
    src_family: u16,
    src_addr: *const u8,
    src_port: u16,
    _dst_addr: *const u8,
    _dst_port: u16,
) -> i32 {
    if ctx.is_null() || raw_skb.is_null() || src_addr.is_null() {
        return 0;
    }
    // SAFETY: `ctx` is a live `WgDevice` while socket has `encap_rcv` installed.
    let dev = unsafe { &*ctx.cast::<WgDevice>() };
    // SAFETY: callback takes ownership of `raw_skb` when returning 0.
    let skb = unsafe { Skb::from_raw(raw_skb) };
    if !dev.active.load(Ordering::Acquire) {
        return 0;
    }
    let src = if i32::from(src_family) == AF_INET {
        let mut ip = [0u8; 4];
        // SAFETY: kernel provides 4 readable bytes for AF_INET.
        unsafe { core::ptr::copy_nonoverlapping(src_addr, ip.as_mut_ptr(), 4) };
        Endpoint::V4(ip, src_port)
    } else if i32::from(src_family) == AF_INET6 {
        let mut ip = [0u8; 16];
        // SAFETY: kernel provides 16 readable bytes for AF_INET6.
        unsafe { core::ptr::copy_nonoverlapping(src_addr, ip.as_mut_ptr(), 16) };
        Endpoint::V6(ip, src_port, 0)
    } else {
        return 0;
    };

    {
        let mut q = dev.rx_q.lock();
        if q.len() >= RX_QUEUE_CAP {
            return 0;
        }
        q.push_back(RxFrame { skb, src });
    }
    if let Some(ref rw) = dev.works.lock().rx_work {
        STATE.with(|st| {
            st.wq.queue(rw);
        });
    }
    0
}

/// Outbound L3 packet transmit: queues `skb` into pre-allocated `tx_q` and
/// wakes the workqueue (zero allocation / zero sleep in atomic `xmit` context).
///
/// # Safety
/// `ctx` is a live `WgDevice` pointer; `raw_skb` is owned by this callback.
unsafe extern "C" fn wg_xmit(ctx: *mut c_void, raw_skb: *mut HkSkb) -> i32 {
    if ctx.is_null() || raw_skb.is_null() {
        return EINVAL;
    }
    // SAFETY: `ctx` is live.
    let dev = unsafe { &*ctx.cast::<WgDevice>() };
    // SAFETY: caller transfers ownership of `raw_skb`.
    let skb = unsafe { Skb::from_raw(raw_skb) };
    if !dev.active.load(Ordering::Acquire) {
        return 0;
    }
    {
        let mut q = dev.tx_q.lock();
        if q.len() >= TX_QUEUE_CAP {
            return 0;
        }
        q.push_back(skb);
    }
    if let Some(ref tw) = dev.works.lock().tx_work {
        STATE.with(|st| {
            st.wq.queue(tw);
        });
    }
    0
}

/// # Safety
/// `ctx` is an `Arc<WgDevice>` pointer; `dev` is live under RTNL.
unsafe extern "C" fn wg_open(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
    if ctx.is_null() || dev.is_null() {
        return EINVAL;
    }
    // SAFETY: borrow `Arc<WgDevice>` without altering refcount.
    let wg_arc = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(ctx.cast::<WgDevice>()) });

    let req_port = wg_arc.core.lock().listen_port;
    if let Err(e) = wg_arc.install_sockets(req_port) {
        return e;
    }

    let wg_tx = Arc::clone(&wg_arc);
    let Ok(tx_work) = Work::try_new(move || {
        wg_tx.drain_tx();
    }) else {
        wg_arc.close_sockets();
        return ENOMEM;
    };
    let wg_rx = Arc::clone(&wg_arc);
    let Ok(rx_work) = Work::try_new(move || {
        wg_rx.drain_rx();
    }) else {
        wg_arc.close_sockets();
        return ENOMEM;
    };
    let wg_tm = Arc::clone(&wg_arc);
    let Ok(timer_work) = DelayedWork::try_new(move || {
        wg_tm.on_timer();
    }) else {
        wg_arc.close_sockets();
        return ENOMEM;
    };

    {
        let mut wh = wg_arc.works.lock();
        wh.tx_work = Some(tx_work);
        wh.rx_work = Some(rx_work);
    }
    let mut init_dgs: Vec<OutboundDatagram> = Vec::new();
    {
        let mut c = wg_arc.core.lock();
        c.is_up = true;
        STATE.with(|st| {
            st.wq.mod_delayed_ms(&timer_work, TIMER_TICK_MS);
        });
        c.timer_work = Some(timer_work);

        // Immediately initiate handshakes for peers with persistent keepalive.
        let now_ns = monotonic_ns();
        let n_peers = c.peers.len();
        for pos in 0..n_peers {
            if c.peers[pos].persistent_keepalive > 0
                && let Some(dg) = c.build_initiation(pos, now_ns)
            {
                init_dgs.push(dg);
            }
        }
    }
    wg_arc.active.store(true, Ordering::Release);
    // SAFETY: `dev` is live during `open`.
    unsafe { NetDevBorrow::from_raw(dev) }.carrier_on();

    for dg in init_dgs {
        dg.send();
    }
    0
}

/// # Safety
/// `ctx` is a live `WgDevice` pointer.
unsafe extern "C" fn wg_stop(ctx: *mut c_void, _dev: *const HkNetDev) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` is live.
    let wg = unsafe { &*ctx.cast::<WgDevice>() };
    wg.active.store(false, Ordering::Release);

    let timer = {
        let mut c = wg.core.lock();
        c.is_up = false;
        c.timer_work.take()
    };
    if let Some(tw) = timer {
        STATE.with(|st| {
            st.wq.cancel_delayed_sync(&tw);
        });
    }
    wg.close_sockets();
    let (tx_w, rx_w) = {
        let mut wh = wg.works.lock();
        (wh.tx_work.take(), wh.rx_work.take())
    };
    if let Some(w) = tx_w {
        w.flush();
    }
    if let Some(w) = rx_w {
        w.flush();
    }
    wg.tx_q.lock().clear();
    wg.rx_q.lock().clear();
    0
}

/// # Safety
/// `ctx` is a live `WgDevice` pointer; `dev` is live.
unsafe extern "C" fn wg_post_alloc(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
    if ctx.is_null() || dev.is_null() {
        return EINVAL;
    }
    // SAFETY: `ctx` and `dev` are live.
    let wg = unsafe { &*ctx.cast::<WgDevice>() };
    // SAFETY: `dev` is live.
    let borrow = unsafe { NetDevBorrow::from_raw(dev) };
    let Some(weak) = borrow.downgrade() else {
        return ENOMEM;
    };
    // SAFETY: `dev` is live.
    let idx = unsafe { netdev_ifindex(dev) };
    let mut c = wg.core.lock();
    c.dev_weak = Some(weak);
    c.ifindex = idx;
    0
}

/// # Safety
/// `ctx` is an owned `Arc<WgDevice>` pointer from `Arc::into_raw`.
unsafe extern "C" fn wg_drop_ctx(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: balances `Arc::into_raw` in `wg_newlink`.
    let wg = unsafe { Arc::from_raw(ctx.cast::<WgDevice>()) };
    drop(wg);
}

// ============================================================================
// RTNL Link Operations (`ip link add wg0 type wireguard`)
// ============================================================================

/// # Safety
/// `name` is valid UTF-8; `dev_out` is writable.
unsafe extern "C" fn wg_newlink(
    _ctx: *mut c_void,
    netns_id: u64,
    name: *const u8,
    name_len: usize,
    _mac: *const u8,
    _has_mac: bool,
    _info_data: *const u8,
    _info_data_len: usize,
    dev_out: *mut *mut HkNetDev,
) -> i32 {
    if dev_out.is_null() || name.is_null() || name_len == 0 {
        return EINVAL;
    }
    // SAFETY: caller contract.
    let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
    let Ok(ifname) = core::str::from_utf8(name_bytes) else {
        return EINVAL;
    };

    let wg = match WgDevice::try_new(netns_id, String::from(ifname)) {
        Ok(d) => d,
        Err(e) => return e,
    };

    let ctx_ptr = Arc::into_raw(Arc::clone(&wg)).cast_mut().cast::<c_void>();
    let kind = b"wireguard";
    let vops = HkVirtNetDevOps {
        ops: HkNetDevOps {
            ctx: ctx_ptr,
            xmit: wg_xmit,
            open: Some(wg_open),
            stop: Some(wg_stop),
            set_rx_mode: None,
            ethtool_info: None,
            post_alloc: Some(wg_post_alloc),
            drop_ctx: Some(wg_drop_ctx),
            mtu: 1420,
            max_mtu: 65535,
            features: 0,
            unicast_filter: false,
            set_link: None,
            set_ring: None,
            set_channels: None,
        },
        link_type: HK_LINK_INFO_NONE,
        _pad: [0; 7],
        link_kind: kind.as_ptr(),
        link_kind_len: kind.len(),
        add_slave: None,
        del_slave: None,
        fill_link_info: None,
    };
    let mac = [0u8; 6];
    // SAFETY: `vops` callbacks remain valid while `wireguard.ko` is loaded.
    let raw_dev = match unsafe { netdev_alloc_rtnl(ifname, &mac, &vops) } {
        Ok(d) => d,
        Err(e) => {
            // SAFETY: balance `Arc::into_raw` on allocation failure.
            unsafe { drop(Arc::from_raw(ctx_ptr.cast::<WgDevice>())) };
            return e;
        }
    };

    // Update final ifindex assigned by `NetDevice::try_new_arc` and register in global table.
    // SAFETY: `raw_dev` is live.
    let ifidx = unsafe { netdev_ifindex(raw_dev) };
    wg.core.lock().ifindex = ifidx;
    STATE.with(|st| {
        st.devices.lock().push(wg);
    });

    // SAFETY: `dev_out` is writable.
    unsafe { dev_out.write(raw_dev) };
    0
}

/// # Safety
/// `dev` is a live `*const HkNetDev` being removed under RTNL.
unsafe extern "C" fn wg_dellink(_ctx: *mut c_void, dev: *const HkNetDev) {
    if dev.is_null() {
        return;
    }
    // SAFETY: `dev` is live.
    let ifidx = unsafe { netdev_ifindex(dev) };
    let target = STATE
        .with(|st| {
            let mut devs = st.devices.lock();
            let pos = devs.iter().position(|d| d.core.lock().ifindex == ifidx);
            pos.map(|i| devs.remove(i))
        })
        .flatten();
    if let Some(wg) = target {
        wg.active.store(false, Ordering::Release);
        let timer = {
            let mut c = wg.core.lock();
            c.is_up = false;
            zeroize(&mut c.private_key);
            for p in &mut c.peers {
                zeroize(&mut p.preshared_key);
            }
            c.timer_work.take()
        };
        if let Some(tw) = timer {
            STATE.with(|st| {
                st.wq.cancel_delayed_sync(&tw);
            });
        }
        wg.close_sockets();
    }
}

// ============================================================================
// Generic Netlink Family `"wireguard"` (`WG_CMD_GET_DEVICE`, `WG_CMD_SET_DEVICE`)
// ============================================================================

fn find_wg_device(netns_id: u64, attrs: &[u8]) -> Option<Arc<WgDevice>> {
    let mut want_ifindex: Option<u32> = None;
    let mut want_ifname: Option<String> = None;
    for (ty, val) in NlaIter::new(attrs) {
        match ty {
            WGDEVICE_A_IFINDEX => want_ifindex = nla_u32(val),
            WGDEVICE_A_IFNAME => want_ifname = Some(nla_str(val)),
            _ => {}
        }
    }
    STATE
        .with(|st| {
            let devs = st.devices.lock();
            for d in devs.iter() {
                if d.netns_id != netns_id {
                    continue;
                }
                let c = d.core.lock();
                if let Some(idx) = want_ifindex
                    && c.ifindex == idx
                {
                    return Some(Arc::clone(d));
                }
                if let Some(ref name) = want_ifname
                    && &c.ifname == name
                {
                    return Some(Arc::clone(d));
                }
            }
            None
        })
        .flatten()
}

fn handle_get_device(
    nl_sock: *const HkNlSock,
    netns_id: u64,
    portid: u32,
    seq: u32,
    nl_flags: u16,
    attrs: &[u8],
) -> i32 {
    let Some(dev) = find_wg_device(netns_id, attrs) else {
        return ENODEV;
    };
    let fam_id = STATE
        .with(|st| st.genl_id.load(Ordering::Acquire) as u16)
        .unwrap_or(0);
    let is_dump = (nl_flags & NLM_F_DUMP) == NLM_F_DUMP;

    let mut b = NlBuilder::new();
    let msg_flags = if is_dump { NLM_F_MULTI } else { 0 };
    let m = b.begin_genl(fam_id, msg_flags, seq, portid, WG_CMD_GET_DEVICE);
    {
        let c = dev.core.lock();
        b.put_u32(WGDEVICE_A_IFINDEX, c.ifindex);
        b.put_str(WGDEVICE_A_IFNAME, &c.ifname);
        b.put_u16(WGDEVICE_A_LISTEN_PORT, c.listen_port);
        b.put_u32(WGDEVICE_A_FWMARK, c.fwmark);
        if c.has_priv {
            b.put_attr(WGDEVICE_A_PRIVATE_KEY, &c.private_key);
            b.put_attr(WGDEVICE_A_PUBLIC_KEY, &c.public_key);
        }
        if !c.peers.is_empty() {
            let peers_nest = b.nest_start(WGDEVICE_A_PEERS);
            for (idx, p) in c.peers.iter().enumerate() {
                let pn = b.nest_start((idx + 1) as u16);
                b.put_attr(WGPEER_A_PUBLIC_KEY, &p.public_key);
                b.put_attr(WGPEER_A_PRESHARED_KEY, &p.preshared_key);
                b.put_u32(WGPEER_A_PROTOCOL_VERSION, 1);
                if let Some(ep) = p.endpoint {
                    ep.encode_to(&mut b, WGPEER_A_ENDPOINT);
                }
                b.put_u16(
                    WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
                    p.persistent_keepalive,
                );
                let mut ts_bytes = [0u8; 16];
                ts_bytes[0..8].copy_from_slice(&p.last_handshake_sec.to_ne_bytes());
                ts_bytes[8..16].copy_from_slice(&p.last_handshake_nsec.to_ne_bytes());
                b.put_attr(WGPEER_A_LAST_HANDSHAKE_TIME, &ts_bytes);
                b.put_u64(WGPEER_A_RX_BYTES, p.rx_bytes);
                b.put_u64(WGPEER_A_TX_BYTES, p.tx_bytes);

                let aips_nest = b.nest_start(WGPEER_A_ALLOWEDIPS);
                for (aidx, aip) in c.allowedips.entries_for_peer(p.id).enumerate() {
                    let an = b.nest_start((aidx + 1) as u16);
                    match aip.addr {
                        AllowedIpAddr::V4(ip) => {
                            b.put_u16(WGALLOWEDIP_A_FAMILY, AF_INET as u16);
                            b.put_attr(WGALLOWEDIP_A_IPADDR, &ip);
                        }
                        AllowedIpAddr::V6(ip) => {
                            b.put_u16(WGALLOWEDIP_A_FAMILY, AF_INET6 as u16);
                            b.put_attr(WGALLOWEDIP_A_IPADDR, &ip);
                        }
                    }
                    b.put_u8(WGALLOWEDIP_A_CIDR_MASK, aip.cidr);
                    b.nest_end(an);
                }
                b.nest_end(aips_nest);
                b.nest_end(pn);
            }
            b.nest_end(peers_nest);
        }
    }
    b.end_msg(m);
    if is_dump {
        b.push_done(seq, portid);
    }

    // SAFETY: `nl_sock` is live during generic netlink callback.
    let _ = unsafe { nl_unicast(nl_sock, b.as_slice()) };
    // Return > 0 to tell genetlink we handled the reply/dump directly.
    1
}

fn parse_and_apply_peer(c: &mut WgCore, raw_peer: &[u8]) -> ModResult<Option<usize>> {
    let mut pubkey: Option<[u8; 32]> = None;
    let mut psk: Option<[u8; 32]> = None;
    let mut flags: u32 = 0;
    let mut endpoint: Option<Endpoint> = None;
    let mut ka: Option<u16> = None;
    let mut allowedips_raw: Option<&[u8]> = None;

    for (ty, val) in NlaIter::new(raw_peer) {
        match ty {
            WGPEER_A_PUBLIC_KEY if val.len() == 32 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(val);
                pubkey = Some(k);
            }
            WGPEER_A_PRESHARED_KEY if val.len() == 32 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(val);
                psk = Some(k);
            }
            WGPEER_A_FLAGS => flags = nla_u32(val).unwrap_or(0),
            WGPEER_A_ENDPOINT => endpoint = Endpoint::from_sockaddr(val),
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL => ka = nla_u16(val),
            WGPEER_A_ALLOWEDIPS => allowedips_raw = Some(val),
            _ => {}
        }
    }

    let Some(pk) = pubkey else {
        return Err(EINVAL);
    };
    if c.has_priv && pk == c.public_key {
        // Ignore self as peer (matches Linux `set_peer`).
        return Ok(None);
    }

    let existing = c.peers.iter().position(|p| p.public_key == pk);
    if flags & WGPEER_F_REMOVE_ME != 0 {
        if let Some(pos) = existing {
            let pid = c.peers[pos].id;
            c.allowedips.remove_peer(pid);
            let mut removed = c.peers.remove(pos);
            zeroize(&mut removed.preshared_key);
        }
        return Ok(None);
    }

    let pos = match existing {
        Some(p) => p,
        None => {
            if flags & WGPEER_F_UPDATE_ONLY != 0 {
                return Ok(None);
            }
            let pid = c.next_peer_id;
            c.next_peer_id += 1;
            c.peers.push(Peer::new(pid, pk));
            c.peers.len() - 1
        }
    };

    if let Some(k) = psk {
        c.peers[pos].preshared_key = k;
    }
    if let Some(ep) = endpoint {
        c.peers[pos].endpoint = Some(ep);
    }
    if let Some(interval) = ka {
        c.peers[pos].persistent_keepalive = interval;
    }
    let pid = c.peers[pos].id;
    if flags & WGPEER_F_REPLACE_ALLOWEDIPS != 0 {
        c.allowedips.remove_peer(pid);
    }
    if let Some(araw) = allowedips_raw {
        for (_, aentry) in NlaIter::new(araw) {
            let mut fam: Option<u16> = None;
            let mut ip_bytes: Option<&[u8]> = None;
            let mut cidr: Option<u8> = None;
            let mut aflags: u32 = 0;
            for (aty, aval) in NlaIter::new(aentry) {
                match aty {
                    WGALLOWEDIP_A_FAMILY => fam = nla_u16(aval),
                    WGALLOWEDIP_A_IPADDR => ip_bytes = Some(aval),
                    WGALLOWEDIP_A_CIDR_MASK => cidr = nla_u8(aval),
                    WGALLOWEDIP_A_FLAGS => aflags = nla_u32(aval).unwrap_or(0),
                    _ => {}
                }
            }
            let (Some(fam), Some(ipb), Some(cidr)) = (fam, ip_bytes, cidr) else {
                return Err(EINVAL);
            };
            let aip = if i32::from(fam) == AF_INET && ipb.len() == 4 && cidr <= 32 {
                let mut ip = [0u8; 4];
                ip.copy_from_slice(ipb);
                AllowedIp::new_v4(ip, cidr, pid)
            } else if i32::from(fam) == AF_INET6 && ipb.len() == 16 && cidr <= 128 {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(ipb);
                AllowedIp::new_v6(ip, cidr, pid)
            } else {
                return Err(EINVAL);
            };
            if aflags & WGALLOWEDIP_F_REMOVE_ME != 0 {
                c.allowedips.remove_one(aip.addr, aip.cidr, pid);
            } else {
                c.allowedips.insert(aip);
            }
        }
    }
    Ok(Some(pos))
}

fn handle_set_device(netns_id: u64, attrs: &[u8]) -> i32 {
    let Some(dev) = find_wg_device(netns_id, attrs) else {
        return ENODEV;
    };

    let mut flags: u32 = 0;
    let mut new_port: Option<u16> = None;
    let mut new_fwmark: Option<u32> = None;
    let mut new_priv: Option<[u8; 32]> = None;
    let mut peers_raw: Option<&[u8]> = None;

    for (ty, val) in NlaIter::new(attrs) {
        match ty {
            WGDEVICE_A_FLAGS => flags = nla_u32(val).unwrap_or(0),
            WGDEVICE_A_LISTEN_PORT => new_port = nla_u16(val),
            WGDEVICE_A_FWMARK => new_fwmark = nla_u32(val),
            WGDEVICE_A_PRIVATE_KEY if val.len() == 32 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(val);
                new_priv = Some(k);
            }
            WGDEVICE_A_PEERS => peers_raw = Some(val),
            _ => {}
        }
    }

    let mut need_rebind: Option<u16> = None;
    let mut init_dgs: Vec<OutboundDatagram> = Vec::new();
    {
        let mut c = dev.core.lock();
        if let Some(fwm) = new_fwmark {
            c.fwmark = fwm;
        }
        if let Some(mut pk) = new_priv {
            if is_zero_key(&pk) {
                zeroize(&mut c.private_key);
                c.public_key = [0u8; 32];
                c.has_priv = false;
            } else {
                // Clamp private key per RFC 7748 so `wg show` matches Linux.
                pk[0] &= 248;
                pk[31] &= 127;
                pk[31] |= 64;
                c.private_key = pk;
                c.public_key = x25519_base(&pk);
                c.has_priv = true;
            }
            // Key change invalidates active sessions.
            for p in &mut c.peers {
                p.pending = None;
                p.current_kp = None;
                p.previous_kp = None;
                p.next_kp = None;
            }
        }
        if let Some(port) = new_port {
            if c.is_up && port != c.listen_port {
                need_rebind = Some(port);
            } else {
                c.listen_port = port;
            }
        }
        if flags & WGDEVICE_F_REPLACE_PEERS != 0 {
            for p in &mut c.peers {
                zeroize(&mut p.preshared_key);
            }
            c.peers.clear();
            c.allowedips = AllowedIps::default();
        }
        if let Some(praw) = peers_raw {
            for (_, pentry) in NlaIter::new(praw) {
                if let Err(e) = parse_and_apply_peer(&mut c, pentry) {
                    return e;
                }
            }
        }
        if c.is_up && need_rebind.is_none() {
            let now_ns = monotonic_ns();
            let n_peers = c.peers.len();
            for pos in 0..n_peers {
                if c.peers[pos].persistent_keepalive > 0
                    && c.peers[pos].current_kp.is_none()
                    && c.peers[pos].pending.is_none()
                    && let Some(dg) = c.build_initiation(pos, now_ns)
                {
                    init_dgs.push(dg);
                }
            }
        }
    }

    if let Some(port) = need_rebind {
        if let Err(e) = dev.install_sockets(port) {
            return e;
        }
        let now_ns = monotonic_ns();
        let mut c = dev.core.lock();
        let n_peers = c.peers.len();
        for pos in 0..n_peers {
            if c.peers[pos].persistent_keepalive > 0
                && let Some(dg) = c.build_initiation(pos, now_ns)
            {
                init_dgs.push(dg);
            }
        }
    }

    for dg in init_dgs {
        dg.send();
    }
    0
}

/// # Safety
/// `nl_sock` and `attrs[..attrs_len]` are valid for this callback invocation.
unsafe extern "C" fn wg_genl_handler(
    _ctx: *mut c_void,
    nl_sock: *const HkNlSock,
    netns_id: u64,
    portid: u32,
    seq: u32,
    cmd: u8,
    nl_flags: u16,
    attrs: *const u8,
    attrs_len: usize,
) -> i32 {
    let slice = if attrs.is_null() || attrs_len == 0 {
        &[]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(attrs, attrs_len) }
    };
    match cmd {
        WG_CMD_GET_DEVICE => handle_get_device(nl_sock, netns_id, portid, seq, nl_flags, slice),
        WG_CMD_SET_DEVICE => handle_set_device(netns_id, slice),
        _ => EINVAL,
    }
}

// ============================================================================
// Module init / exit
// ============================================================================

struct WgReg;

impl Drop for WgReg {
    fn drop(&mut self) {
        rtnl_unregister_link_ops("wireguard");
        STATE.clear();
    }
}

const WG_GENL_OPS: [HkGenlOp; 2] = [
    HkGenlOp {
        cmd: WG_CMD_GET_DEVICE,
        _pad: [0; 3],
        flags: GENL_CMD_CAP_DUMP | GENL_CMD_CAP_DO | GENL_UNS_ADMIN_PERM,
    },
    HkGenlOp {
        cmd: WG_CMD_SET_DEVICE,
        _pad: [0; 3],
        flags: GENL_CMD_CAP_DO | GENL_UNS_ADMIN_PERM,
    },
];

fn wg_init() -> ModResult<WgReg> {
    let wq = Workqueue::try_new("wg-crypt", HK_WQ_UNBOUND)?;
    let devices = SleepMutex::try_new(Vec::new(), 50)?;
    // SAFETY: `wg_genl_handler` remains valid until `STATE.clear()` drops `_genl`.
    let genl = unsafe {
        GenlFamilyReg::register(
            WG_GENL_NAME,
            WG_GENL_VERSION,
            &WG_GENL_OPS,
            wg_genl_handler,
            core::ptr::null_mut(),
        )?
    };
    let fam_id = u32::from(genl.id());
    STATE.store(WgGlobal {
        wq,
        devices,
        genl_id: AtomicU32::new(fam_id),
        _genl: genl,
        _seq: AtomicU64::new(0),
    });

    let link_ops = HkRtnlLinkOps {
        ctx: core::ptr::null_mut(),
        newlink: wg_newlink,
        changelink: None,
        dellink: Some(wg_dellink),
    };
    // SAFETY: callbacks stay valid until `WgReg::drop` unregisters `"wireguard"`.
    let reg = unsafe { rtnl_register_link_ops("wireguard", &link_ops) };
    if let Err(e) = reg {
        STATE.clear();
        return Err(e);
    }
    let _ = (EEXIST, ENOENT);
    Ok(WgReg)
}

define_module! {
    name: "wireguard",
    license: "MIT",
    description: "Loadable WireGuard L3 VPN module",
    alias: "rtnl-link-wireguard",
    alias: "net-pf-16-proto-16-family-wireguard",
    state: WgReg,
    init: wg_init,
}
