//! Loadable RFC 7348 VXLAN overlay tunnel module (`vxlan.ko`).
//!
//! Registers the `"vxlan"` RTNL link kind (`rtnl-link-vxlan`), parses
//! `IFLA_VXLAN_*` attributes (`ID`, `GROUP`/`GROUP6`, `LOCAL`/`LOCAL6`,
//! `LINK`, `PORT`, `LEARNING`, `TTL`), encapsulates outbound L2 Ethernet
//! frames over UDP (IPv4 or IPv6) via a kernel workqueue to avoid sleeping
//! under `NetDevice.ops`, and decapsulates inbound UDP frames via
//! `UdpSock::encap_rcv`.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(dead_code))]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, Ordering};

use hk_mod::drv_abi::{
    HK_LINK_INFO_ETHER, HkNetDev, HkNetDevOps, HkRtnlLinkOps, HkSkb, HkVirtNetDevOps,
};
use hk_mod::err::{EINVAL, ENOMEM, ModResult};
use hk_mod::ksock::{AF_INET, AF_INET6, IPPROTO_UDP, KSock, SOCK_DGRAM, sockaddr_in, sockaddr_in6};
use hk_mod::net::{NetDevBorrow, NetDevWeak, Skb};
use hk_mod::net_ext::{
    netdev_alloc_rtnl, netif_rx, rtnl_register_link_ops, rtnl_unregister_link_ops, skb_pull,
    skb_set_dev,
};
use hk_mod::sync::SpinLock;
use hk_mod::work::{Work, Workqueue};
use hk_mod::{define_module, try_arc, try_vec};

const VXLAN_HLEN: usize = 8;
const ETH_HLEN: usize = 14;
const VXLAN_FLAG_I: u8 = 0x08;
const VXLAN_DEFAULT_PORT: u16 = 4789;
const VXLAN_MAX_VNI: u32 = 0x00ff_ffff;
const VXLAN_FDB_CAP: usize = 64;
const VXLAN_TXQ_CAP: usize = 256;

// Linux `IFLA_VXLAN_*` attribute types (include/uapi/linux/if_link.h)
const IFLA_VXLAN_ID: u16 = 1;
const IFLA_VXLAN_GROUP: u16 = 2;
const IFLA_VXLAN_LINK: u16 = 3;
const IFLA_VXLAN_LOCAL: u16 = 4;
const IFLA_VXLAN_TTL: u16 = 5;
const IFLA_VXLAN_LEARNING: u16 = 7;
const IFLA_VXLAN_PORT: u16 = 15;
const IFLA_VXLAN_GROUP6: u16 = 16;
const IFLA_VXLAN_LOCAL6: u16 = 17;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteAddr {
    None,
    V4([u8; 4]),
    V6([u8; 16]),
}

#[derive(Clone, Copy, Debug)]
struct VxlanCfg {
    vni: u32,
    remote: RemoteAddr,
    local: RemoteAddr,
    link_ifindex: u32,
    dst_port: u16,
    ttl: u8,
    learning: bool,
}

impl Default for VxlanCfg {
    fn default() -> Self {
        Self {
            vni: 0,
            remote: RemoteAddr::None,
            local: RemoteAddr::None,
            link_ifindex: 0,
            dst_port: VXLAN_DEFAULT_PORT,
            ttl: 0,
            learning: true,
        }
    }
}

/// Encode an 8-byte RFC 7348 VXLAN header.
fn encode_vxlan_hdr(vni: u32) -> [u8; VXLAN_HLEN] {
    [
        VXLAN_FLAG_I,
        0,
        0,
        0,
        ((vni >> 16) & 0xff) as u8,
        ((vni >> 8) & 0xff) as u8,
        (vni & 0xff) as u8,
        0,
    ]
}

/// Decode an 8-byte RFC 7348 VXLAN header, returning the 24-bit VNI if valid.
fn decode_vxlan_hdr(hdr: &[u8]) -> Option<u32> {
    if hdr.len() < VXLAN_HLEN || hdr[0] & VXLAN_FLAG_I == 0 {
        return None;
    }
    Some(u32::from(hdr[4]) << 16 | u32::from(hdr[5]) << 8 | u32::from(hdr[6]))
}

/// Parse `IFLA_VXLAN_*` netlink attributes from `IFLA_INFO_DATA`.
fn parse_vxlan_attrs(mut buf: &[u8]) -> ModResult<VxlanCfg> {
    let mut cfg = VxlanCfg::default();
    let mut seen_id = false;
    while buf.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
        let ty = u16::from_ne_bytes([buf[2], buf[3]]) & 0x3fff;
        if len < 4 || len > buf.len() {
            return Err(EINVAL);
        }
        let val = &buf[4..len];
        match ty {
            IFLA_VXLAN_ID if val.len() >= 4 => {
                let vni = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                if vni > VXLAN_MAX_VNI {
                    return Err(EINVAL);
                }
                cfg.vni = vni;
                seen_id = true;
            }
            IFLA_VXLAN_GROUP if val.len() >= 4 => {
                cfg.remote = RemoteAddr::V4([val[0], val[1], val[2], val[3]]);
            }
            IFLA_VXLAN_GROUP6 if val.len() >= 16 => {
                let mut ip6 = [0u8; 16];
                ip6.copy_from_slice(&val[..16]);
                cfg.remote = RemoteAddr::V6(ip6);
            }
            IFLA_VXLAN_LOCAL if val.len() >= 4 => {
                cfg.local = RemoteAddr::V4([val[0], val[1], val[2], val[3]]);
            }
            IFLA_VXLAN_LOCAL6 if val.len() >= 16 => {
                let mut ip6 = [0u8; 16];
                ip6.copy_from_slice(&val[..16]);
                cfg.local = RemoteAddr::V6(ip6);
            }
            IFLA_VXLAN_LINK if val.len() >= 4 => {
                cfg.link_ifindex = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
            }
            IFLA_VXLAN_TTL if !val.is_empty() => {
                cfg.ttl = val[0];
            }
            IFLA_VXLAN_LEARNING if !val.is_empty() => {
                cfg.learning = val[0] != 0;
            }
            IFLA_VXLAN_PORT if val.len() >= 2 => {
                cfg.dst_port = u16::from_be_bytes([val[0], val[1]]);
            }
            _ => {}
        }
        let step = (len + 3) & !3;
        buf = &buf[step.min(buf.len())..];
    }
    if !seen_id {
        return Err(EINVAL);
    }
    Ok(cfg)
}

fn put_nlattr(out: &mut [u8], pos: &mut usize, ty: u16, val: &[u8]) {
    let raw_len = 4 + val.len();
    let aligned = (raw_len + 3) & !3;
    if *pos + aligned > out.len() {
        return;
    }
    out[*pos..*pos + 2].copy_from_slice(&(raw_len as u16).to_ne_bytes());
    out[*pos + 2..*pos + 4].copy_from_slice(&ty.to_ne_bytes());
    out[*pos + 4..*pos + raw_len].copy_from_slice(val);
    out[*pos + raw_len..*pos + aligned].fill(0);
    *pos += aligned;
}

struct VxlanFdb {
    entries: Vec<Option<([u8; 6], RemoteAddr)>>,
    next_evict: usize,
}

impl VxlanFdb {
    fn try_new() -> ModResult<Self> {
        Ok(Self {
            entries: try_vec(VXLAN_FDB_CAP, None)?,
            next_evict: 0,
        })
    }

    fn learn(&mut self, mac: [u8; 6], remote: RemoteAddr) {
        let mut free_idx = None;
        for (i, slot) in self.entries.iter_mut().enumerate() {
            match slot {
                Some((m, r)) if *m == mac => {
                    *r = remote;
                    return;
                }
                None if free_idx.is_none() => free_idx = Some(i),
                _ => {}
            }
        }
        let idx = free_idx.unwrap_or_else(|| {
            let i = self.next_evict;
            self.next_evict = (i + 1) % VXLAN_FDB_CAP;
            i
        });
        self.entries[idx] = Some((mac, remote));
    }

    fn lookup(&self, mac: &[u8; 6]) -> Option<RemoteAddr> {
        self.entries
            .iter()
            .flatten()
            .find(|(m, _)| m == mac)
            .map(|(_, r)| *r)
    }
}

struct TxPacket {
    dest: RemoteAddr,
    skb: Skb,
}

struct VxlanDev {
    netns_id: u64,
    cfg: VxlanCfg,
    dev_weak: SpinLock<Option<NetDevWeak>>,
    fdb: SpinLock<VxlanFdb>,
    tx_q: SpinLock<VecDeque<TxPacket>>,
    sock: SpinLock<Option<Arc<KSock>>>,
    tx_work: SpinLock<Option<Work>>,
    active: AtomicBool,
}

impl VxlanDev {
    fn try_new(netns_id: u64, cfg: VxlanCfg) -> ModResult<Arc<Self>> {
        let mut tx_q = VecDeque::new();
        tx_q.try_reserve_exact(VXLAN_TXQ_CAP).map_err(|_| ENOMEM)?;
        try_arc(Self {
            netns_id,
            cfg,
            dev_weak: SpinLock::try_new(None, 20)?,
            fdb: SpinLock::try_new(VxlanFdb::try_new()?, 21)?,
            tx_q: SpinLock::try_new(tx_q, 22)?,
            sock: SpinLock::try_new(None, 23)?,
            tx_work: SpinLock::try_new(None, 24)?,
            active: AtomicBool::new(false),
        })
    }

    fn is_v6(&self) -> bool {
        matches!(self.cfg.remote, RemoteAddr::V6(_)) || matches!(self.cfg.local, RemoteAddr::V6(_))
    }

    fn drain_tx(&self) {
        let sock = self.sock.lock().clone();
        let Some(sock) = sock else {
            self.tx_q.lock().clear();
            return;
        };
        loop {
            let pkt = self.tx_q.lock().pop_front();
            let Some(mut pkt) = pkt else {
                break;
            };
            // SAFETY: thread context on workqueue; linearize before reading frame.
            if !unsafe { hk_mod::net_ext::skb_linearize(pkt.skb.as_raw_mut()) } {
                continue;
            }
            let data = pkt.skb.data();
            let Ok(mut payload) = try_vec(VXLAN_HLEN + data.len(), 0u8) else {
                continue;
            };
            payload[..VXLAN_HLEN].copy_from_slice(&encode_vxlan_hdr(self.cfg.vni));
            payload[VXLAN_HLEN..].copy_from_slice(data);
            match pkt.dest {
                RemoteAddr::V4(ip) => {
                    let sa = sockaddr_in(ip, self.cfg.dst_port);
                    let _ = sock.sendto(&payload, 0, &sa);
                }
                RemoteAddr::V6(ip6) => {
                    let sa = sockaddr_in6(ip6, self.cfg.dst_port, 0);
                    let _ = sock.sendto(&payload, 0, &sa);
                }
                RemoteAddr::None => {}
            }
        }
    }
}

struct VxlanState {
    wq: Workqueue,
}

static STATE: hk_mod::ModuleSlot<VxlanState> = hk_mod::ModuleSlot::new();

/// Inbound UDP encapsulation callback for a `VxlanDev`.
///
/// # Safety
/// `ctx` points to a live `VxlanDev` while its UDP socket has `encap_rcv` installed.
unsafe extern "C" fn vxlan_udp_encap_rcv(
    ctx: *mut c_void,
    raw_skb: *mut HkSkb,
    src_family: u16,
    src_addr: *const u8,
    _src_port: u16,
    _dst_addr: *const u8,
    _dst_port: u16,
) -> i32 {
    if ctx.is_null() || raw_skb.is_null() {
        return -1;
    }
    // SAFETY: `ctx` is live while `encap_rcv` is attached.
    let vx = unsafe { &*ctx.cast::<VxlanDev>() };
    // SAFETY: caller transfers ownership of `raw_skb` on return <= 0.
    let mut skb = unsafe { Skb::from_raw(raw_skb) };

    if !skb.may_pull(VXLAN_HLEN + ETH_HLEN) {
        return 0;
    }
    let Some(vni) = decode_vxlan_hdr(skb.head()) else {
        return 0;
    };
    if vni != vx.cfg.vni {
        return 0;
    }
    // SAFETY: `skb` is live and has at least `VXLAN_HLEN + ETH_HLEN` bytes.
    if !unsafe { skb_pull(skb.as_raw_mut(), VXLAN_HLEN) } {
        return 0;
    }

    if vx.cfg.learning && skb.len() >= ETH_HLEN && !src_addr.is_null() {
        let data = skb.head();
        if data.len() >= ETH_HLEN {
            let mut src_mac = [0u8; 6];
            src_mac.copy_from_slice(&data[6..12]);
            if src_mac[0] & 1 == 0 && src_mac != [0; 6] {
                let remote = if i32::from(src_family) == AF_INET {
                    let mut ip = [0u8; 4];
                    // SAFETY: kernel provides 4 bytes for AF_INET.
                    unsafe { core::ptr::copy_nonoverlapping(src_addr, ip.as_mut_ptr(), 4) };
                    RemoteAddr::V4(ip)
                } else if i32::from(src_family) == AF_INET6 {
                    let mut ip6 = [0u8; 16];
                    // SAFETY: kernel provides 16 bytes for AF_INET6.
                    unsafe { core::ptr::copy_nonoverlapping(src_addr, ip6.as_mut_ptr(), 16) };
                    RemoteAddr::V6(ip6)
                } else {
                    RemoteAddr::None
                };
                if remote != RemoteAddr::None {
                    vx.fdb.lock().learn(src_mac, remote);
                }
            }
        }
    }

    let dev = vx.dev_weak.lock().as_ref().and_then(NetDevWeak::upgrade);
    let Some(dev) = dev else {
        return 0;
    };
    // SAFETY: attaching live VXLAN device to `skb`.
    unsafe { skb_set_dev(skb.as_raw_mut(), dev.borrow().as_raw()) };
    let _ = netif_rx(skb);
    0
}

/// Outbound L2 frame transmit: prepend RFC 7348 header and queue to `tx_work`.
///
/// # Safety
/// `ctx` is a live `VxlanDev` pointer; `raw_skb` is an owned `*mut HkSkb`.
unsafe extern "C" fn vxlan_xmit(ctx: *mut c_void, raw_skb: *mut HkSkb) -> i32 {
    if ctx.is_null() || raw_skb.is_null() {
        return EINVAL;
    }
    // SAFETY: `ctx` is live.
    let vx = unsafe { &*ctx.cast::<VxlanDev>() };
    // SAFETY: caller transfers ownership of `raw_skb`.
    let mut skb = unsafe { Skb::from_raw(raw_skb) };
    if !vx.active.load(Ordering::Acquire) || !skb.may_pull(ETH_HLEN) {
        return 0;
    }
    let data = skb.head();
    if data.len() < ETH_HLEN {
        return 0;
    }
    let mut dst_mac = [0u8; 6];
    dst_mac.copy_from_slice(&data[0..6]);

    let dest = if dst_mac[0] & 1 == 0 {
        vx.fdb.lock().lookup(&dst_mac).unwrap_or(vx.cfg.remote)
    } else {
        vx.cfg.remote
    };
    if dest == RemoteAddr::None {
        return 0;
    }

    {
        let mut q = vx.tx_q.lock();
        if q.len() >= VXLAN_TXQ_CAP {
            return 0;
        }
        q.push_back(TxPacket { dest, skb });
    }
    if let Some(work) = vx.tx_work.lock().as_ref() {
        STATE.with(|st| {
            st.wq.queue(work);
        });
    }
    0
}

/// # Safety
/// `ctx` is an `Arc<VxlanDev>` pointer; `dev` is live under RTNL.
unsafe extern "C" fn vxlan_open(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
    if ctx.is_null() || dev.is_null() {
        return EINVAL;
    }
    // SAFETY: borrow `Arc<VxlanDev>` without altering refcount.
    let vx_arc = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(ctx.cast::<VxlanDev>()) });
    let family = if vx_arc.is_v6() { AF_INET6 } else { AF_INET };
    let sock = match KSock::create(vx_arc.netns_id, family, SOCK_DGRAM, IPPROTO_UDP) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let _ = sock.set_reuseaddr(true);
    let bind_rc = match vx_arc.cfg.local {
        RemoteAddr::V4(ip) => sock.bind(&sockaddr_in(ip, vx_arc.cfg.dst_port)),
        RemoteAddr::V6(ip6) => sock.bind(&sockaddr_in6(ip6, vx_arc.cfg.dst_port, 0)),
        RemoteAddr::None => {
            if family == AF_INET6 {
                sock.bind(&sockaddr_in6([0; 16], vx_arc.cfg.dst_port, 0))
            } else {
                sock.bind(&sockaddr_in([0; 4], vx_arc.cfg.dst_port))
            }
        }
    };
    if let Err(e) = bind_rc {
        return e;
    }
    // SAFETY: `ctx` stays valid until `vxlan_stop` clears `encap_rcv`.
    if let Err(e) = unsafe { sock.set_udp_encap(Some(vxlan_udp_encap_rcv), ctx) } {
        return e;
    }
    let Ok(sock_arc) = try_arc(sock) else {
        return ENOMEM;
    };
    let vx_for_work = Arc::clone(&vx_arc);
    let Ok(work) = Work::try_new(move || {
        vx_for_work.drain_tx();
    }) else {
        return ENOMEM;
    };
    *vx_arc.sock.lock() = Some(sock_arc);
    *vx_arc.tx_work.lock() = Some(work);
    vx_arc.active.store(true, Ordering::Release);
    // SAFETY: `dev` is live during `open`.
    unsafe { NetDevBorrow::from_raw(dev) }.carrier_on();
    0
}

/// # Safety
/// `ctx` is a live `VxlanDev` pointer.
unsafe extern "C" fn vxlan_stop(ctx: *mut c_void, _dev: *const HkNetDev) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` is live.
    let vx = unsafe { &*ctx.cast::<VxlanDev>() };
    vx.active.store(false, Ordering::Release);
    let work = vx.tx_work.lock().take();
    if let Some(w) = work {
        w.flush();
    }
    let sock = vx.sock.lock().take();
    if let Some(s) = sock {
        // SAFETY: clear encap callback before releasing socket.
        let _ = unsafe { s.set_udp_encap(None, core::ptr::null_mut()) };
    }
    vx.tx_q.lock().clear();
    0
}

/// # Safety
/// `ctx` is a live `VxlanDev` pointer; `dev` is live.
unsafe extern "C" fn vxlan_post_alloc(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
    if ctx.is_null() || dev.is_null() {
        return EINVAL;
    }
    // SAFETY: `ctx` and `dev` are live.
    let vx = unsafe { &*ctx.cast::<VxlanDev>() };
    // SAFETY: `dev` is live.
    *vx.dev_weak.lock() = unsafe { NetDevBorrow::from_raw(dev) }.downgrade();
    0
}

/// # Safety
/// `ctx` is a live `VxlanDev` pointer; `buf` is writable for `cap` bytes.
unsafe extern "C" fn vxlan_fill_link_info(ctx: *mut c_void, buf: *mut u8, cap: usize) -> usize {
    if ctx.is_null() || buf.is_null() || cap == 0 {
        return 0;
    }
    // SAFETY: `ctx` is live.
    let vx = unsafe { &*ctx.cast::<VxlanDev>() };
    // SAFETY: `buf` is writable for `cap` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, cap) };
    let mut pos = 0usize;
    put_nlattr(out, &mut pos, IFLA_VXLAN_ID, &vx.cfg.vni.to_ne_bytes());
    put_nlattr(
        out,
        &mut pos,
        IFLA_VXLAN_PORT,
        &vx.cfg.dst_port.to_be_bytes(),
    );
    match vx.cfg.remote {
        RemoteAddr::V4(ip) => put_nlattr(out, &mut pos, IFLA_VXLAN_GROUP, &ip),
        RemoteAddr::V6(ip6) => put_nlattr(out, &mut pos, IFLA_VXLAN_GROUP6, &ip6),
        RemoteAddr::None => {}
    }
    match vx.cfg.local {
        RemoteAddr::V4(ip) => put_nlattr(out, &mut pos, IFLA_VXLAN_LOCAL, &ip),
        RemoteAddr::V6(ip6) => put_nlattr(out, &mut pos, IFLA_VXLAN_LOCAL6, &ip6),
        RemoteAddr::None => {}
    }
    if vx.cfg.link_ifindex != 0 {
        put_nlattr(
            out,
            &mut pos,
            IFLA_VXLAN_LINK,
            &vx.cfg.link_ifindex.to_ne_bytes(),
        );
    }
    put_nlattr(
        out,
        &mut pos,
        IFLA_VXLAN_LEARNING,
        &[u8::from(vx.cfg.learning)],
    );
    pos
}

/// # Safety
/// `ctx` is the `Arc<VxlanDev>` pointer created in `vxlan_newlink`.
unsafe extern "C" fn vxlan_drop_ctx(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: consumes `Arc::into_raw` reference from `vxlan_newlink`.
    let vx = unsafe { Arc::from_raw(ctx.cast::<VxlanDev>()) };
    vx.active.store(false, Ordering::Release);
    let _ = vx.tx_work.lock().take();
    let _ = vx.sock.lock().take();
    vx.tx_q.lock().clear();
}

/// # Safety
/// Follows `HkRtnlLinkOps::newlink` contract under RTNL.
unsafe extern "C" fn vxlan_newlink(
    _ctx: *mut c_void,
    netns_id: u64,
    name: *const u8,
    name_len: usize,
    mac: *const u8,
    _has_mac: bool,
    info_data: *const u8,
    info_data_len: usize,
    dev_out: *mut *mut HkNetDev,
) -> i32 {
    if name.is_null() || mac.is_null() || dev_out.is_null() {
        return EINVAL;
    }
    // SAFETY: kernel passes valid UTF-8 name.
    let Ok(name_str) = core::str::from_utf8(unsafe { core::slice::from_raw_parts(name, name_len) })
    else {
        return EINVAL;
    };
    let data = if info_data_len == 0 || info_data.is_null() {
        &[]
    } else {
        // SAFETY: kernel passes valid `info_data` slice.
        unsafe { core::slice::from_raw_parts(info_data, info_data_len) }
    };
    let cfg = match parse_vxlan_attrs(data) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let mut mac_bytes = [0u8; 6];
    // SAFETY: kernel passes 6-byte MAC address.
    unsafe { core::ptr::copy_nonoverlapping(mac, mac_bytes.as_mut_ptr(), 6) };

    let Ok(vx) = VxlanDev::try_new(netns_id, cfg) else {
        return ENOMEM;
    };
    let mtu = if vx.is_v6() { 1430 } else { 1450 };
    let ctx_ptr = Arc::into_raw(vx).cast_mut().cast::<c_void>();
    let kind = b"vxlan";
    let vops = HkVirtNetDevOps {
        ops: HkNetDevOps {
            ctx: ctx_ptr,
            xmit: vxlan_xmit,
            open: Some(vxlan_open),
            stop: Some(vxlan_stop),
            set_rx_mode: None,
            ethtool_info: None,
            post_alloc: Some(vxlan_post_alloc),
            drop_ctx: Some(vxlan_drop_ctx),
            mtu,
            max_mtu: 65535,
            features: 0,
            unicast_filter: false,
            set_link: None,
            set_ring: None,
            set_channels: None,
        },
        link_kind: kind.as_ptr(),
        link_kind_len: kind.len(),
        link_type: HK_LINK_INFO_ETHER,
        _pad: [0; 7],
        add_slave: None,
        del_slave: None,
        fill_link_info: Some(vxlan_fill_link_info),
    };

    // SAFETY: `vops` callbacks and `ctx_ptr` remain valid until `vxlan_drop_ctx`.
    match unsafe { netdev_alloc_rtnl(name_str, &mac_bytes, &vops) } {
        Ok(raw) => {
            // SAFETY: `dev_out` is writable.
            unsafe { dev_out.write(raw) };
            0
        }
        Err(e) => {
            // SAFETY: reclaim `ctx_ptr` on failure.
            unsafe { vxlan_drop_ctx(ctx_ptr) };
            e
        }
    }
}

struct VxlanReg;

impl Drop for VxlanReg {
    fn drop(&mut self) {
        rtnl_unregister_link_ops("vxlan");
        STATE.clear();
    }
}

fn vxlan_init() -> ModResult<VxlanReg> {
    let wq = Workqueue::try_new("vxlan_tx", 0)?;
    STATE.store(VxlanState { wq });
    let ops = HkRtnlLinkOps {
        ctx: core::ptr::null_mut(),
        newlink: vxlan_newlink,
        changelink: None,
        dellink: None,
    };
    // SAFETY: `vxlan_newlink` stays valid until `VxlanReg::drop`.
    if let Err(e) = unsafe { rtnl_register_link_ops("vxlan", &ops) } {
        STATE.clear();
        return Err(e);
    }
    Ok(VxlanReg)
}

define_module! {
    name: "vxlan",
    license: "MIT",
    description: "Loadable RFC 7348 VXLAN overlay network module",
    alias: "rtnl-link-vxlan",
    state: VxlanReg,
    init: vxlan_init,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vxlan_header_roundtrip() {
        let hdr = encode_vxlan_hdr(0x12_3456);
        assert_eq!(hdr, [0x08, 0, 0, 0, 0x12, 0x34, 0x56, 0]);
        assert_eq!(decode_vxlan_hdr(&hdr), Some(0x12_3456));
        assert_eq!(decode_vxlan_hdr(&[0, 0, 0, 0, 0, 0, 1, 0]), None);
    }

    #[test]
    fn vxlan_attr_parsing() {
        let mut buf = [0u8; 64];
        let mut pos = 0;
        put_nlattr(&mut buf, &mut pos, IFLA_VXLAN_ID, &100u32.to_ne_bytes());
        put_nlattr(&mut buf, &mut pos, IFLA_VXLAN_PORT, &8472u16.to_be_bytes());
        put_nlattr(&mut buf, &mut pos, IFLA_VXLAN_GROUP, &[10, 0, 0, 2]);
        put_nlattr(&mut buf, &mut pos, IFLA_VXLAN_LOCAL, &[10, 0, 0, 1]);
        let cfg = parse_vxlan_attrs(&buf[..pos]).unwrap();
        assert_eq!(cfg.vni, 100);
        assert_eq!(cfg.dst_port, 8472);
        assert_eq!(cfg.remote, RemoteAddr::V4([10, 0, 0, 2]));
        assert_eq!(cfg.local, RemoteAddr::V4([10, 0, 0, 1]));
    }
}
