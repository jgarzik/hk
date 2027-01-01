//! Loadable IEEE 802.1D Ethernet bridge module (`bridge.ko`).
//!
//! Registers the `"bridge"` RTNL link kind (`rtnl-link-bridge`), supports
//! port enslavement via `IFLA_MASTER` (`add_slave` / `del_slave`), learns
//! source MAC addresses into a per-bridge aging FDB, forwards or floods
//! L2 frames across member ports, and invokes `NFPROTO_BRIDGE` hooks.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(dead_code))]

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;

use hk_mod::drv_abi::{
    HK_LINK_INFO_ETHER, HK_NF_ACCEPT, HK_NF_INET_FORWARD, HK_NF_INET_LOCAL_IN,
    HK_NF_INET_LOCAL_OUT, HK_NF_INET_POST_ROUTING, HK_NF_INET_PRE_ROUTING, HK_NFPROTO_BRIDGE,
    HK_RX_HANDLER_ANOTHER, HK_RX_HANDLER_CONSUMED, HkNetDev, HkNetDevOps, HkRtnlLinkOps, HkSkb,
    HkVirtNetDevOps,
};
use hk_mod::err::{EEXIST, EINVAL, ENOENT, ENOMEM, ModResult};
use hk_mod::net::{NetDevBorrow, NetDevRef, NetDevWeak, Skb};
use hk_mod::net_ext::{
    dev_queue_xmit, netdev_alloc_rtnl, netdev_ifindex, netdev_is_up, netdev_mac,
    netdev_set_rx_handler, nf_hook_run, rtnl_register_link_ops, rtnl_unregister_link_ops,
    skb_clone, skb_set_dev,
};
use hk_mod::sync::{SpinLock, monotonic_ns};
use hk_mod::{define_module, try_arc, try_box, try_vec};

const ETH_HLEN: usize = 14;
/// Standard IEEE 802.1D bridge FDB aging time (300 seconds).
const FDB_AGEING_NS: u64 = 300_000_000_000;
const FDB_CAPACITY: usize = 128;
const MAX_SNAPSHOT_PORTS: usize = 32;

#[inline]
fn is_multicast_mac(mac: &[u8; 6]) -> bool {
    mac[0] & 1 != 0
}

#[inline]
fn is_valid_unicast_mac(mac: &[u8; 6]) -> bool {
    !is_multicast_mac(mac) && *mac != [0; 6]
}

#[derive(Clone, Copy)]
struct FdbEntry {
    mac: [u8; 6],
    port_ifindex: u32,
    last_seen_ns: u64,
}

/// Fixed-capacity heap-backed bridge FDB so `learn_mac` never reallocates in
/// atomic context and `BridgeDev` keeps a tiny kernel stack footprint.
struct FdbTable {
    entries: Vec<Option<FdbEntry>>,
}

impl FdbTable {
    fn try_new() -> ModResult<Self> {
        Ok(Self {
            entries: try_vec(FDB_CAPACITY, None)?,
        })
    }

    fn learn(&mut self, mac: [u8; 6], port_ifindex: u32, now_ns: u64) {
        let mut free_idx = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;
        for (i, slot) in self.entries.iter_mut().enumerate() {
            match slot {
                Some(e) if e.mac == mac => {
                    e.port_ifindex = port_ifindex;
                    e.last_seen_ns = now_ns;
                    return;
                }
                Some(e) => {
                    if e.last_seen_ns < oldest_ts {
                        oldest_ts = e.last_seen_ns;
                        oldest_idx = i;
                    }
                }
                None if free_idx.is_none() => free_idx = Some(i),
                None => {}
            }
        }
        let target = free_idx.unwrap_or(oldest_idx);
        self.entries[target] = Some(FdbEntry {
            mac,
            port_ifindex,
            last_seen_ns: now_ns,
        });
    }

    fn lookup(&mut self, mac: &[u8; 6], now_ns: u64) -> Option<u32> {
        for slot in &mut self.entries {
            if let Some(e) = slot
                && &e.mac == mac
            {
                if now_ns.saturating_sub(e.last_seen_ns) <= FDB_AGEING_NS {
                    return Some(e.port_ifindex);
                }
                *slot = None;
                return None;
            }
        }
        None
    }

    fn remove_port(&mut self, port_ifindex: u32) {
        for slot in &mut self.entries {
            if slot.is_some_and(|e| e.port_ifindex == port_ifindex) {
                *slot = None;
            }
        }
    }

    fn clear(&mut self) {
        self.entries.fill(None);
    }
}

struct PortEntry {
    ifindex: u32,
    weak: NetDevWeak,
    rx_ctx: *mut PortRxCtx,
}

// SAFETY: `rx_ctx` is heap-allocated and exclusively freed on detach/drop
// after unregistering `rx_handler` on the port.
unsafe impl Send for PortEntry {}

struct PortRxCtx {
    bridge: Arc<BridgeDev>,
    port_ifindex: u32,
}

struct BridgeDev {
    netns_id: u64,
    br_dev: SpinLock<Option<NetDevWeak>>,
    ports: SpinLock<Vec<Option<PortEntry>>>,
    fdb: SpinLock<FdbTable>,
}

impl BridgeDev {
    fn try_new(netns_id: u64) -> ModResult<Arc<Self>> {
        let mut ports = Vec::new();
        ports
            .try_reserve_exact(MAX_SNAPSHOT_PORTS)
            .map_err(|_| ENOMEM)?;
        for _ in 0..MAX_SNAPSHOT_PORTS {
            ports.push(None);
        }
        try_arc(Self {
            netns_id,
            br_dev: SpinLock::try_new(None, 10)?,
            ports: SpinLock::try_new(ports, 11)?,
            fdb: SpinLock::try_new(FdbTable::try_new()?, 12)?,
        })
    }

    fn learn_mac(&self, mac: [u8; 6], port_ifindex: u32, now_ns: u64) {
        if !is_valid_unicast_mac(&mac) {
            return;
        }
        self.fdb.lock().learn(mac, port_ifindex, now_ns);
    }

    fn lookup_fdb(&self, mac: &[u8; 6], now_ns: u64) -> Option<u32> {
        self.fdb.lock().lookup(mac, now_ns)
    }

    /// Snapshot active ports into a fixed stack buffer (zero heap allocation
    /// under `self.ports` spinlock).
    fn snapshot_ports(
        &self,
        skip_ifindex: u32,
    ) -> ([Option<NetDevRef>; MAX_SNAPSHOT_PORTS], usize) {
        let mut out: [Option<NetDevRef>; MAX_SNAPSHOT_PORTS] = core::array::from_fn(|_| None);
        let mut count = 0usize;
        let ports = self.ports.lock();
        for p in ports.iter().flatten() {
            if p.ifindex == skip_ifindex || count >= MAX_SNAPSHOT_PORTS {
                continue;
            }
            if let Some(dev) = p.weak.upgrade() {
                out[count] = Some(dev);
                count += 1;
            }
        }
        (out, count)
    }

    fn find_port(&self, ifindex: u32) -> Option<NetDevRef> {
        let ports = self.ports.lock();
        ports
            .iter()
            .flatten()
            .find(|p| p.ifindex == ifindex)
            .and_then(|p| p.weak.upgrade())
    }

    fn detach_all_ports(&self) {
        let drained = {
            let mut ports = self.ports.lock();
            core::array::from_fn::<Option<PortEntry>, MAX_SNAPSHOT_PORTS, _>(|i| ports[i].take())
        };
        self.fdb.lock().clear();
        for p in drained.into_iter().flatten() {
            if let Some(dev) = p.weak.upgrade() {
                // SAFETY: clearing rx_handler on live port device.
                let _ = unsafe {
                    netdev_set_rx_handler(dev.borrow().as_raw(), None, core::ptr::null_mut())
                };
            }
            if !p.rx_ctx.is_null() {
                // SAFETY: `rx_ctx` was allocated with `try_box` in `add_slave`.
                unsafe { drop(Box::from_raw(p.rx_ctx)) };
            }
        }
    }
}

/// Forward one owned `Skb` out a target bridge port after running `POST_ROUTING`.
fn forward_to_port(
    netns_id: u64,
    in_dev: *const HkNetDev,
    port: &NetDevRef,
    mut skb: Skb,
    run_forward_hook: bool,
) {
    let out_raw = port.borrow().as_raw();
    // SAFETY: `out_raw` is live while `port` is held.
    if !unsafe { netdev_is_up(out_raw) } {
        return;
    }
    if run_forward_hook {
        // SAFETY: `skb` and device pointers are live.
        let v = unsafe {
            nf_hook_run(
                HK_NFPROTO_BRIDGE,
                HK_NF_INET_FORWARD,
                netns_id,
                in_dev,
                out_raw,
                skb.as_raw_mut(),
            )
        };
        if v != HK_NF_ACCEPT {
            return;
        }
    }
    // SAFETY: `skb` and device pointers are live.
    let v = unsafe {
        nf_hook_run(
            HK_NFPROTO_BRIDGE,
            HK_NF_INET_POST_ROUTING,
            netns_id,
            in_dev,
            out_raw,
            skb.as_raw_mut(),
        )
    };
    if v != HK_NF_ACCEPT {
        return;
    }
    // SAFETY: attaching live port device to `skb`.
    unsafe { skb_set_dev(skb.as_raw_mut(), out_raw) };
    let _ = dev_queue_xmit(skb);
}

/// Bridge port `rx_handler`: inspects incoming L2 Ethernet frames on an
/// enslaved port, learns the source MAC, and forwards/floods/delivers locally.
///
/// # Safety
/// `ctx` must point to a live `PortRxCtx`; `raw_skb` is an owned `*mut HkSkb`
/// while returning `CONSUMED`, or borrowed when returning `ANOTHER`/`PASS`.
unsafe extern "C" fn br_handle_frame(ctx: *mut c_void, raw_skb: *mut HkSkb) -> u32 {
    if ctx.is_null() || raw_skb.is_null() {
        return HK_RX_HANDLER_CONSUMED;
    }
    // SAFETY: `ctx` stays valid until `del_slave` clears this rx_handler.
    let pctx = unsafe { &*ctx.cast::<PortRxCtx>() };
    let br = &pctx.bridge;

    // SAFETY: temporarily borrow `raw_skb` without taking drop ownership until verdict.
    let mut skb = core::mem::ManuallyDrop::new(unsafe { Skb::from_raw(raw_skb) });
    if !skb.may_pull(ETH_HLEN) {
        // SAFETY: drop `skb` on error.
        unsafe { core::mem::ManuallyDrop::drop(&mut skb) };
        return HK_RX_HANDLER_CONSUMED;
    }
    let data = skb.head();
    if data.len() < ETH_HLEN {
        // SAFETY: drop `skb`.
        unsafe { core::mem::ManuallyDrop::drop(&mut skb) };
        return HK_RX_HANDLER_CONSUMED;
    }
    let mut dst_mac = [0u8; 6];
    let mut src_mac = [0u8; 6];
    dst_mac.copy_from_slice(&data[0..6]);
    src_mac.copy_from_slice(&data[6..12]);

    let now = monotonic_ns();
    br.learn_mac(src_mac, pctx.port_ifindex, now);

    let in_port = br.find_port(pctx.port_ifindex);
    let in_raw = in_port
        .as_ref()
        .map_or(core::ptr::null(), |d| d.borrow().as_raw());

    // SAFETY: `raw_skb` and `in_raw` are live.
    let pre = unsafe {
        nf_hook_run(
            HK_NFPROTO_BRIDGE,
            HK_NF_INET_PRE_ROUTING,
            br.netns_id,
            in_raw,
            core::ptr::null(),
            raw_skb,
        )
    };
    if pre != HK_NF_ACCEPT {
        // SAFETY: drop `skb` on NF_DROP.
        unsafe { core::mem::ManuallyDrop::drop(&mut skb) };
        return HK_RX_HANDLER_CONSUMED;
    }

    let br_ref = br.br_dev.lock().as_ref().and_then(NetDevWeak::upgrade);
    let Some(br_dev) = br_ref else {
        // SAFETY: drop `skb`.
        unsafe { core::mem::ManuallyDrop::drop(&mut skb) };
        return HK_RX_HANDLER_CONSUMED;
    };
    let br_raw = br_dev.borrow().as_raw();
    // SAFETY: `br_raw` is live.
    let br_mac = unsafe { netdev_mac(br_raw) };
    // SAFETY: `br_raw` is live.
    let br_up = unsafe { netdev_is_up(br_raw) };

    if dst_mac == br_mac {
        if br_up {
            // SAFETY: `raw_skb` and `br_raw` are live.
            let li = unsafe {
                nf_hook_run(
                    HK_NFPROTO_BRIDGE,
                    HK_NF_INET_LOCAL_IN,
                    br.netns_id,
                    br_raw,
                    core::ptr::null(),
                    raw_skb,
                )
            };
            if li == HK_NF_ACCEPT {
                // SAFETY: redirect `skb` to bridge device and ask core to re-dispatch.
                unsafe { skb_set_dev(raw_skb, br_raw) };
                return HK_RX_HANDLER_ANOTHER;
            }
        }
        // SAFETY: drop `skb`.
        unsafe { core::mem::ManuallyDrop::drop(&mut skb) };
        return HK_RX_HANDLER_CONSUMED;
    }

    let flood = if is_multicast_mac(&dst_mac) {
        true
    } else if let Some(out_ifindex) = br.lookup_fdb(&dst_mac, now) {
        if out_ifindex == pctx.port_ifindex {
            // Hairpin: do not reflect back to ingress port.
            // SAFETY: drop `skb`.
            unsafe { core::mem::ManuallyDrop::drop(&mut skb) };
            return HK_RX_HANDLER_CONSUMED;
        }
        if let Some(out_port) = br.find_port(out_ifindex) {
            // SAFETY: transfer ownership out of ManuallyDrop to `forward_to_port`.
            let owned = unsafe { core::mem::ManuallyDrop::take(&mut skb) };
            forward_to_port(br.netns_id, in_raw, &out_port, owned, true);
            return HK_RX_HANDLER_CONSUMED;
        }
        true
    } else {
        true
    };

    if flood {
        let (targets, count) = br.snapshot_ports(pctx.port_ifindex);
        for port in targets[..count].iter().flatten() {
            // SAFETY: `raw_skb` is live.
            if let Some(cloned) = unsafe { skb_clone(raw_skb, true) } {
                forward_to_port(br.netns_id, in_raw, port, cloned, true);
            }
        }
        if br_up {
            // SAFETY: `raw_skb` and `br_raw` are live.
            let li = unsafe {
                nf_hook_run(
                    HK_NFPROTO_BRIDGE,
                    HK_NF_INET_LOCAL_IN,
                    br.netns_id,
                    br_raw,
                    core::ptr::null(),
                    raw_skb,
                )
            };
            if li == HK_NF_ACCEPT {
                // SAFETY: deliver to local bridge interface.
                unsafe { skb_set_dev(raw_skb, br_raw) };
                return HK_RX_HANDLER_ANOTHER;
            }
        }
    }

    // SAFETY: consume and free `skb`.
    unsafe { core::mem::ManuallyDrop::drop(&mut skb) };
    HK_RX_HANDLER_CONSUMED
}

/// Host transmit on bridge master device: send to FDB port or flood all ports.
///
/// # Safety
/// `ctx` is an `Arc<BridgeDev>` pointer; `raw_skb` is an owned `*mut HkSkb`.
unsafe extern "C" fn br_xmit(ctx: *mut c_void, raw_skb: *mut HkSkb) -> i32 {
    if ctx.is_null() || raw_skb.is_null() {
        return EINVAL;
    }
    // SAFETY: `ctx` is a live `Arc<BridgeDev>` until `drop_ctx`.
    let br = unsafe { &*ctx.cast::<BridgeDev>() };
    // SAFETY: caller transfers ownership of `raw_skb`.
    let mut skb = unsafe { Skb::from_raw(raw_skb) };
    if !skb.may_pull(ETH_HLEN) {
        return 0;
    }
    let data = skb.head();
    if data.len() < ETH_HLEN {
        return 0;
    }
    let mut dst_mac = [0u8; 6];
    dst_mac.copy_from_slice(&data[0..6]);

    let br_ref = br.br_dev.lock().as_ref().and_then(NetDevWeak::upgrade);
    let br_raw = br_ref
        .as_ref()
        .map_or(core::ptr::null(), |d| d.borrow().as_raw());

    // SAFETY: `skb` and `br_raw` are live.
    let lo = unsafe {
        nf_hook_run(
            HK_NFPROTO_BRIDGE,
            HK_NF_INET_LOCAL_OUT,
            br.netns_id,
            core::ptr::null(),
            br_raw,
            skb.as_raw_mut(),
        )
    };
    if lo != HK_NF_ACCEPT {
        return 0;
    }

    let now = monotonic_ns();
    if !is_multicast_mac(&dst_mac)
        && let Some(out_ifindex) = br.lookup_fdb(&dst_mac, now)
        && let Some(out_port) = br.find_port(out_ifindex)
    {
        forward_to_port(br.netns_id, core::ptr::null(), &out_port, skb, false);
        return 0;
    }

    let (targets, count) = br.snapshot_ports(0);
    for port in targets[..count].iter().flatten() {
        // SAFETY: `skb` is live.
        if let Some(cloned) = unsafe { skb_clone(skb.as_raw(), true) } {
            forward_to_port(br.netns_id, core::ptr::null(), port, cloned, false);
        }
    }
    0
}

/// # Safety
/// `dev` is a live `*const HkNetDev`.
unsafe extern "C" fn br_open(_ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
    if !dev.is_null() {
        // SAFETY: `dev` is live during `open`.
        let borrow = unsafe { NetDevBorrow::from_raw(dev) };
        borrow.carrier_on();
    }
    0
}

/// # Safety
/// `ctx` is a live `BridgeDev` pointer; `dev` is live.
unsafe extern "C" fn br_post_alloc(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
    if ctx.is_null() || dev.is_null() {
        return EINVAL;
    }
    // SAFETY: `ctx` is live.
    let br = unsafe { &*ctx.cast::<BridgeDev>() };
    // SAFETY: `dev` is live.
    let borrow = unsafe { NetDevBorrow::from_raw(dev) };
    *br.br_dev.lock() = borrow.downgrade();
    0
}

/// # Safety
/// `ctx` is an `Arc<BridgeDev>` pointer; `slave` is a live `*const HkNetDev`.
unsafe extern "C" fn br_add_slave(
    ctx: *mut c_void,
    _dev: *const HkNetDev,
    slave: *const HkNetDev,
) -> i32 {
    if ctx.is_null() || slave.is_null() {
        return EINVAL;
    }
    // SAFETY: reconstruct borrowed `Arc<BridgeDev>` without consuming refcount.
    let br_arc = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(ctx.cast::<BridgeDev>()) });
    // SAFETY: `slave` is live under RTNL.
    let slave_ifindex = unsafe { netdev_ifindex(slave) };
    // SAFETY: `slave` is live under RTNL.
    let slave_borrow = unsafe { NetDevBorrow::from_raw(slave) };
    let Some(weak) = slave_borrow.downgrade() else {
        return ENOMEM;
    };

    if br_arc
        .ports
        .lock()
        .iter()
        .flatten()
        .any(|p| p.ifindex == slave_ifindex)
    {
        return EEXIST;
    }

    let Ok(rx_box) = try_box(PortRxCtx {
        bridge: Arc::clone(&br_arc),
        port_ifindex: slave_ifindex,
    }) else {
        return ENOMEM;
    };
    let rx_ptr = Box::into_raw(rx_box);

    // SAFETY: `slave` is live and `rx_ptr` remains valid until `br_del_slave`.
    if let Err(e) = unsafe { netdev_set_rx_handler(slave, Some(br_handle_frame), rx_ptr.cast()) } {
        // SAFETY: failed to register, free `rx_ptr`.
        unsafe { drop(Box::from_raw(rx_ptr)) };
        return e;
    }

    let mut ports = br_arc.ports.lock();
    let Some(slot) = ports.iter_mut().find(|s| s.is_none()) else {
        drop(ports);
        // SAFETY: undo registration when port table is full.
        let _ = unsafe { netdev_set_rx_handler(slave, None, core::ptr::null_mut()) };
        // SAFETY: free `rx_ptr`.
        unsafe { drop(Box::from_raw(rx_ptr)) };
        return ENOMEM;
    };
    *slot = Some(PortEntry {
        ifindex: slave_ifindex,
        weak,
        rx_ctx: rx_ptr,
    });
    0
}

/// # Safety
/// `ctx` is a live `BridgeDev` pointer; `slave` is a live `*const HkNetDev`.
unsafe extern "C" fn br_del_slave(
    ctx: *mut c_void,
    _dev: *const HkNetDev,
    slave: *const HkNetDev,
) -> i32 {
    if ctx.is_null() || slave.is_null() {
        return EINVAL;
    }
    // SAFETY: `ctx` is live.
    let br = unsafe { &*ctx.cast::<BridgeDev>() };
    // SAFETY: `slave` is live under RTNL.
    let slave_ifindex = unsafe { netdev_ifindex(slave) };

    // Clear rx_handler first so no new RX callbacks enter with `rx_ctx`.
    // SAFETY: `slave` is live.
    let _ = unsafe { netdev_set_rx_handler(slave, None, core::ptr::null_mut()) };

    let removed = {
        let mut ports = br.ports.lock();
        ports
            .iter_mut()
            .find(|s| s.as_ref().is_some_and(|p| p.ifindex == slave_ifindex))
            .and_then(Option::take)
    };
    let Some(entry) = removed else {
        return ENOENT;
    };
    br.fdb.lock().remove_port(slave_ifindex);
    if !entry.rx_ctx.is_null() {
        // SAFETY: `rx_ctx` was created in `br_add_slave` and handler is cleared.
        unsafe { drop(Box::from_raw(entry.rx_ctx)) };
    }
    0
}

/// # Safety
/// `ctx` must be the `Arc<BridgeDev>` pointer created in `bridge_newlink`.
unsafe extern "C" fn br_drop_ctx(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: consumes the `Arc::into_raw` reference from `bridge_newlink`.
    let br = unsafe { Arc::from_raw(ctx.cast::<BridgeDev>()) };
    br.detach_all_ports();
}

/// RTNL `newlink` callback for kind `"bridge"`.
///
/// # Safety
/// Pointers follow `HkRtnlLinkOps::newlink` contract under RTNL.
unsafe extern "C" fn bridge_newlink(
    _ctx: *mut c_void,
    netns_id: u64,
    name: *const u8,
    name_len: usize,
    mac: *const u8,
    _has_mac: bool,
    _info_data: *const u8,
    _info_data_len: usize,
    dev_out: *mut *mut HkNetDev,
) -> i32 {
    if name.is_null() || mac.is_null() || dev_out.is_null() {
        return EINVAL;
    }
    // SAFETY: kernel passes valid UTF-8 interface name.
    let Ok(name_str) = core::str::from_utf8(unsafe { core::slice::from_raw_parts(name, name_len) })
    else {
        return EINVAL;
    };
    let mut mac_bytes = [0u8; 6];
    // SAFETY: kernel passes 6-byte MAC address.
    unsafe { core::ptr::copy_nonoverlapping(mac, mac_bytes.as_mut_ptr(), 6) };

    let Ok(br) = BridgeDev::try_new(netns_id) else {
        return ENOMEM;
    };
    let ctx_ptr = Arc::into_raw(br).cast_mut().cast::<c_void>();
    let kind = b"bridge";
    let vops = HkVirtNetDevOps {
        ops: HkNetDevOps {
            ctx: ctx_ptr,
            xmit: br_xmit,
            open: Some(br_open),
            stop: None,
            set_rx_mode: None,
            ethtool_info: None,
            post_alloc: Some(br_post_alloc),
            drop_ctx: Some(br_drop_ctx),
            mtu: 1500,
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
        add_slave: Some(br_add_slave),
        del_slave: Some(br_del_slave),
        fill_link_info: None,
    };

    // SAFETY: `vops` callbacks and `ctx_ptr` are valid until `br_drop_ctx`.
    match unsafe { netdev_alloc_rtnl(name_str, &mac_bytes, &vops) } {
        Ok(raw) => {
            // SAFETY: `dev_out` is writable.
            unsafe { dev_out.write(raw) };
            0
        }
        Err(e) => {
            // SAFETY: reclaim `ctx_ptr` on allocation failure.
            unsafe { br_drop_ctx(ctx_ptr) };
            e
        }
    }
}

struct BridgeReg;

impl Drop for BridgeReg {
    fn drop(&mut self) {
        rtnl_unregister_link_ops("bridge");
    }
}

fn bridge_init() -> ModResult<BridgeReg> {
    let ops = HkRtnlLinkOps {
        ctx: core::ptr::null_mut(),
        newlink: bridge_newlink,
        changelink: None,
        dellink: None,
    };
    // SAFETY: `bridge_newlink` stays valid until `BridgeReg::drop`.
    unsafe { rtnl_register_link_ops("bridge", &ops) }?;
    Ok(BridgeReg)
}

define_module! {
    name: "bridge",
    license: "MIT",
    description: "Loadable IEEE 802.1D Ethernet bridge module",
    alias: "rtnl-link-bridge",
    state: BridgeReg,
    init: bridge_init,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_classification() {
        assert!(is_multicast_mac(&[0xff; 6]));
        assert!(is_multicast_mac(&[0x33, 0x33, 0, 0, 0, 1]));
        assert!(!is_valid_unicast_mac(&[0; 6]));
        assert!(!is_valid_unicast_mac(&[0x01, 0, 0, 0, 0, 1]));
        assert!(is_valid_unicast_mac(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]));
    }
}
