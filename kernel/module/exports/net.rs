//! Opaque `SkBuff`, `NetDevice`, ethtool, and NAPI exports for loadable `.ko`
//! modules.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use core::ffi::c_void;

use crate::export_symbol;
use crate::mm::alloc::page_alloc::Gfp;
use crate::mm::dma::{self, DmaDirection};
use crate::net::core::csum::Summed;
use crate::net::core::dev::{
    self as netdev_core, Napi, NapiPoll, napi_complete_done, napi_disable, napi_enable,
    napi_schedule, netif_napi_add, netif_napi_del,
};
use crate::net::core::device::{LinkInfo, NetDevice, NetDeviceOps};
use crate::net::core::gso::GsoType;
use crate::net::core::skb::SkBuff;
use crate::net::ethtool::set::{EthtoolSet, SetOps};
use crate::net::ethtool::{DriverName, EthtoolChannels, EthtoolInfo, EthtoolRing};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

use super::super::drv_abi::*;
use super::{DropCtx, copy_str_out, device_arc_borrow, errno_to_err, set_err, str_from_raw};

// Opaque SkBuff, Network Device, and NAPI C-ABI

/// Allocate an `SkBuff` with `headroom` and `data_len` bytes of tailroom.
/// Returns null on OOM.
#[unsafe(no_mangle)]
pub extern "C" fn hk_skb_alloc(headroom: usize, data_len: usize, gfp_atomic: bool) -> *mut HkSkb {
    let gfp = if gfp_atomic { Gfp::ATOMIC } else { Gfp::KERNEL };
    match SkBuff::alloc(headroom, data_len, gfp) {
        Some(skb) => Box::into_raw(skb).cast::<HkSkb>(),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_skb_alloc);

/// Append `len` bytes to `skb` and return a writable pointer to the appended region,
/// or null if `skb` lacks sufficient tailroom.
///
/// # Safety
/// `skb` must be an exclusively owned `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_put(skb: *mut HkSkb, len: usize) -> *mut u8 {
    if skb.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let s = unsafe { &mut *skb.cast::<SkBuff>() };
    match s.put(len) {
        Some(slice) => slice.as_mut_ptr(),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_skb_put);

/// Return a pointer to the packet bytes of `skb`.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_data(skb: *const HkSkb) -> *const u8 {
    if skb.is_null() {
        return core::ptr::null();
    }
    // SAFETY: caller contract.
    unsafe { &*skb.cast::<SkBuff>() }.data().as_ptr()
}
export_symbol!(hk_skb_data);

/// Return a pointer to the linear head bytes of `skb` (`HkSkbTx::headlen`
/// bytes); safe on paged skbs where [`hk_skb_data`] would panic.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_head(skb: *const HkSkb) -> *const u8 {
    if skb.is_null() {
        return core::ptr::null();
    }
    // SAFETY: caller contract.
    unsafe { &*skb.cast::<SkBuff>() }.head().as_ptr()
}
export_symbol!(hk_skb_head);

/// Return the packet length in bytes of `skb`.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_len(skb: *const HkSkb) -> usize {
    if skb.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*skb.cast::<SkBuff>() }.len()
}
export_symbol!(hk_skb_len);

/// Describe `skb`, handed to a driver's `xmit`, in `*out`.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`, `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_tx_info(skb: *const HkSkb, out: *mut HkSkbTx) {
    // SAFETY: caller contract.
    let s = unsafe { &*skb.cast::<SkBuff>() };
    // SAFETY: caller contract.
    unsafe { out.write(skb_tx_info(s)) };
}
export_symbol!(hk_skb_tx_info);

fn skb_tx_info(s: &SkBuff) -> HkSkbTx {
    let mut t = HkSkbTx {
        len: s.len() as u32,
        headlen: s.headlen() as u32,
        nh_off: crate::net::ethernet::ETH_HLEN as u16,
        ..HkSkbTx::default()
    };
    if let Summed::Partial(off) = s.ip_summed
        && let Some(at) = s.csum_start()
    {
        (t.csum, t.csum_start, t.csum_offset) = (true, at as u16, off);
    }
    if s.gso.is_gso() {
        t.gso_type = match s.gso.ty {
            GsoType::Tcp4 => HK_GSO_TCP4,
            GsoType::UdpL4 => HK_GSO_UDP_L4,
            GsoType::None => HK_GSO_NONE,
        };
        (t.gso_size, t.gso_segs, t.gso_ecn) = (s.gso.size, s.gso.segs, s.gso.ecn);
    }
    t
}

/// The bytes of `skb`'s head, for writing: a head that a clone shares is
/// copied first (Linux skb_cow_head). Null without memory.
///
/// # Safety
/// `skb` must be an exclusively owned `*mut HkSkb`; the pointer is good
/// for `HkSkbTx::headlen` bytes until `skb` is used otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_head_mut(skb: *mut HkSkb) -> *mut u8 {
    // SAFETY: caller contract.
    let s = unsafe { &mut *skb.cast::<SkBuff>() };
    s.head_mut()
        .map_or(core::ptr::null_mut(), |h| h.as_mut_ptr())
}
export_symbol!(hk_skb_head_mut);

/// Have the first `len` bytes of `skb` in its linear part (Linux
/// pskb_may_pull); false if it is shorter or without memory.
///
/// # Safety
/// `skb` must be an exclusively owned `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_may_pull(skb: *mut HkSkb, len: usize) -> bool {
    // SAFETY: caller contract.
    unsafe { &mut *skb.cast::<SkBuff>() }.may_pull(len)
}
export_symbol!(hk_skb_may_pull);

/// Make `skb` at least `len` bytes long, zeroes added (Linux
/// skb_put_padto, its frame being short enough to have no fragments);
/// false without memory.
///
/// # Safety
/// `skb` must be an exclusively owned `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_pad_to(skb: *mut HkSkb, len: usize) -> bool {
    // SAFETY: caller contract.
    let s = unsafe { &mut *skb.cast::<SkBuff>() };
    let n = len.saturating_sub(s.len());
    n == 0 || s.pad(n)
}
export_symbol!(hk_skb_pad_to);

/// Map all of `skb` for a device that addresses `dma_mask` to read: its
/// head, if it holds anything, and each fragment, in order, in
/// `out[..max]` (Linux dma_map_single of skb->data, skb_frag_dma_map).
/// Returns how many, or 0 with nothing mapped if one did not fit or could
/// not be mapped.
///
/// # Safety
/// `skb` must be an owned `*const HkSkb` that is neither changed nor
/// freed until `hk_skb_dma_unmap`; `out` holds `max` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_dma_map(
    skb: *const HkSkb,
    dma_mask: u64,
    out: *mut HkDmaSeg,
    max: usize,
) -> usize {
    // SAFETY: caller contract.
    let s = unsafe { &*skb.cast::<SkBuff>() };
    let mut n = 0;
    for p in s.view().pieces().filter(|p| !p.is_empty()) {
        // SAFETY: the piece belongs to `skb`, whose bytes the caller
        // leaves alone while they are mapped
        let a = unsafe {
            dma::dma_map_single_raw(dma_mask, p.as_ptr(), p.len(), DmaDirection::ToDevice)
        };
        let (Some(addr), true) = (a, n < max) else {
            if let Some(a) = a {
                // SAFETY: the mapping just made, which no device was given
                unsafe { dma::dma_unmap_single_raw(a, p.len(), DmaDirection::ToDevice) };
            }
            // SAFETY: the first `n` entries were written below
            unsafe { hk_skb_dma_unmap(out, n) };
            return 0;
        };
        let seg = HkDmaSeg {
            addr,
            len: p.len() as u32,
            _pad: 0,
        };
        // SAFETY: n < max
        unsafe { out.add(n).write(seg) };
        n += 1;
    }
    n
}
export_symbol!(hk_skb_dma_map);

/// Undo `hk_skb_dma_map`.
///
/// # Safety
/// `segs[..n]` must be what one `hk_skb_dma_map` wrote, the device done
/// with it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_dma_unmap(segs: *const HkDmaSeg, n: usize) {
    for i in 0..n {
        // SAFETY: caller contract.
        let s = unsafe { segs.add(i).read() };
        // SAFETY: a mapping `hk_skb_dma_map` made, the device done with
        // it (caller contract)
        unsafe { dma::dma_unmap_single_raw(s.addr, s.len as usize, DmaDirection::ToDevice) };
    }
}
export_symbol!(hk_skb_dma_unmap);

/// Free an owned `SkBuff`.
///
/// # Safety
/// `skb` must be null or an owned `*mut HkSkb` (from `hk_skb_alloc` or `xmit`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_free(skb: *mut HkSkb) {
    if !skb.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(skb.cast::<SkBuff>()) });
    }
}
export_symbol!(hk_skb_free);

/// Deliver an owned received `SkBuff` to the network stack (`netif_receive_skb`),
/// attaching `dev` as `skb.dev`.
///
/// # Safety
/// `dev` must be null or a live `*const HkNetDev` the kernel handed out
/// (every one is made from an `Arc<NetDevice>`); `skb` must be an owned
/// `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netif_receive_skb(dev: *const HkNetDev, skb: *mut HkSkb) {
    if skb.is_null() {
        return;
    }
    // SAFETY: caller transfers ownership of `skb`.
    let mut s = unsafe { Box::from_raw(skb.cast::<SkBuff>()) };
    if !dev.is_null() {
        // SAFETY: caller contract: the handle came from an
        // `Arc<NetDevice>` that is still held; borrow and clone.
        let d = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(dev.cast::<NetDevice>()) });
        s.dev = Some(Arc::clone(&d));
    }
    netdev_core::netif_receive_skb(s);
}
export_symbol!(hk_netif_receive_skb);

struct ModNetDevOps {
    ops: HkNetDevOps,
}

// SAFETY: module warrants netdev ops context is Send + Sync.
unsafe impl Send for ModNetDevOps {}
// SAFETY: same as Send.
unsafe impl Sync for ModNetDevOps {}

impl Drop for ModNetDevOps {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

impl NetDeviceOps for ModNetDevOps {
    fn xmit(&self, mut skb: Box<SkBuff>) -> Result<(), KernelError> {
        // The driver keeps it until the device has sent it; unregister
        // waits for every reference to the device before that is stopped
        // (Linux skb->dev counts none)
        skb.dev = None;
        let raw = Box::into_raw(skb).cast::<HkSkb>();
        // SAFETY: transfers ownership of `raw` to module `xmit`, which frees it via `hk_skb_free`.
        let rc = unsafe { (self.ops.xmit)(self.ops.ctx, raw) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn features(&self) -> u64 {
        use crate::net::core::features as f;
        const MAP: [(u64, u64); 6] = [
            (HK_NETIF_F_SG, f::SG),
            (HK_NETIF_F_HW_CSUM, f::HW_CSUM),
            (HK_NETIF_F_RXCSUM, f::RXCSUM),
            (HK_NETIF_F_TSO, f::TSO),
            (HK_NETIF_F_TSO_ECN, f::TSO_ECN),
            (HK_NETIF_F_GSO_UDP_L4, f::GSO_UDP_L4),
        ];
        MAP.iter()
            .filter(|(a, _)| self.ops.features & a != 0)
            .fold(0, |v, (_, b)| v | b)
    }

    fn fixed_features(&self) -> u64 {
        // No driver can be told to leave received checksums alone
        // (Linux ndo_set_features)
        crate::net::core::features::RXCSUM
    }

    fn mtu(&self) -> u32 {
        if self.ops.mtu != 0 {
            self.ops.mtu
        } else {
            1500
        }
    }

    fn max_mtu(&self) -> u32 {
        if self.ops.max_mtu != 0 {
            self.ops.max_mtu
        } else {
            self.mtu()
        }
    }

    fn open(&self, dev: &Arc<NetDevice>) -> Result<(), KernelError> {
        let Some(f) = self.ops.open else {
            return Ok(());
        };
        // SAFETY: `dev` is live for the duration of `open`.
        let rc = unsafe { f(self.ops.ctx, Arc::as_ptr(dev).cast::<HkNetDev>()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn stop(&self, dev: &Arc<NetDevice>) -> Result<(), KernelError> {
        let Some(f) = self.ops.stop else {
            return Ok(());
        };
        // SAFETY: `dev` is live for the duration of `stop`.
        let rc = unsafe { f(self.ops.ctx, Arc::as_ptr(dev).cast::<HkNetDev>()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn set_rx_mode(&self, mode: &crate::net::core::dev_addr::RxMode<'_>) {
        let Some(f) = self.ops.set_rx_mode else {
            return;
        };
        let raw = HkRxMode {
            uc: mode.uc.as_ptr(),
            uc_count: mode.uc.len(),
            mc: mode.mc.as_ptr(),
            mc_count: mode.mc.len(),
            promisc: mode.promisc,
            allmulti: mode.allmulti,
        };
        // SAFETY: module callback contract; `raw` and the lists in it are
        // live for the call.
        unsafe { f(self.ops.ctx, &raw const raw) };
    }

    fn unicast_filter(&self) -> bool {
        self.ops.unicast_filter
    }

    fn ethtool_info(&self) -> EthtoolInfo {
        let Some(f) = self.ops.ethtool_info else {
            return EthtoolInfo::default();
        };
        let mut raw = HkEthtoolInfo {
            driver: [0; HK_ETH_GSTRING_LEN],
            driver_len: 0,
            has_driver: false,
            has_link_settings: false,
            duplex: crate::net::ethtool::DUPLEX_UNKNOWN,
            port: crate::net::ethtool::PORT_OTHER,
            autoneg: crate::net::ethtool::AUTONEG_DISABLE,
            has_ring: false,
            has_channels: false,
            speed: crate::net::ethtool::SPEED_UNKNOWN,
            supported: 0,
            advertising: 0,
            ring: HkEthtoolRing::default(),
            channels: HkEthtoolChannels::default(),
            has_msglevel: false,
            msglevel: 0,
        };
        // SAFETY: `raw` is a valid writable `HkEthtoolInfo`.
        unsafe { f(self.ops.ctx, &raw mut raw) };
        let driver = if raw.has_driver {
            let n = usize::from(raw.driver_len).min(HK_ETH_GSTRING_LEN);
            core::str::from_utf8(&raw.driver[..n])
                .ok()
                .map(DriverName::new)
        } else {
            None
        };
        EthtoolInfo {
            has_stats: driver.is_some(),
            driver,
            has_link: true,
            msglevel: raw.has_msglevel.then_some(raw.msglevel),
            has_link_settings: raw.has_link_settings,
            speed: raw.speed,
            duplex: raw.duplex,
            port: raw.port,
            autoneg: raw.autoneg,
            supported: raw.supported,
            advertising: raw.advertising,
            ring: raw.has_ring.then_some(EthtoolRing {
                rx_max_pending: raw.ring.rx_max_pending,
                tx_max_pending: raw.ring.tx_max_pending,
                rx_pending: raw.ring.rx_pending,
                tx_pending: raw.ring.tx_pending,
            }),
            channels: raw.has_channels.then_some(EthtoolChannels {
                max_rx: raw.channels.max_rx,
                max_tx: raw.channels.max_tx,
                max_other: raw.channels.max_other,
                max_combined: raw.channels.max_combined,
                rx_count: raw.channels.rx_count,
                tx_count: raw.channels.tx_count,
                other_count: raw.channels.other_count,
                combined_count: raw.channels.combined_count,
            }),
            set: SetOps {
                link: self.ops.set_link.is_some(),
                ring: self.ops.set_ring.is_some(),
                channels: self.ops.set_channels.is_some(),
            },
        }
    }

    fn ethtool_set(&self, set: &EthtoolSet) -> Result<(), KernelError> {
        let ctx = self.ops.ctx;
        // SAFETY: module callback contract, under RTNL.
        let r = unsafe {
            match *set {
                EthtoolSet::Link { speed, duplex } => {
                    self.ops.set_link.map(|f| f(ctx, speed, duplex))
                }
                EthtoolSet::Ring(r) => self
                    .ops
                    .set_ring
                    .map(|f| f(ctx, r.rx_pending, r.tx_pending)),
                // Drivers have pairs only (Linux virtnet_set_channels)
                EthtoolSet::Channels(c) if c.rx_count | c.tx_count | c.other_count != 0 => {
                    return Err(KernelError::InvalidArgument);
                }
                EthtoolSet::Channels(c) => self.ops.set_channels.map(|f| f(ctx, c.combined_count)),
            }
        };
        match r.ok_or(KernelError::OperationNotSupported)? {
            0 => Ok(()),
            e => Err(errno_to_err(e)),
        }
    }
}

/// Allocate and register an Ethernet `NetDevice` in `init_net_ns`.
///
/// If `ops.post_alloc` is set, it is invoked with the allocated `*const HkNetDev`
/// after `parent` is attached and before `register_netdev` publishes the interface,
/// allowing the driver to capture a `HkNetDevWeak` before `open()`/`xmit()` can run.
///
/// `mac_random`: the address is made up, not the hardware's (Linux
/// NET_ADDR_RANDOM).
///
/// On failure, `ops.drop_ctx(ops.ctx)` is invoked before returning null.
///
/// # Safety
/// `template[..template_len]`, `mac` (6 bytes), and `ops` must be valid; `parent` may be null.
/// `err_out` must be null or valid for a write of an `i32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_register(
    template: *const u8,
    template_len: usize,
    mac: *const u8,
    mac_random: bool,
    parent: *const HkDevice,
    init_carrier_off: bool,
    ops: *const HkNetDevOps,
    err_out: *mut i32,
) -> *mut HkNetDev {
    if ops.is_null() {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    if mac.is_null() {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let tmpl = match unsafe { str_from_raw(template, template_len) } {
        Ok(s) => s,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    let mut mac_arr = [0u8; 6];
    // SAFETY: caller contract (`mac` points to 6 readable bytes).
    unsafe { core::ptr::copy_nonoverlapping(mac, mac_arr.as_mut_ptr(), 6) };
    ctx_guard.disarm();
    let mod_ops = match try_arc(ModNetDevOps { ops: ops_val }) {
        Ok(a) => a,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    let (rtnl, dev) =
        match crate::net::core::dev::alloc_netdev(tmpl, mac_arr, LinkInfo::ETHER, mod_ops) {
            Ok(pair) => pair,
            Err(e) => {
                // SAFETY: `err_out` is null or writable (the caller's contract)
                unsafe { set_err(err_out, e) };
                return core::ptr::null_mut();
            }
        };
    if mac_random {
        dev.store_mac(&mac_arr, crate::net::core::device::addr_assign::RANDOM);
    }
    if !parent.is_null() {
        // SAFETY: caller contract.
        let p = unsafe { device_arc_borrow(parent) };
        dev.parent.call_once(|| Arc::clone(&p));
    }
    if init_carrier_off {
        dev.init_carrier_off();
    }
    if let Some(post) = ops_val.post_alloc {
        // SAFETY: `dev` is a live `Arc<NetDevice>` for the duration of `post_alloc`.
        let rc = unsafe { post(ops_val.ctx, Arc::as_ptr(&dev).cast::<HkNetDev>()) };
        if rc != 0 {
            // Release RTNL before `dev` drops so `ops.drop_ctx` never runs
            // while holding global RTNL.
            drop(rtnl);
            drop(dev);
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, errno_to_err(rc)) };
            return core::ptr::null_mut();
        }
    }
    if let Err(e) = NetDevice::init_restart(&dev) {
        drop(rtnl);
        drop(dev);
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, e) };
        return core::ptr::null_mut();
    }
    let out = Arc::clone(&dev);
    crate::net::core::dev::register_netdev(rtnl, dev);
    Arc::into_raw(out).cast_mut().cast::<HkNetDev>()
}
export_symbol!(hk_netdev_register);

/// Unregister `dev` (`unregister_netdev`, synchronously waiting for all other
/// references to drain) and release the caller's `Arc<NetDevice>`.
///
/// # Safety
/// `dev` must be null or an owned pointer returned by `hk_netdev_register`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_unregister(dev: *mut HkNetDev) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller transfers ownership of the registration's `Arc<NetDevice>`.
    let d = unsafe { Arc::from_raw(dev.cast::<NetDevice>()) };
    crate::net::core::dev::unregister_netdev(&d);
    drop(d);
}
export_symbol!(hk_netdev_unregister);

/// Create a weak reference (`Box<Weak<NetDevice>>`) from a borrowed `*const HkNetDev`.
///
/// # Safety
/// `dev` must be a live `*const HkNetDev` owned by an `Arc<NetDevice>`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_downgrade(dev: *const HkNetDev) -> *mut HkNetDevWeak {
    if dev.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `dev` is a live `Arc<NetDevice>`.
    let d = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(dev.cast::<NetDevice>()) });
    match try_box(Arc::downgrade(&d)) {
        Ok(b) => Box::into_raw(b).cast::<HkNetDevWeak>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_netdev_downgrade);

/// Upgrade a `HkNetDevWeak` to a strong `*mut HkNetDev` (must be released with
/// `hk_netdev_put`). Returns null if the device has been unregistered.
///
/// # Safety
/// `weak` must be null or a valid pointer from `hk_netdev_downgrade`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_weak_upgrade(weak: *const HkNetDevWeak) -> *mut HkNetDev {
    if weak.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    match unsafe { &*weak.cast::<Weak<NetDevice>>() }.upgrade() {
        Some(a) => Arc::into_raw(a).cast_mut().cast::<HkNetDev>(),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_netdev_weak_upgrade);

/// Drop a strong `*mut HkNetDev` obtained from `hk_netdev_weak_upgrade`.
///
/// # Safety
/// `dev` must be null or an owned pointer returned by `hk_netdev_weak_upgrade`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_put(dev: *mut HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Arc::from_raw(dev.cast::<NetDevice>()) });
    }
}
export_symbol!(hk_netdev_put);

/// Free a `HkNetDevWeak` returned by `hk_netdev_downgrade`.
///
/// # Safety
/// `weak` must be null or an owned pointer from `hk_netdev_downgrade`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_weak_free(weak: *mut HkNetDevWeak) {
    if !weak.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(weak.cast::<Weak<NetDevice>>()) });
    }
}
export_symbol!(hk_netdev_weak_free);

/// Copy the interface name of `dev` into `(buf, cap)`, returning its full length.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`; `buf` must be writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_name(dev: *const HkNetDev, buf: *mut u8, cap: usize) -> usize {
    if dev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let name = unsafe { &*dev.cast::<NetDevice>() }.name();
    // SAFETY: caller contract.
    unsafe { copy_str_out(&name, buf, cap) }
}
export_symbol!(hk_netdev_name);

/// Return `dev.carrier_ok()`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_carrier_ok(dev: *const HkNetDev) -> bool {
    if dev.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    unsafe { &*dev.cast::<NetDevice>() }.carrier_ok()
}
export_symbol!(hk_netdev_carrier_ok);

/// Signal carrier on (`netif_carrier_on`).
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_carrier_on(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.netif_carrier_on();
    }
}
export_symbol!(hk_netdev_carrier_on);

/// Signal carrier off (`netif_carrier_off`).
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_carrier_off(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.netif_carrier_off();
    }
}
export_symbol!(hk_netdev_carrier_off);

/// Return `dev.netif_running()`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_running(dev: *const HkNetDev) -> bool {
    if dev.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    unsafe { &*dev.cast::<NetDevice>() }.netif_running()
}
export_symbol!(hk_netdev_running);

/// Have `dev` stopped and opened again under RTNL, if it is still up by
/// then: the driver's `stop`, `open` and `set_rx_mode` run from a work
/// item. For a driver whose device lost its link with frames in its ring
/// (Linux e1000_reset_task). May not be called from an interrupt.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_restart(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.schedule_restart();
    }
}
export_symbol!(hk_netdev_restart);

/// Account a received packet of `len` bytes on `dev.stats`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_rx_packet(dev: *const HkNetDev, len: usize) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.stats.rx_packet(len);
    }
}
export_symbol!(hk_netdev_rx_packet);

/// Account `packets` sent packets with `bytes` in all on `dev.stats`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_tx_sent(dev: *const HkNetDev, packets: u64, bytes: u64) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }
            .stats
            .tx_sent(packets, bytes);
    }
}
export_symbol!(hk_netdev_tx_sent);

/// Increment `dev.stats.multicast`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_inc_multicast(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.stats.inc_multicast();
    }
}
export_symbol!(hk_netdev_inc_multicast);

/// Increment `dev.stats.rx_errors`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_inc_rx_errors(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.stats.inc_rx_errors();
    }
}
export_symbol!(hk_netdev_inc_rx_errors);

/// Increment `dev.stats.rx_dropped`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_inc_rx_dropped(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.stats.inc_rx_dropped();
    }
}
export_symbol!(hk_netdev_inc_rx_dropped);

struct ModNapiPoller {
    poll_fn: unsafe extern "C" fn(*mut c_void, usize) -> usize,
    ctx: DropCtx,
}

impl NapiPoll for ModNapiPoller {
    fn poll(&self, _napi: &Napi, budget: usize) -> usize {
        // SAFETY: module poll callback contract (softnet thread context).
        unsafe { (self.poll_fn)(self.ctx.as_ptr(), budget) }
    }
}

struct ModNapiHandle {
    napi: Arc<Napi>,
    _poller: Arc<dyn NapiPoll>,
}

/// Create a NAPI polling context attached to `poll_fn(ctx, budget)`.
///
/// On failure, `drop_ctx(ctx)` is invoked before returning null.
///
/// # Safety
/// `poll_fn` must be sound while the NAPI handle is enabled.
/// `err_out` must be null or valid for a write of an `i32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_create(
    weight: usize,
    poll_fn: unsafe extern "C" fn(*mut c_void, usize) -> usize,
    ctx: *mut c_void,
    drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
    err_out: *mut i32,
) -> *mut HkNapi {
    let mut ctx_guard = DropCtx {
        ptr: ctx,
        drop_fn: drop_ctx,
    };
    ctx_guard.disarm();
    let poller: Arc<dyn NapiPoll> = match try_arc(ModNapiPoller {
        poll_fn,
        ctx: DropCtx {
            ptr: ctx,
            drop_fn: drop_ctx,
        },
    }) {
        Ok(a) => a,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    let napi = Napi::new(weight);
    let weak = Arc::downgrade(&poller);
    netif_napi_add(&napi, weak);
    match try_box(ModNapiHandle {
        napi,
        _poller: poller,
    }) {
        Ok(b) => Box::into_raw(b).cast::<HkNapi>(),
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_napi_create);

/// Enable `napi` (`napi_enable`).
///
/// # Safety
/// `napi` must be a valid pointer returned by `hk_napi_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_enable(napi: *const HkNapi) {
    if !napi.is_null() {
        // SAFETY: caller contract.
        let h = unsafe { &*napi.cast::<ModNapiHandle>() };
        napi_enable(&h.napi);
    }
}
export_symbol!(hk_napi_enable);

/// Disable `napi` (`napi_disable`; sleeps until any running poll completes).
///
/// # Safety
/// `napi` must be a valid pointer returned by `hk_napi_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_disable(napi: *const HkNapi) {
    if !napi.is_null() {
        // SAFETY: caller contract.
        let h = unsafe { &*napi.cast::<ModNapiHandle>() };
        napi_disable(&h.napi);
    }
}
export_symbol!(hk_napi_disable);

/// Schedule `napi` for polling on this CPU's softnet thread (IRQ-safe).
///
/// # Safety
/// `napi` must be a valid pointer returned by `hk_napi_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_schedule(napi: *const HkNapi) {
    if !napi.is_null() {
        // SAFETY: caller contract.
        let h = unsafe { &*napi.cast::<ModNapiHandle>() };
        napi_schedule(&h.napi);
    }
}
export_symbol!(hk_napi_schedule);

/// Complete a NAPI poll from inside `poll_fn` (`napi_complete_done`).
///
/// # Safety
/// `napi` must be a valid pointer returned by `hk_napi_create`, called while
/// `poll_fn` is executing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_complete_done(napi: *const HkNapi, work_done: usize) -> bool {
    if napi.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*napi.cast::<ModNapiHandle>() };
    napi_complete_done(&h.napi, work_done)
}
export_symbol!(hk_napi_complete_done);

/// Return the number of polls executed on `napi`.
///
/// # Safety
/// `napi` must be a valid pointer returned by `hk_napi_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_polls(napi: *const HkNapi) -> u64 {
    if napi.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*napi.cast::<ModNapiHandle>() }.napi.polls()
}
export_symbol!(hk_napi_polls);

/// Destroy a disabled NAPI handle (`netif_napi_del` + drop poller/ctx).
///
/// # Safety
/// `napi` must be null or an owned pointer from `hk_napi_create` that has been
/// disabled via `hk_napi_disable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_destroy(napi: *mut HkNapi) {
    if !napi.is_null() {
        // SAFETY: caller contract.
        let h = unsafe { Box::from_raw(napi.cast::<ModNapiHandle>()) };
        netif_napi_del(&h.napi);
        drop(h);
    }
}
export_symbol!(hk_napi_destroy);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::alloc::page_alloc::Gfp;
    use crate::mm::alloc::page_frag::PageFrag;

    #[test]
    fn skb_head_handles_paged_skbs_without_panicking() {
        let mut skb = SkBuff::alloc(0, 16, Gfp::KERNEL).expect("alloc skb");
        skb.put(4)
            .expect("put header")
            .copy_from_slice(&[0x45, 0x00, 0x00, 0x28]);
        let mut pf = PageFrag::new();
        assert!(skb.append_frags(&mut pf, b"paged-tcp-payload"));
        assert!(skb.len() > skb.headlen());

        let raw = core::ptr::from_ref(skb.as_ref()).cast::<HkSkb>();
        // SAFETY: `raw` points to the live `skb` above.
        let head_ptr = unsafe { hk_skb_head(raw) };
        let mut tx = HkSkbTx::default();
        // SAFETY: `raw` is live and `tx` is writable.
        unsafe { hk_skb_tx_info(raw, &raw mut tx) };
        assert_eq!(tx.headlen, 4);
        assert!(!head_ptr.is_null());
        // SAFETY: `head_ptr` points to `tx.headlen` initialized bytes.
        let head = unsafe { core::slice::from_raw_parts(head_ptr, tx.headlen as usize) };
        assert_eq!(head, &[0x45, 0x00, 0x00, 0x28]);
    }
}
