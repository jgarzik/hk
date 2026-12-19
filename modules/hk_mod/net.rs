//! Safe network device, NAPI, ethtool, and opaque `Skb` wrappers for `.ko` modules.

use alloc::boxed::Box;
use alloc::string::String;
use core::ffi::c_void;

use crate::dev::DeviceRef;
use crate::drv_abi::{
    HK_ETH_GSTRING_LEN, HK_NAPI_POLL_WEIGHT, HK_NET_SKB_PAD, HkEthtoolChannels, HkEthtoolInfo,
    HkEthtoolRing, HkNapi, HkNetDev, HkNetDevOps, HkNetDevWeak, HkSkb, hk_napi_complete_done,
    hk_napi_create, hk_napi_destroy, hk_napi_disable, hk_napi_enable, hk_napi_polls,
    hk_napi_schedule, hk_netdev_carrier_off, hk_netdev_carrier_ok, hk_netdev_carrier_on,
    hk_netdev_downgrade, hk_netdev_inc_multicast, hk_netdev_inc_rx_dropped,
    hk_netdev_inc_rx_errors, hk_netdev_name, hk_netdev_put, hk_netdev_register, hk_netdev_running,
    hk_netdev_rx_packet, hk_netdev_unregister, hk_netdev_weak_free, hk_netdev_weak_upgrade,
    hk_netif_receive_skb, hk_skb_alloc, hk_skb_data, hk_skb_free, hk_skb_len, hk_skb_put,
};
use crate::err::{ENOMEM, ModResult};
use crate::try_box;

pub const NAPI_POLL_WEIGHT: usize = HK_NAPI_POLL_WEIGHT;
pub const NET_SKB_PAD: usize = HK_NET_SKB_PAD;

/// Ethtool constants matching `kernel/net/ethtool/mod.rs`.
pub mod ethtool {
    use super::{HK_ETH_GSTRING_LEN, HkEthtoolChannels, HkEthtoolInfo, HkEthtoolRing};

    pub const SPEED_UNKNOWN: u32 = u32::MAX;
    pub const DUPLEX_HALF: u8 = 0x00;
    pub const DUPLEX_FULL: u8 = 0x01;
    pub const DUPLEX_UNKNOWN: u8 = 0xff;
    pub const PORT_TP: u8 = 0x00;
    pub const PORT_OTHER: u8 = 0xff;
    pub const AUTONEG_DISABLE: u8 = 0x00;
    pub const AUTONEG_ENABLE: u8 = 0x01;

    /// NETIF_MSG_DRV | NETIF_MSG_PROBE | NETIF_MSG_LINK: the messages
    /// Intel's drivers print unless told otherwise
    pub const MSG_DRV_PROBE_LINK: u32 = 7;

    pub mod link_mode {
        pub const BIT_10BASE_T_HALF: u32 = 1 << 0;
        pub const BIT_10BASE_T_FULL: u32 = 1 << 1;
        pub const BIT_100BASE_T_HALF: u32 = 1 << 2;
        pub const BIT_100BASE_T_FULL: u32 = 1 << 3;
        pub const BIT_1000BASE_T_HALF: u32 = 1 << 4;
        pub const BIT_1000BASE_T_FULL: u32 = 1 << 5;
        pub const BIT_AUTONEG: u32 = 1 << 6;
        pub const BIT_TP: u32 = 1 << 7;
    }

    pub fn info_default(driver: &str) -> HkEthtoolInfo {
        let mut buf = [0u8; HK_ETH_GSTRING_LEN];
        let n = driver.len().min(HK_ETH_GSTRING_LEN);
        buf[..n].copy_from_slice(&driver.as_bytes()[..n]);
        HkEthtoolInfo {
            driver: buf,
            driver_len: n as u8,
            has_driver: !driver.is_empty(),
            has_link_settings: false,
            duplex: DUPLEX_UNKNOWN,
            port: PORT_OTHER,
            autoneg: AUTONEG_DISABLE,
            has_ring: false,
            has_channels: false,
            speed: SPEED_UNKNOWN,
            supported: 0,
            advertising: 0,
            ring: HkEthtoolRing::default(),
            channels: HkEthtoolChannels::default(),
            has_msglevel: false,
            msglevel: 0,
        }
    }
}

/// Owned opaque kernel `SkBuff`; freed via `hk_skb_free` on `Drop` unless
/// consumed by [`NetDevRef::receive_skb`].
pub struct Skb {
    raw: *mut HkSkb,
}

// SAFETY: `HkSkb` owns an exclusively held `Box<SkBuff>`.
unsafe impl Send for Skb {}

impl Skb {
    /// Wrap a raw `*mut HkSkb` handed to `HkNetDevOps::xmit`.
    ///
    /// # Safety
    /// Caller transfers ownership of `raw` from the kernel.
    pub const unsafe fn from_raw(raw: *mut HkSkb) -> Self {
        Self { raw }
    }

    /// Allocate a kernel `SkBuff` with `headroom` and `data_len` bytes of tailroom.
    pub fn alloc(headroom: usize, data_len: usize, gfp_atomic: bool) -> Option<Self> {
        // SAFETY: pure kernel allocator call.
        let raw = unsafe { hk_skb_alloc(headroom, data_len, gfp_atomic) };
        (!raw.is_null()).then_some(Self { raw })
    }

    /// Append `src` to the packet payload.
    pub fn put_slice(&mut self, src: &[u8]) -> bool {
        let Some(dst) = self.put_mut(src.len()) else {
            return false;
        };
        dst.copy_from_slice(src);
        true
    }

    /// Append `len` bytes to the packet payload and return the writable slice.
    pub fn put_mut(&mut self, len: usize) -> Option<&mut [u8]> {
        if len == 0 {
            return Some(&mut []);
        }
        // SAFETY: `self.raw` is exclusively owned.
        let dst = unsafe { hk_skb_put(self.raw, len) };
        if dst.is_null() {
            return None;
        }
        // SAFETY: `hk_skb_put` returned `len` initialized writable bytes.
        Some(unsafe { core::slice::from_raw_parts_mut(dst, len) })
    }

    /// Read the linear packet payload.
    pub fn data(&self) -> &[u8] {
        // SAFETY: `self.raw` is live.
        let len = unsafe { hk_skb_len(self.raw) };
        if len == 0 {
            return &[];
        }
        // SAFETY: `hk_skb_data` points to `len` readable bytes while `&self` is borrowed.
        let ptr = unsafe { hk_skb_data(self.raw) };
        if ptr.is_null() {
            return &[];
        }
        // SAFETY: valid slice of `len` bytes.
        unsafe { core::slice::from_raw_parts(ptr, len) }
    }

    pub fn len(&self) -> usize {
        // SAFETY: `self.raw` is live.
        unsafe { hk_skb_len(self.raw) }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn into_raw(self) -> *mut HkSkb {
        let raw = self.raw;
        core::mem::forget(self);
        raw
    }
}

impl Drop for Skb {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` is owned.
            unsafe { hk_skb_free(self.raw) };
        }
    }
}

/// Borrowed view of a `*const HkNetDev` (e.g. inside `open`/`stop`/`post_alloc`).
#[derive(Clone, Copy)]
pub struct NetDevBorrow {
    raw: *const HkNetDev,
}

impl NetDevBorrow {
    /// Wrap a borrowed `*const HkNetDev`.
    ///
    /// # Safety
    /// `raw` must remain alive while this `NetDevBorrow` is used.
    pub const unsafe fn from_raw(raw: *const HkNetDev) -> Self {
        Self { raw }
    }

    pub fn downgrade(&self) -> Option<NetDevWeak> {
        // SAFETY: `self.raw` is a live `Arc<NetDevice>`.
        let raw = unsafe { hk_netdev_downgrade(self.raw) };
        (!raw.is_null()).then_some(NetDevWeak { raw })
    }

    pub fn carrier_ok(&self) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_carrier_ok(self.raw) }
    }

    pub fn carrier_on(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_carrier_on(self.raw) };
    }

    pub fn carrier_off(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_carrier_off(self.raw) };
    }

    pub fn is_running(&self) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_running(self.raw) }
    }

    pub fn name(&self) -> String {
        let mut buf = [0u8; 32];
        // SAFETY: `self.raw` is live; `buf` is writable.
        let len = unsafe { hk_netdev_name(self.raw, buf.as_mut_ptr(), buf.len()) };
        let n = len.min(buf.len());
        String::from(core::str::from_utf8(&buf[..n]).unwrap_or(""))
    }
}

/// Owned strong reference to a `NetDevice` obtained via [`NetDevWeak::upgrade`].
/// Must NOT be held across `NetDevRegistration::unregister`!
pub struct NetDevRef {
    raw: *mut HkNetDev,
}

// SAFETY: `HkNetDev` wraps an `Arc<NetDevice>`.
unsafe impl Send for NetDevRef {}
// SAFETY: same as Send.
unsafe impl Sync for NetDevRef {}

impl NetDevRef {
    pub fn name(&self) -> String {
        // SAFETY: `self.raw` is live.
        unsafe { NetDevBorrow::from_raw(self.raw) }.name()
    }

    pub fn carrier_ok(&self) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_carrier_ok(self.raw) }
    }

    pub fn carrier_on(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_carrier_on(self.raw) };
    }

    pub fn carrier_off(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_carrier_off(self.raw) };
    }

    pub fn is_running(&self) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_running(self.raw) }
    }

    pub fn rx_packet(&self, len: usize) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_rx_packet(self.raw, len) };
    }

    pub fn inc_multicast(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_inc_multicast(self.raw) };
    }

    pub fn inc_rx_errors(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_inc_rx_errors(self.raw) };
    }

    pub fn inc_rx_dropped(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_inc_rx_dropped(self.raw) };
    }

    /// Hand `skb` to `netif_receive_skb` with `self` attached as `skb.dev`.
    pub fn receive_skb(&self, skb: Skb) {
        // SAFETY: `self.raw` is live; transfers ownership of `skb`.
        unsafe { hk_netif_receive_skb(self.raw, skb.into_raw()) };
    }
}

impl Drop for NetDevRef {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_netdev_weak_upgrade`.
            unsafe { hk_netdev_put(self.raw) };
        }
    }
}

/// Non-owning weak reference to a `NetDevice` (safe to store inside driver state).
pub struct NetDevWeak {
    raw: *mut HkNetDevWeak,
}

// SAFETY: `HkNetDevWeak` wraps a `Weak<NetDevice>` (Send + Sync).
unsafe impl Send for NetDevWeak {}
// SAFETY: same as Send.
unsafe impl Sync for NetDevWeak {}

impl NetDevWeak {
    pub fn upgrade(&self) -> Option<NetDevRef> {
        // SAFETY: `self.raw` is live.
        let raw = unsafe { hk_netdev_weak_upgrade(self.raw) };
        (!raw.is_null()).then_some(NetDevRef { raw })
    }
}

impl Drop for NetDevWeak {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_netdev_downgrade`.
            unsafe { hk_netdev_weak_free(self.raw) };
        }
    }
}

/// Registered Ethernet `NetDevice`; unregisters synchronously on `Drop` or [`unregister`](Self::unregister).
pub struct NetDevRegistration {
    raw: *mut HkNetDev,
}

// SAFETY: `HkNetDev` owns the registration's `Arc<NetDevice>`.
unsafe impl Send for NetDevRegistration {}
// SAFETY: same as Send.
unsafe impl Sync for NetDevRegistration {}

impl NetDevRegistration {
    /// Allocate and register an Ethernet device (`alloc_netdev` + `register_netdev`).
    ///
    /// # Safety
    /// All callbacks in `ops` must be sound while the netdev is registered.
    pub unsafe fn register_raw(
        template: &str,
        mac: [u8; 6],
        parent: Option<&DeviceRef>,
        init_carrier_off: bool,
        ops: HkNetDevOps,
    ) -> ModResult<Self> {
        let parent_ptr = parent.map_or(core::ptr::null(), DeviceRef::as_ptr);
        let mut err = ENOMEM;
        // SAFETY: caller contract.
        let raw = unsafe {
            hk_netdev_register(
                template.as_ptr(),
                template.len(),
                mac.as_ptr(),
                parent_ptr,
                init_carrier_off,
                &raw const ops,
                &raw mut err,
            )
        };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }

    pub fn name(&self) -> String {
        if self.raw.is_null() {
            return String::new();
        }
        // SAFETY: `self.raw` is live.
        unsafe { NetDevBorrow::from_raw(self.raw) }.name()
    }

    /// Synchronously unregister the netdev and wait for all references to drain.
    pub fn unregister(&mut self) {
        let raw = core::mem::replace(&mut self.raw, core::ptr::null_mut());
        if !raw.is_null() {
            // SAFETY: `raw` came from `hk_netdev_register`.
            unsafe { hk_netdev_unregister(raw) };
        }
    }
}

impl Drop for NetDevRegistration {
    fn drop(&mut self) {
        self.unregister();
    }
}

/// Owned NAPI polling handle: created disabled, enabled by the driver's
/// `open`; must be disabled (or never enabled) when dropped.
pub struct NapiHandle {
    raw: *mut HkNapi,
}

// SAFETY: kernel `Napi` synchronizes state atomically and via softnet locks.
unsafe impl Send for NapiHandle {}
// SAFETY: same as Send.
unsafe impl Sync for NapiHandle {}

impl NapiHandle {
    /// Create a NAPI handle invoking `poll_fn(budget)` in softnet thread context.
    pub fn create<F: Fn(usize) -> usize + Send + Sync + 'static>(
        weight: usize,
        poll_fn: F,
    ) -> ModResult<Self> {
        /// # Safety
        /// Invoked by kernel softnet thread with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn tramp<F: Fn(usize) -> usize + Send + Sync + 'static>(
            ctx: *mut c_void,
            budget: usize,
        ) -> usize {
            // SAFETY: `ctx` points to live `Box<F>` owned by `ModNapiPoller`.
            unsafe { (&*ctx.cast::<F>())(budget) }
        }
        /// # Safety
        /// Invoked once when `ModNapiPoller` drops.
        unsafe extern "C" fn drop_fn<F: Fn(usize) -> usize + Send + Sync + 'static>(
            ctx: *mut c_void,
        ) {
            // SAFETY: `ctx` came from `Box::into_raw` below.
            unsafe { drop(Box::from_raw(ctx.cast::<F>())) };
        }
        let boxed = try_box(poll_fn)?;
        let ctx = Box::into_raw(boxed).cast::<c_void>();
        let mut err = ENOMEM;
        // SAFETY: `tramp` and `drop_fn` match `ctx`.
        let raw =
            unsafe { hk_napi_create(weight, tramp::<F>, ctx, Some(drop_fn::<F>), &raw mut err) };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }

    pub fn enable(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_napi_enable(self.raw) };
    }

    /// Wait out a poll and hold the NAPI; only once per `enable` (a second
    /// one waits forever).
    pub fn disable(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_napi_disable(self.raw) };
    }

    /// Schedule NAPI polling (IRQ-safe).
    pub fn schedule(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_napi_schedule(self.raw) };
    }

    /// Complete a poll run from inside the poll closure.
    pub fn complete_done(&self, work_done: usize) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_napi_complete_done(self.raw, work_done) }
    }

    pub fn polls(&self) -> u64 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_napi_polls(self.raw) }
    }
}

impl Drop for NapiHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_napi_create`.
            unsafe { hk_napi_destroy(self.raw) };
        }
    }
}
