//! Safe network device, NAPI, ethtool, and opaque `Skb` wrappers for `.ko` modules.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use core::ffi::c_void;

use crate::dev::DeviceRef;
use crate::dma::DmaAddr;
use crate::drv_abi::{
    HK_ETH_GSTRING_LEN, HK_NAPI_POLL_WEIGHT, HK_NET_SKB_PAD, HK_SKB_MAX_SEGS, HkDmaSeg,
    HkEthtoolChannels, HkEthtoolInfo, HkEthtoolRing, HkNapi, HkNetDev, HkNetDevOps, HkNetDevWeak,
    HkRxMode, HkSkb, HkSkbTx, hk_napi_complete_done, hk_napi_create, hk_napi_destroy,
    hk_napi_disable, hk_napi_enable, hk_napi_polls, hk_napi_schedule, hk_netdev_carrier_off,
    hk_netdev_carrier_ok, hk_netdev_carrier_on, hk_netdev_downgrade, hk_netdev_inc_multicast,
    hk_netdev_inc_rx_dropped, hk_netdev_inc_rx_errors, hk_netdev_name, hk_netdev_put,
    hk_netdev_register, hk_netdev_restart, hk_netdev_running, hk_netdev_rx_packet,
    hk_netdev_tx_sent, hk_netdev_unregister, hk_netdev_weak_free, hk_netdev_weak_upgrade,
    hk_netif_receive_skb, hk_skb_alloc, hk_skb_data, hk_skb_dma_map, hk_skb_dma_unmap, hk_skb_free,
    hk_skb_head, hk_skb_head_mut, hk_skb_len, hk_skb_may_pull, hk_skb_pad_to, hk_skb_put,
    hk_skb_tx_info,
};
use crate::err::{ENOMEM, EOPNOTSUPP, ModResult};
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

    pub fn into_raw_pub(self) -> *mut HkSkb {
        self.into_raw()
    }

    pub fn as_raw(&self) -> *const HkSkb {
        self.raw
    }

    pub fn as_raw_mut(&mut self) -> *mut HkSkb {
        self.raw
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

impl Skb {
    /// What the device must do to send it
    pub fn tx_info(&self) -> HkSkbTx {
        let mut t = HkSkbTx::default();
        // SAFETY: `self.raw` is live, `t` writable.
        unsafe { hk_skb_tx_info(self.raw, &raw mut t) };
        t
    }

    /// Have the first `len` bytes in the head (Linux pskb_may_pull)
    pub fn may_pull(&mut self, len: usize) -> bool {
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_skb_may_pull(self.raw, len) }
    }

    /// At least `len` bytes long, zeroes added (Linux eth_skb_pad);
    /// false without memory
    pub fn pad_to(&mut self, len: usize) -> bool {
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_skb_pad_to(self.raw, len) }
    }

    /// Read the linear head bytes (`headlen`); safe on paged skbs.
    pub fn head(&self) -> &[u8] {
        let n = self.tx_info().headlen as usize;
        if n == 0 {
            return &[];
        }
        // SAFETY: `self.raw` is live and `head()` holds `n` initialized bytes.
        let p = unsafe { hk_skb_head(self.raw) };
        if p.is_null() {
            return &[];
        }
        // SAFETY: `p` points to `n` readable bytes for `&self`.
        unsafe { core::slice::from_raw_parts(p, n) }
    }

    /// Its head, for writing: a private copy if a clone shares it (Linux
    /// skb_cow_head). None without memory
    pub fn head_mut(&mut self) -> Option<&mut [u8]> {
        // SAFETY: `self.raw` is exclusively owned.
        let p = unsafe { hk_skb_head_mut(self.raw) };
        let n = self.tx_info().headlen as usize;
        // SAFETY: the head is `n` initialized bytes that only `self`
        // reaches, borrowed with it
        (!p.is_null()).then(|| unsafe { core::slice::from_raw_parts_mut(p, n) })
    }
}

/// An skb a device reads: every piece mapped for it. The skb can not be
/// reached, so nothing changes under the device, until
/// [`unmap`](Self::unmap) or the drop, which frees it: a driver keeps
/// this until the device reported it sent, or was reset.
pub struct TxSkb {
    skb: core::mem::ManuallyDrop<Skb>,
    segs: [HkDmaSeg; HK_SKB_MAX_SEGS],
    n: usize,
}

impl TxSkb {
    /// Map `skb` for a device that addresses `dma_mask`. None, the skb
    /// freed, if a piece can not be mapped
    pub fn map(skb: Skb, dma_mask: u64) -> Option<Self> {
        let mut segs = [HkDmaSeg::default(); HK_SKB_MAX_SEGS];
        // SAFETY: `skb` is owned and from here on out of reach until it
        // is unmapped; `segs` has room for what is said.
        let n = unsafe { hk_skb_dma_map(skb.raw, dma_mask, segs.as_mut_ptr(), segs.len()) };
        (n != 0).then(|| Self {
            skb: core::mem::ManuallyDrop::new(skb),
            segs,
            n,
        })
    }

    /// Its pieces in order: where the device reads them, and their bytes
    pub fn segs(&self) -> impl ExactSizeIterator<Item = (DmaAddr, u32)> + '_ {
        self.segs[..self.n]
            .iter()
            .map(|s| (DmaAddr::mapped(s.addr), s.len))
    }

    /// The device is done with it: the skb again, to free where no lock
    /// is held, as its socket may be woken or go with it
    pub fn unmap(self) -> Skb {
        let mut me = core::mem::ManuallyDrop::new(self);
        // SAFETY: `segs[..n]` is from `map`; `me` is not dropped, so this
        // runs once.
        unsafe { hk_skb_dma_unmap(me.segs.as_ptr(), me.n) };
        // SAFETY: taken once, `me` is not used again.
        unsafe { core::mem::ManuallyDrop::take(&mut me.skb) }
    }
}

impl Drop for TxSkb {
    fn drop(&mut self) {
        // SAFETY: `segs[..n]` is from `map` and was not unmapped.
        unsafe { hk_skb_dma_unmap(self.segs.as_ptr(), self.n) };
        // SAFETY: not taken by `unmap`, which forgets `self`.
        unsafe { core::mem::ManuallyDrop::drop(&mut self.skb) };
    }
}

/// Packets a device has sent, kept with its ring until they are added to
/// its statistics ([`NetDevBorrow::tx_sent`])
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sent {
    pub packets: u64,
    pub bytes: u64,
}

impl Sent {
    pub const fn one(bytes: u64) -> Self {
        Self { packets: 1, bytes }
    }
}

impl core::ops::AddAssign for Sent {
    fn add_assign(&mut self, o: Self) {
        self.packets += o.packets;
        self.bytes += o.bytes;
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

    /// Have the device stopped and opened again, from a work item
    pub fn restart(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_netdev_restart(self.raw) };
    }

    /// Count what was sent
    pub fn tx_sent(&self, s: Sent) {
        if s.packets != 0 {
            // SAFETY: `self.raw` is live.
            unsafe { hk_netdev_tx_sent(self.raw, s.packets, s.bytes) };
        }
    }

    pub fn as_raw(&self) -> *const HkNetDev {
        self.raw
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
    /// Wrap an owned `*mut HkNetDev` returned by the kernel.
    ///
    /// # Safety
    /// Caller transfers ownership of one strong `Arc<NetDevice>` reference.
    pub const unsafe fn from_raw(raw: *mut HkNetDev) -> Self {
        Self { raw }
    }

    pub fn borrow(&self) -> NetDevBorrow {
        // SAFETY: live as long as `self`, as `NetDevBorrow` asks.
        unsafe { NetDevBorrow::from_raw(self.raw) }
    }

    pub fn as_raw(&self) -> *const HkNetDev {
        self.raw
    }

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

/// A device's address and where it comes from (Linux
/// dev->addr_assign_type)
#[derive(Clone, Copy)]
pub enum EthAddr {
    /// The hardware's own (NET_ADDR_PERM)
    Perm([u8; 6]),
    /// Made up (NET_ADDR_RANDOM)
    Random([u8; 6]),
}

impl EthAddr {
    /// A random address: locally administered, unicast (Linux
    /// eth_hw_addr_random)
    pub fn random() -> Self {
        let mut mac = [0u8; 6];
        crate::get_random_bytes(&mut mac);
        mac[0] = (mac[0] & 0xfe) | 0x02;
        Self::Random(mac)
    }

    pub const fn bytes(&self) -> &[u8; 6] {
        let (Self::Perm(mac) | Self::Random(mac)) = self;
        mac
    }
}

/// Configuration parameters for [`NetDevRegistration::register`].
pub struct NetDevConfig<'a> {
    pub template: &'a str,
    pub mac: EthAddr,
    pub parent: Option<&'a DeviceRef>,
    pub init_carrier_off: bool,
    pub mtu: u32,
    pub max_mtu: u32,
    pub features: u64,
    pub unicast_filter: bool,
}

/// Safe Ethernet device callbacks implemented by loadable NIC `.ko` drivers.
pub trait NetDevOps: Send + Sync + 'static {
    /// Set to `true` when implementing [`set_link`](Self::set_link) so ethtool advertises support.
    const HAS_SET_LINK: bool = false;
    /// Set to `true` when implementing [`set_ring`](Self::set_ring) so ethtool advertises support.
    const HAS_SET_RING: bool = false;
    /// Set to `true` when implementing [`set_channels`](Self::set_channels) so ethtool advertises support.
    const HAS_SET_CHANNELS: bool = false;

    /// Transmit an owned `Skb` (Linux `ndo_start_xmit`).
    fn xmit(&self, skb: Skb) -> ModResult<()>;

    /// Bring the interface up (`ndo_open`, called under RTNL).
    fn open(&self, _dev: NetDevBorrow) -> ModResult<()> {
        Ok(())
    }

    /// Bring the interface down (`ndo_stop`, called under RTNL).
    fn stop(&self, _dev: NetDevBorrow) -> ModResult<()> {
        Ok(())
    }

    /// Update hardware RX multicast/unicast/promiscuous filters (`ndo_set_rx_mode`).
    fn set_rx_mode(&self, _mode: &RxMode<'_>) {}

    /// Return ethtool link/ring/channel/driver metadata, if supported.
    fn ethtool_info(&self) -> Option<HkEthtoolInfo> {
        None
    }

    /// Invoked under RTNL right before publishing the interface, allowing the
    /// driver to capture a [`NetDevWeak`] and initialize carrier state.
    fn post_alloc(&self, _dev: NetDevBorrow) -> ModResult<()> {
        Ok(())
    }

    /// Set virtual link speed/duplex (`ethtool -s`).
    fn set_link(&self, _speed: u32, _duplex: u8) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }

    /// Set RX/TX ring sizes (`ethtool -G`).
    fn set_ring(&self, _rx: u32, _tx: u32) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }

    /// Set combined queue count (`ethtool -L`).
    fn set_channels(&self, _combined: u32) -> ModResult<()> {
        Err(EOPNOTSUPP)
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
    /// Allocate and register an Ethernet device (`alloc_netdev` + `register_netdev`)
    /// backed by safe [`NetDevOps`].
    pub fn register<N: NetDevOps>(cfg: NetDevConfig<'_>, ops: Arc<N>) -> ModResult<Self> {
        /// # Safety
        /// Kernel passes `ctx` from `Arc::into_raw(N)` and owned `skb`.
        unsafe extern "C" fn tramp_xmit<N: NetDevOps>(ctx: *mut c_void, skb: *mut HkSkb) -> i32 {
            // SAFETY: `ctx` points to live `Arc<N>` owned by `ModNetDevOps`.
            let n = unsafe { &*ctx.cast::<N>() };
            // SAFETY: kernel transfers ownership of `skb`.
            let skb = unsafe { Skb::from_raw(skb) };
            match n.xmit(skb) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        /// # Safety
        /// Kernel passes `ctx` from `Arc::into_raw(N)` and live `dev`.
        unsafe extern "C" fn tramp_open<N: NetDevOps>(
            ctx: *mut c_void,
            dev: *const HkNetDev,
        ) -> i32 {
            // SAFETY: `ctx` points to live `Arc<N>`.
            let n = unsafe { &*ctx.cast::<N>() };
            // SAFETY: `dev` is live for the duration of `open`.
            let nd = unsafe { NetDevBorrow::from_raw(dev) };
            match n.open(nd) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        /// # Safety
        /// Kernel passes `ctx` from `Arc::into_raw(N)` and live `dev`.
        unsafe extern "C" fn tramp_stop<N: NetDevOps>(
            ctx: *mut c_void,
            dev: *const HkNetDev,
        ) -> i32 {
            // SAFETY: `ctx` points to live `Arc<N>`.
            let n = unsafe { &*ctx.cast::<N>() };
            // SAFETY: `dev` is live for the duration of `stop`.
            let nd = unsafe { NetDevBorrow::from_raw(dev) };
            match n.stop(nd) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        /// # Safety
        /// Kernel passes `ctx` from `Arc::into_raw(N)` and live `mode`.
        unsafe extern "C" fn tramp_set_rx_mode<N: NetDevOps>(
            ctx: *mut c_void,
            mode: *const HkRxMode,
        ) {
            // SAFETY: `ctx` points to live `Arc<N>`.
            let n = unsafe { &*ctx.cast::<N>() };
            // SAFETY: `mode` is live for the duration of this call.
            let m = unsafe { RxMode::from_raw(mode) };
            n.set_rx_mode(&m);
        }

        /// # Safety
        /// Kernel passes `ctx` from `Arc::into_raw(N)` and writable `out`.
        unsafe extern "C" fn tramp_ethtool<N: NetDevOps>(
            ctx: *mut c_void,
            out: *mut HkEthtoolInfo,
        ) {
            // SAFETY: `ctx` points to live `Arc<N>`.
            let n = unsafe { &*ctx.cast::<N>() };
            if let Some(info) = n.ethtool_info() {
                // SAFETY: `out` is a valid writable `HkEthtoolInfo`.
                unsafe { *out = info };
            }
        }

        /// # Safety
        /// Kernel passes `ctx` from `Arc::into_raw(N)` and live `dev` under RTNL.
        unsafe extern "C" fn tramp_post_alloc<N: NetDevOps>(
            ctx: *mut c_void,
            dev: *const HkNetDev,
        ) -> i32 {
            // SAFETY: `ctx` points to live `Arc<N>`.
            let n = unsafe { &*ctx.cast::<N>() };
            // SAFETY: `dev` is live for the duration of `post_alloc`.
            let nd = unsafe { NetDevBorrow::from_raw(dev) };
            match n.post_alloc(nd) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        /// # Safety
        /// Kernel passes `ctx` from `Arc::into_raw(N)` under RTNL.
        unsafe extern "C" fn tramp_set_link<N: NetDevOps>(
            ctx: *mut c_void,
            speed: u32,
            duplex: u8,
        ) -> i32 {
            // SAFETY: `ctx` points to live `Arc<N>`.
            let n = unsafe { &*ctx.cast::<N>() };
            match n.set_link(speed, duplex) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        /// # Safety
        /// Kernel passes `ctx` from `Arc::into_raw(N)` under RTNL.
        unsafe extern "C" fn tramp_set_ring<N: NetDevOps>(
            ctx: *mut c_void,
            rx: u32,
            tx: u32,
        ) -> i32 {
            // SAFETY: `ctx` points to live `Arc<N>`.
            let n = unsafe { &*ctx.cast::<N>() };
            match n.set_ring(rx, tx) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        /// # Safety
        /// Kernel passes `ctx` from `Arc::into_raw(N)` under RTNL.
        unsafe extern "C" fn tramp_set_channels<N: NetDevOps>(
            ctx: *mut c_void,
            combined: u32,
        ) -> i32 {
            // SAFETY: `ctx` points to live `Arc<N>`.
            let n = unsafe { &*ctx.cast::<N>() };
            match n.set_channels(combined) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        /// # Safety
        /// Kernel invokes once when `ModNetDevOps` drops (or on register error).
        unsafe extern "C" fn tramp_drop_ctx<N: NetDevOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Arc::into_raw` below.
                unsafe { drop(Arc::from_raw(ctx.cast::<N>())) };
            }
        }

        let raw_ops = HkNetDevOps {
            ctx: Arc::into_raw(ops).cast_mut().cast::<c_void>(),
            xmit: tramp_xmit::<N>,
            open: Some(tramp_open::<N>),
            stop: Some(tramp_stop::<N>),
            set_rx_mode: Some(tramp_set_rx_mode::<N>),
            ethtool_info: Some(tramp_ethtool::<N>),
            post_alloc: Some(tramp_post_alloc::<N>),
            drop_ctx: Some(tramp_drop_ctx::<N>),
            mtu: cfg.mtu,
            max_mtu: cfg.max_mtu,
            features: cfg.features,
            unicast_filter: cfg.unicast_filter,
            set_link: N::HAS_SET_LINK.then_some(tramp_set_link::<N>),
            set_ring: N::HAS_SET_RING.then_some(tramp_set_ring::<N>),
            set_channels: N::HAS_SET_CHANNELS.then_some(tramp_set_channels::<N>),
        };
        let parent_ptr = cfg.parent.map_or(core::ptr::null(), DeviceRef::as_ptr);
        let mut err = ENOMEM;
        // SAFETY: `raw_ops` callbacks match `N`; kernel invokes `drop_ctx` on error.
        let raw = unsafe {
            hk_netdev_register(
                cfg.template.as_ptr(),
                cfg.template.len(),
                cfg.mac.bytes().as_ptr(),
                matches!(cfg.mac, EthAddr::Random(_)),
                parent_ptr,
                cfg.init_carrier_off,
                &raw const raw_ops,
                &raw mut err,
            )
        };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }

    pub fn as_raw(&self) -> *const HkNetDev {
        self.raw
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

/// Which frames a device shall pass on besides those to its own address
/// and broadcasts
#[derive(Clone, Copy)]
pub struct RxMode<'a> {
    pub promisc: bool,
    pub allmulti: bool,
    pub uc: &'a [[u8; 6]],
    pub mc: &'a [[u8; 6]],
}

impl<'a> RxMode<'a> {
    /// # Safety
    /// `raw` is what the kernel gave a `set_rx_mode` callback, and `'a`
    /// ends with that call.
    pub unsafe fn from_raw(raw: *const crate::drv_abi::HkRxMode) -> Self {
        // SAFETY: the caller's: `raw` and both lists are live and
        // readable; a Vec's pointer is non-null even when it is empty.
        unsafe {
            let m = &*raw;
            Self {
                promisc: m.promisc,
                allmulti: m.allmulti,
                uc: core::slice::from_raw_parts(m.uc, m.uc_count),
                mc: core::slice::from_raw_parts(m.mc, m.mc_count),
            }
        }
    }
}

/// The multicast table array of an Intel MAC with `N` registers for the
/// groups `mc` (Linux e1000_hash_mc_addr_generic, mc_filter_type 0): a
/// bit for each value of the hash, 12 bits of the address's last two
/// bytes with 128 registers, 10 with 32
pub fn intel_mta<const N: usize>(mc: &[[u8; 6]]) -> [u32; N] {
    let mask = N * 32 - 1;
    let shift = mask.count_ones() - 8;
    let mut mta = [0u32; N];
    for a in mc {
        let h = mask & (usize::from(a[4]) >> (8 - shift) | usize::from(a[5]) << shift);
        mta[h >> 5] |= 1 << (h & 31);
    }
    mta
}

#[cfg(test)]
mod rx_mode_tests {
    use super::intel_mta;

    /// Hash values by Linux e1000_hash_mc_addr_generic's own example:
    /// 01:AA:00:12:34:56 gives 0x563 with 128 registers
    #[test]
    fn mta_hash() {
        let a = [[0x01, 0xAA, 0x00, 0x12, 0x34, 0x56]];
        let m = intel_mta::<128>(&a);
        assert_eq!(m[0x563 >> 5], 1 << (0x563 & 31));
        assert_eq!(m.iter().filter(|r| **r != 0).count(), 1);
        // 0x56 << 2 | 0x34 >> 6
        let m = intel_mta::<32>(&a);
        assert_eq!(m[0x158 >> 5], 1 << (0x158 & 31));
    }
}
