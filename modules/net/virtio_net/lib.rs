//! Loadable Virtio Network Device Driver (`virtio_net.ko`, Linux
//! `drivers/net/virtio_net.c`).
//!
//! Uses `virtio.ko` split virtqueues, coherent 2 KiB bounce buffers,
//! NAPI polling in `softnet/N`, ethtool metadata, and opaque `Skb` ownership
//! transfer across the kernel/module netdev ABI.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use hk_mod::dev::DeviceRef;
use hk_mod::dma::DmaBox;
use hk_mod::drv_abi::{
    HkDevice, HkEthtoolChannels, HkEthtoolInfo, HkEthtoolRing, HkNetDev, HkNetDevOps, HkSkb,
};
use hk_mod::err::{EMSGSIZE, ENOBUFS, ENODEV, ENOMEM, ModResult};
use hk_mod::net::{
    NAPI_POLL_WEIGHT, NET_SKB_PAD, NapiHandle, NetDevBorrow, NetDevRef, NetDevRegistration,
    NetDevWeak, Skb, ethtool,
};
use hk_mod::sync::SpinLock;
use hk_mod::{printkln, try_arc, try_box};
use hk_virtio_abi::{
    HkVirtioDev, HkVirtioDriverOps, HkVirtioId, Sg, VIRTIO_DEV_ANY_ID, Virtqueue, VringCb, id,
};
#[cfg(not(test))]
use hk_virtio_abi::{VirtioDevRef, VirtioDriverReg, VirtioIrq};

mod net_feature {
    pub const MAC: u32 = 5;
    pub const STATUS: u32 = 16;
}

mod cfg {
    pub const MAC: u32 = 0;
    pub const STATUS: u32 = 6;
}

const S_LINK_UP: u16 = 1;
const HDR_LEN: usize = 12;
const BUF_SIZE: usize = 2048;
const MAX_FRAME: usize = 1518;
const MAX_TX: usize = BUF_SIZE - HDR_LEN;
const RXQ: u16 = 0;
const TXQ: u16 = 1;

#[cfg(not(test))]
mod driver {
    use super::*;

    struct Pool {
        mem: DmaBox,
    }

    impl Pool {
        fn new(dma_mask: u64, n: u16) -> ModResult<Self> {
            DmaBox::alloc(dma_mask, n as usize * BUF_SIZE, false)
                .map(|mem| Self { mem })
                .ok_or(ENOMEM)
        }

        fn cpu(&self, i: usize) -> *mut u8 {
            // SAFETY: caller ensures `i < n` within coherent `mem`.
            unsafe { self.mem.cpu_addr().add(i * BUF_SIZE) }
        }

        fn dma(&self, i: usize) -> u64 {
            self.mem.dma_addr().raw() + (i * BUF_SIZE) as u64
        }
    }

    struct RxQueue {
        vq: Virtqueue,
        pool: Pool,
        napi_off: bool,
    }

    struct TxQueue {
        vq: Virtqueue,
        pool: Pool,
        free: Vec<u16>,
    }

    impl RxQueue {
        fn post(&mut self, i: usize) {
            let sg = Sg {
                addr: self.pool.dma(i),
                len: BUF_SIZE as u32,
            };
            let _ = self.vq.add(&[], &[sg], i);
        }
    }

    impl TxQueue {
        fn reclaim(&mut self) {
            while let Some((i, _)) = self.vq.get() {
                self.free.push(i as u16);
            }
        }
    }

    struct VirtioNet {
        vdev: VirtioDevRef,
        rx: SpinLock<Option<RxQueue>>,
        tx: SpinLock<Option<TxQueue>>,
        rx_cb: VringCb,
        /// Lock-free pointer to owned `Box<NapiHandle>` set before `request_irq`
        /// and taken/freed on `remove` after `free_irq`.
        napi: AtomicPtr<NapiHandle>,
        netdev: SpinLock<Option<NetDevWeak>>,
        config_pending: AtomicBool,
        rx_ring_num: u32,
        tx_ring_num: u32,
    }

    impl VirtioNet {
        fn netdev(&self) -> Option<NetDevRef> {
            self.netdev.lock().as_ref()?.upgrade()
        }

        fn napi_ref(&self) -> Option<&NapiHandle> {
            let p = self.napi.load(Ordering::Acquire);
            if p.is_null() {
                None
            } else {
                // SAFETY: `p` stays valid while IRQ/NAPI/netdev callbacks can run.
                Some(unsafe { &*p })
            }
        }

        fn link_up(&self) -> bool {
            if !self.vdev.has_feature(net_feature::STATUS) {
                return true;
            }
            self.vdev.read_config(|d| d.cfg16(cfg::STATUS)) & S_LINK_UP != 0
        }

        fn update_carrier_borrow(&self, dev: NetDevBorrow) {
            let up = self.link_up();
            if up == dev.carrier_ok() {
                return;
            }
            if up {
                dev.carrier_on();
            } else {
                dev.carrier_off();
            }
            printkln!(
                "virtio-net: {} link {}",
                dev.name(),
                if up { "up" } else { "down" }
            );
        }

        fn update_carrier_ref(&self, dev: &NetDevRef) {
            let up = self.link_up();
            if up == dev.carrier_ok() {
                return;
            }
            if up {
                dev.carrier_on();
            } else {
                dev.carrier_off();
            }
            printkln!(
                "virtio-net: {} link {}",
                dev.name(),
                if up { "up" } else { "down" }
            );
        }

        fn transmit(&self, skb: &Skb) -> ModResult<()> {
            let data = skb.data();
            let len = data.len();
            if len == 0 || len > MAX_TX {
                return Err(EMSGSIZE);
            }
            let mut tx = self.tx.lock();
            let tx = tx.as_mut().ok_or(ENODEV)?;
            tx.reclaim();
            let Some(i) = tx.free.pop() else {
                return Err(ENOBUFS);
            };
            let i = i as usize;
            let b = tx.pool.cpu(i);
            // SAFETY: `HDR_LEN + len <= BUF_SIZE` in coherent bounce buffer `i`.
            unsafe {
                core::ptr::write_bytes(b, 0, HDR_LEN);
                core::ptr::copy_nonoverlapping(data.as_ptr(), b.add(HDR_LEN), len);
            }
            let sg = Sg {
                addr: tx.pool.dma(i),
                len: (HDR_LEN + len) as u32,
            };
            if tx.vq.add(&[sg], &[], i).is_err() {
                tx.free.push(i as u16);
                return Err(ENOBUFS);
            }
            tx.vq.kick();
            Ok(())
        }

        /// # Safety
        /// `buf` points to at least `HDR_LEN + MAX_FRAME` bytes returned by the device.
        unsafe fn rx_skb(dev: &NetDevRef, buf: *const u8, len: usize) -> Option<Skb> {
            if !(HDR_LEN + 14..=HDR_LEN + MAX_FRAME).contains(&len) {
                dev.inc_rx_errors();
                return None;
            }
            let flen = len - HDR_LEN;
            let Some(mut skb) = Skb::alloc(NET_SKB_PAD + 2, flen, true) else {
                dev.inc_rx_dropped();
                return None;
            };
            // SAFETY: `flen <= MAX_FRAME` inside caller's returned RX buffer.
            let src = unsafe { core::slice::from_raw_parts(buf.add(HDR_LEN), flen) };
            let _ = skb.put_slice(src);
            dev.rx_packet(flen);
            if src[0] & 1 != 0 {
                dev.inc_multicast();
            }
            Some(skb)
        }

        fn receive(
            &self,
            dev: &NetDevRef,
            budget: usize,
            out: &mut [Option<Skb>],
            out_n: &mut usize,
        ) -> usize {
            let mut rx = self.rx.lock();
            let Some(rx) = rx.as_mut() else { return 0 };
            let limit = budget.min(out.len());
            let mut n = 0usize;
            while n < limit {
                let Some((i, len)) = rx.vq.get() else { break };
                // SAFETY: buffer `i` was returned by `vq.get()` and is reposted below.
                if let Some(skb) = unsafe { Self::rx_skb(dev, rx.pool.cpu(i), len as usize) } {
                    out[*out_n] = Some(skb);
                    *out_n += 1;
                }
                rx.post(i);
                n += 1;
            }
            if n > 0 {
                rx.vq.kick();
            }
            n
        }

        fn rearm(&self, is_running: impl FnOnce() -> bool) -> bool {
            let rx = self.rx.lock();
            let Some(rx) = rx.as_ref() else { return false };
            if !is_running() {
                return false;
            }
            let pending = !rx.vq.enable_cb();
            pending || self.config_pending.load(Ordering::SeqCst)
        }

        fn poll(&self, budget: usize) -> usize {
            let dev = self.netdev();
            if let Some(d) = dev.as_ref()
                && self.config_pending.swap(false, Ordering::AcqRel)
            {
                self.update_carrier_ref(d);
            }
            if let Some(tx) = self.tx.lock().as_mut() {
                tx.reclaim();
            }

            // Batch 16 SKBs (256 B) instead of 64 (1024 B) to keep the NAPI
            // RX stack shallow above `receive_skb -> ip_rcv -> tcp_v4_rcv`.
            const RX_BATCH: usize = 16;
            let mut frames: [Option<Skb>; RX_BATCH] = [const { None }; RX_BATCH];
            let mut work = 0usize;
            if let Some(d) = dev.as_ref() {
                while work < budget {
                    let want = (budget - work).min(RX_BATCH);
                    let mut out_n = 0usize;
                    let got = self.receive(d, want, &mut frames, &mut out_n);
                    for slot in &mut frames[..out_n] {
                        if let Some(skb) = slot.take() {
                            d.receive_skb(skb);
                        }
                    }
                    work += got;
                    if got < want {
                        break;
                    }
                }
            }

            if work < budget
                && let Some(napi) = self.napi_ref()
                && napi.complete_done(work)
                && self.rearm(|| dev.as_ref().is_some_and(NetDevRef::is_running))
            {
                self.rx_cb.disable();
                napi.schedule();
            }
            drop(dev);
            work
        }
    }

    struct VnIrq {
        dev: Arc<VirtioNet>,
    }

    impl VirtioIrq for VnIrq {
        fn vq_interrupt(&self, _vq: Option<u16>) {
            self.dev.rx_cb.disable();
            if let Some(napi) = self.dev.napi_ref() {
                napi.schedule();
            }
        }

        fn config_changed(&self) {
            self.dev.config_pending.store(true, Ordering::Release);
            if let Some(napi) = self.dev.napi_ref() {
                napi.schedule();
            }
        }
    }

    /// # Safety
    /// Kernel calls with `ctx` = `Arc<VirtioNet>` and owned `skb`.
    unsafe extern "C" fn vn_xmit(ctx: *mut c_void, skb: *mut HkSkb) -> i32 {
        // SAFETY: `ctx` points to live `VirtioNet`.
        let d = unsafe { &*ctx.cast::<VirtioNet>() };
        // SAFETY: kernel transfers ownership of `skb`; `Drop` calls `hk_skb_free`.
        let skb = unsafe { Skb::from_raw(skb) };
        match d.transmit(&skb) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    /// # Safety
    /// Kernel calls with `ctx` = `Arc<VirtioNet>` and live `dev`.
    unsafe extern "C" fn vn_open(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
        // SAFETY: `ctx` points to live `VirtioNet`.
        let d = unsafe { &*ctx.cast::<VirtioNet>() };
        // SAFETY: `dev` is live during `open`.
        let nd = unsafe { NetDevBorrow::from_raw(dev) };
        d.update_carrier_borrow(nd);
        if let Some(napi) = d.napi_ref() {
            napi.enable();
        }
        if let Some(rx) = d.rx.lock().as_mut() {
            rx.napi_off = false;
        }
        if d.rearm(|| nd.is_running()) {
            d.rx_cb.disable();
            if let Some(napi) = d.napi_ref() {
                napi.schedule();
            }
        }
        0
    }

    /// # Safety
    /// Kernel calls with `ctx` = `Arc<VirtioNet>`.
    unsafe extern "C" fn vn_stop(ctx: *mut c_void, _dev: *const HkNetDev) -> i32 {
        // SAFETY: `ctx` points to live `VirtioNet`.
        let d = unsafe { &*ctx.cast::<VirtioNet>() };
        if let Some(napi) = d.napi_ref() {
            napi.disable();
        }
        let mut rx = d.rx.lock();
        if let Some(rx) = rx.as_mut() {
            rx.napi_off = true;
        }
        d.rx_cb.disable();
        0
    }

    /// # Safety
    /// Kernel calls with `ctx` = `Arc<VirtioNet>` and writable `out`.
    unsafe extern "C" fn vn_ethtool(ctx: *mut c_void, out: *mut HkEthtoolInfo) {
        // SAFETY: `ctx` points to live `VirtioNet`.
        let d = unsafe { &*ctx.cast::<VirtioNet>() };
        let mut info = ethtool::info_default("virtio_net");
        info.has_link_settings = true;
        info.has_ring = true;
        info.ring = HkEthtoolRing {
            rx_max_pending: d.rx_ring_num,
            tx_max_pending: d.tx_ring_num,
            rx_pending: d.rx_ring_num,
            tx_pending: d.tx_ring_num,
        };
        info.has_channels = true;
        info.channels = HkEthtoolChannels {
            max_rx: 0,
            max_tx: 0,
            max_other: 0,
            max_combined: 1,
            rx_count: 0,
            tx_count: 0,
            other_count: 0,
            combined_count: 1,
        };
        // SAFETY: `out` is writable.
        unsafe { *out = info };
    }

    /// # Safety
    /// Kernel calls under RTNL right before publishing `dev`.
    unsafe extern "C" fn vn_post_alloc(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
        // SAFETY: `ctx` points to live `VirtioNet`.
        let d = unsafe { &*ctx.cast::<VirtioNet>() };
        // SAFETY: `dev` is a live `Arc<NetDevice>`.
        let nd = unsafe { NetDevBorrow::from_raw(dev) };
        let Some(weak) = nd.downgrade() else {
            return ENOMEM;
        };
        if d.link_up() {
            nd.carrier_on();
        } else {
            nd.carrier_off();
        }
        *d.netdev.lock() = Some(weak);
        0
    }

    /// # Safety
    /// `ctx` came from `Arc::into_raw(VirtioNet)`.
    unsafe extern "C" fn vn_drop_ops_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: transfers ownership back to drop `Arc<VirtioNet>`.
            unsafe { drop(Arc::from_raw(ctx.cast::<VirtioNet>())) };
        }
    }

    fn read_mac(vdev: &VirtioDevRef) -> [u8; 6] {
        if vdev.has_feature(net_feature::MAC) {
            return vdev.read_config(|d| core::array::from_fn(|i| d.cfg8(cfg::MAC + i as u32)));
        }
        let mut mac = [0u8; 6];
        hk_mod::get_random_bytes(&mut mac);
        // Set locally administered bit (bit 1), clear multicast bit (bit 0).
        mac[0] = (mac[0] & 0xFE) | 0x02;
        mac
    }

    fn setup_queues(vdev: &VirtioDevRef) -> ModResult<(RxQueue, TxQueue)> {
        let dma_mask = vdev.dma_mask();
        let rvq = vdev.setup_vq(RXQ)?;
        let tvq = match vdev.setup_vq(TXQ) {
            Ok(q) => q,
            Err(e) => {
                let _ = vdev.del_vqs([rvq]);
                return Err(e);
            }
        };
        let bufs = (|| {
            let rp = Pool::new(dma_mask, rvq.num())?;
            let tp = Pool::new(dma_mask, tvq.num())?;
            let n = tvq.num();
            let mut free = Vec::new();
            free.try_reserve_exact(usize::from(n)).map_err(|_| ENOMEM)?;
            for k in (0..n).rev() {
                free.push(k);
            }
            Ok((rp, tp, free))
        })();
        let (rpool, tpool, free) = match bufs {
            Ok(b) => b,
            Err(e) => {
                let _ = vdev.del_vqs([rvq, tvq]);
                return Err(e);
            }
        };
        let mut rx = RxQueue {
            pool: rpool,
            vq: rvq,
            napi_off: false,
        };
        let tx = TxQueue {
            pool: tpool,
            free,
            vq: tvq,
        };
        for i in 0..rx.vq.num() as usize {
            rx.post(i);
        }
        rx.vq.disable_cb();
        tx.vq.disable_cb();
        Ok((rx, tx))
    }

    fn virtnet_del_vqs(d: &VirtioNet) {
        let napi_ptr = d.napi.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !napi_ptr.is_null() {
            // SAFETY: `napi_ptr` came from `Box::into_raw`; NAPI was disabled and IRQ freed.
            unsafe { drop(Box::from_raw(napi_ptr)) };
        }
        let weak = d.netdev.lock().take();
        drop(weak);
        let rx = d.rx.lock().take();
        let tx = d.tx.lock().take();
        let (Some(rx), Some(tx)) = (rx, tx) else {
            return;
        };
        let pools = (rx.pool, tx.pool);
        if d.vdev.del_vqs([rx.vq, tx.vq]).is_err() {
            printkln!("virtio-net: {}: reset failed", d.vdev.bus_id());
            core::mem::forget(pools);
        }
    }

    struct VirtioNetBound {
        netdev: SpinLock<Option<NetDevRegistration>>,
        device: Arc<VirtioNet>,
    }

    impl VirtioNetBound {
        fn shutdown(&self) {
            let name = self
                .netdev
                .lock()
                .as_ref()
                .map(NetDevRegistration::name)
                .unwrap_or_default();
            let polls = self.device.napi_ref().map_or(0, NapiHandle::polls);
            printkln!(
                "virtio-net: {} irqs={} napi_polls={}",
                name,
                self.device.vdev.irqs(),
                polls,
            );
            self.device.rx_cb.disable();
        }

        fn remove(&self) {
            let nd = self.netdev.lock().take();
            if let Some(mut nd) = nd {
                nd.unregister();
            }
            let d = &self.device;
            let off = d.rx.lock().as_ref().is_none_or(|q| q.napi_off);
            if !off && let Some(napi) = d.napi_ref() {
                napi.disable();
            }
            let _ = d.vdev.reset();
            d.vdev.free_irq();
            virtnet_del_vqs(d);
        }
    }

    /// # Safety
    /// Virtio bus calls `probe` with live `dev` and `vdev`.
    pub unsafe extern "C" fn vn_probe(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        vdev_raw: *const HkVirtioDev,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        let slot = match try_box(MaybeUninit::<VirtioNetBound>::uninit()) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let netdev_slot = match SpinLock::try_new(None, 4) {
            Ok(l) => l,
            Err(e) => return e,
        };
        let rx_lock = match SpinLock::try_new(None, 5) {
            Ok(l) => l,
            Err(e) => return e,
        };
        let tx_lock = match SpinLock::try_new(None, 6) {
            Ok(l) => l,
            Err(e) => return e,
        };
        let nd_weak_lock = match SpinLock::try_new(None, 7) {
            Ok(l) => l,
            Err(e) => return e,
        };
        // SAFETY: `dev` is a live `Arc<Device>`.
        let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
            return ENODEV;
        };
        // SAFETY: `vdev_raw` is a live `HkVirtioDev`.
        let Some(vdev) = (unsafe { VirtioDevRef::from_borrowed_raw(vdev_raw) }) else {
            return ENODEV;
        };

        let mac = read_mac(&vdev);
        let (rx, tx) = match setup_queues(&vdev) {
            Ok(q) => q,
            Err(e) => return e,
        };
        let rx_ring_num = u32::from(rx.vq.num());
        let tx_ring_num = u32::from(tx.vq.num());
        let rx_cb = rx.vq.cb();
        let device = match try_arc(VirtioNet {
            vdev: vdev.clone(),
            rx: rx_lock,
            tx: tx_lock,
            rx_cb,
            napi: AtomicPtr::new(core::ptr::null_mut()),
            netdev: nd_weak_lock,
            config_pending: AtomicBool::new(false),
            rx_ring_num,
            tx_ring_num,
        }) {
            Ok(a) => a,
            Err(e) => {
                let pools = (rx.pool, tx.pool);
                if vdev.del_vqs([rx.vq, tx.vq]).is_err() {
                    core::mem::forget(pools);
                }
                return e;
            }
        };
        *device.rx.lock() = Some(rx);
        *device.tx.lock() = Some(tx);

        let weak_dev = Arc::downgrade(&device);
        let napi_box = match NapiHandle::create(NAPI_POLL_WEIGHT, move |budget| {
            weak_dev.upgrade().map_or(0, |d| d.poll(budget))
        })
        .and_then(try_box)
        {
            Ok(b) => b,
            Err(e) => {
                virtnet_del_vqs(&device);
                return e;
            }
        };
        device
            .napi
            .store(Box::into_raw(napi_box), Ordering::Release);

        let irq = match vdev.request_irq(VnIrq {
            dev: Arc::clone(&device),
        }) {
            Ok(irq) => irq,
            Err(e) => {
                printkln!("virtio-net: no IRQ ({})", e);
                if let Some(napi) = device.napi_ref() {
                    napi.disable();
                }
                virtnet_del_vqs(&device);
                return e;
            }
        };
        vdev.ready();
        if let Some(rx) = device.rx.lock().as_mut() {
            rx.vq.kick();
        }

        let ops = HkNetDevOps {
            ctx: Arc::into_raw(Arc::clone(&device))
                .cast_mut()
                .cast::<c_void>(),
            xmit: vn_xmit,
            open: Some(vn_open),
            stop: Some(vn_stop),
            set_promisc: None,
            ethtool_info: Some(vn_ethtool),
            post_alloc: Some(vn_post_alloc),
            drop_ctx: Some(vn_drop_ops_ctx),
            mtu: 1500,
            max_mtu: 1500,
        };
        // SAFETY: `ops` callbacks match `VirtioNet`; `register_raw` drops `ctx` on failure.
        let netdev = match unsafe {
            NetDevRegistration::register_raw("eth%d", mac, Some(&dev_ref), false, ops)
        } {
            Ok(nd) => nd,
            Err(e) => {
                if let Some(napi) = device.napi_ref() {
                    napi.disable();
                }
                let _ = vdev.reset();
                vdev.free_irq();
                virtnet_del_vqs(&device);
                return e;
            }
        };

        printkln!(
            "virtio-net: {} MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} IRQ {} link {}",
            netdev.name(),
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
            irq,
            if device.link_up() { "up" } else { "down" }
        );
        *netdev_slot.lock() = Some(netdev);
        let boxed = Box::write(
            slot,
            VirtioNetBound {
                netdev: netdev_slot,
                device,
            },
        );
        // SAFETY: `bound_out` is a valid writable output pointer.
        unsafe { *bound_out = Box::into_raw(boxed).cast::<c_void>() };
        0
    }

    /// # Safety
    /// `bound` came from `vn_probe`.
    pub unsafe extern "C" fn vn_remove(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` points to live `VirtioNetBound`.
            unsafe { &*bound.cast::<VirtioNetBound>() }.remove();
        }
    }

    /// # Safety
    /// `bound` came from `vn_probe`.
    pub unsafe extern "C" fn vn_shutdown(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` points to live `VirtioNetBound`.
            unsafe { &*bound.cast::<VirtioNetBound>() }.shutdown();
        }
    }

    /// # Safety
    /// `bound` came from `Box::into_raw(VirtioNetBound)`.
    pub unsafe extern "C" fn vn_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: transfers ownership back to drop `VirtioNetBound`.
            unsafe { drop(Box::from_raw(bound.cast::<VirtioNetBound>())) };
        }
    }

    static DRIVER: AtomicPtr<VirtioDriverReg> = AtomicPtr::new(core::ptr::null_mut());

    pub extern "C" fn virtio_net_init() -> i32 {
        static IDS: [HkVirtioId; 1] = [HkVirtioId {
            device: id::NET,
            vendor: VIRTIO_DEV_ANY_ID,
        }];
        let ops = HkVirtioDriverOps {
            ctx: core::ptr::null_mut(),
            features: (1u64 << net_feature::MAC) | (1u64 << net_feature::STATUS),
            probe: vn_probe,
            remove: Some(vn_remove),
            shutdown: Some(vn_shutdown),
            drop_bound: Some(vn_drop_bound),
            drop_ctx: None,
        };
        // SAFETY: callbacks match `VirtioNetBound`.
        let drv =
            match unsafe { VirtioDriverReg::register_raw("virtio_net", "virtio_net", &IDS, ops) } {
                Ok(d) => d,
                Err(e) => return e,
            };
        let boxed = match try_box(drv) {
            Ok(b) => b,
            Err(e) => return e,
        };
        DRIVER.store(Box::into_raw(boxed), Ordering::Release);
        0
    }

    pub extern "C" fn virtio_net_exit() {
        let p = DRIVER.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw` in `virtio_net_init`.
            unsafe { drop(Box::from_raw(p)) };
        }
    }

    hk_mod::define_module! {
        name: "virtio_net",
        license: "MIT",
        description: "Virtio network device driver",
        alias: "virtio:d00000001v*",
        init: virtio_net_init,
        exit: Some(virtio_net_exit),
    }
}
