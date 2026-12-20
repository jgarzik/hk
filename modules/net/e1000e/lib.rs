//! Loadable Intel PCIe Gigabit Ethernet Driver (`e1000e.ko`, Linux
//! `drivers/net/ethernet/intel/e1000e/`).
//!
//! Supports 82574L / 82574LA (MSI-X capable; QEMU `-device e1000e`),
//! 82571 / 82572 / 82573 discrete PCIe GbE, and I217 / I218 / I219 PCH GbE.
//! Uses BAR0 MMIO, a 64-bit coherent 256-slot receive ring with 2 KiB
//! bounce buffers, transmit from the skbs' own memory (`hk-intel-tx`; with
//! checksum and TCP segmentation offload on the 82573/4), MSI-X -> MSI ->
//! INTx interrupt fallback (82574L `IVAR` and
//! `EIAC`/`EIAME` routing RXQ0, TXQ0, and OTHER to separate vectors), and NAPI
//! polling in `softnet/N`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod desc;
pub mod hw;
mod pch;
pub mod regs;

#[cfg(not(test))]
mod driver {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::mem::MaybeUninit;
    use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

    use hk_intel_tx::{Frame, Limits, TX_BATCH, TX_RING_SIZE, TxRing};
    use hk_mod::dev::DeviceRef;
    use hk_mod::dma::{IoRemap, wmb};
    use hk_mod::drv_abi::{
        HK_NETIF_F_HW_CSUM, HK_NETIF_F_SG, HK_NETIF_F_TSO, HkDevice, HkDriverOps, HkEthtoolInfo,
        HkEthtoolRing, HkNetDev, HkNetDevOps, HkRxMode, HkSkb,
    };
    use hk_mod::err::{EIO, ENODEV, ENOMEM, ModResult};
    use hk_mod::irq::IrqReturn;
    use hk_mod::net::{
        EthAddr, NAPI_POLL_WEIGHT, NET_SKB_PAD, NapiHandle, NetDevBorrow, NetDevRef,
        NetDevRegistration, NetDevWeak, RxMode, Sent, Skb, ethtool,
    };
    use hk_mod::pci::{
        PCI_IRQ_ALL_TYPES, PCI_IRQ_LEGACY, PCI_IRQ_MSI, PciDev, PciDriver, PciId, PciIrqHandler,
        PciIrqMode, PciIrqVectors,
    };
    use hk_mod::sync::{SleepMutex, SpinLock};
    use hk_mod::{printkln, try_arc, try_box};

    use crate::desc::{RING_SIZE, RxOutcome, RxRing};
    use crate::hw::{HwState, IrqConfig, IrqMode, disable_irqs_raw, enable_irqs_raw};
    use crate::regs::{
        BAR0_MAX_MAP, BAR0_MIN_SIZE, ChipInfo, MmioRegIo, RegIo, VENDOR_INTEL, decode_status_link,
        dev_id, icr, identify_device, reg,
    };

    const DMA_MASK_64: u64 = u64::MAX;

    /// What the 8257x takes
    const TX_LIMITS: Limits = Limits {
        dma_mask: DMA_MASK_64,
        // "The minimum packet size with TCTL.PSP set is 17 bytes"
        min_len: 17,
        max_len: 1518,
        // Set from the packet buffer's split when the device is opened
        max_per_txd: 2048,
        is_8254x: false,
    };

    struct IrqSlot {
        handlers: Vec<PciIrqHandler>,
        _vectors: PciIrqVectors,
    }

    const ETH_FCS_LEN: usize = 4;

    /// As the device's own counters have it, which Linux reports for this
    /// driver (e1000e_get_stats64: gptc, gotc; gprc, gorc): with the
    /// frame check sequence
    fn with_fcs(s: Sent) -> Sent {
        Sent {
            bytes: s.bytes + s.packets * ETH_FCS_LEN as u64,
            ..s
        }
    }

    struct E1000e {
        pdev: DeviceRef,
        regs: IoRemap,
        flash: Option<IoRemap>,
        chip: ChipInfo,
        irq_cfg: IrqConfig,
        /// Thread-context MAC reset, start/quiesce, and RX filter state (`SleepMutex` class 1).
        hw: SleepMutex<HwState>,
        /// Coherent RX descriptor ring (`SpinLock` class 5).
        rx: SpinLock<Option<RxRing>>,
        /// Coherent TX descriptor ring (`SpinLock` class 6).
        tx: SpinLock<Option<TxRing>>,
        /// Lock-free pointer to owned `Box<NapiHandle>` set before requesting
        /// IRQ handlers and taken/freed on `remove` after IRQ teardown.
        napi: AtomicPtr<NapiHandle>,
        /// Weak reference to the registered `NetDevice` (`SpinLock` class 7).
        netdev: SpinLock<Option<NetDevWeak>>,
        pending_icr: AtomicU32,
        irqs: AtomicU64,
        irqs_not_ours: AtomicU64,
    }

    impl E1000e {
        fn pci(&self) -> PciDev {
            // SAFETY: `self.pdev` owns a live PCI `DeviceRef`.
            unsafe { PciDev::from_raw(self.pdev.as_ptr()) }
        }

        #[inline]
        fn io(&self) -> MmioRegIo {
            MmioRegIo::new(
                self.regs.as_iomem(),
                self.flash.as_ref().map(IoRemap::as_iomem),
            )
        }

        fn netdev(&self) -> Option<NetDevRef> {
            self.netdev.lock().as_ref()?.upgrade()
        }

        fn napi_ref(&self) -> Option<&NapiHandle> {
            let p = self.napi.load(Ordering::Acquire);
            if p.is_null() {
                None
            } else {
                // SAFETY: `p` stays valid while IRQ/NAPI/netdev callbacks can run
                // (freed only after `unregister_netdev`, `napi_disable`, and IRQ free).
                Some(unsafe { &*p })
            }
        }

        /// Linux e1000_xmit_frame. What was sent, and a frame refused, are
        /// freed with no lock held
        fn transmit(&self, skb: Skb) -> ModResult<()> {
            let mut f = Frame::new(skb, &TX_LIMITS)?;
            let mut done = [const { None }; TX_BATCH];
            let mut tx = self.tx.lock();
            let ring = tx.as_mut().ok_or(ENODEV)?;
            ring.reclaim(&mut done);
            let tail = f.queue(ring)?;
            wmb();
            self.io().write32(reg::TDT, tail as u32);
            Ok(())
        }

        /// Free and count what the device has sent
        fn clean_tx(&self, dev: NetDevBorrow) {
            loop {
                let mut done = [const { None }; TX_BATCH];
                let (n, sent) = match self.tx.lock().as_mut() {
                    Some(tx) => (tx.reclaim(&mut done), tx.take_sent()),
                    None => return,
                };
                dev.tx_sent(with_fcs(sent));
                if n < TX_BATCH {
                    return;
                }
            }
        }

        /// Free what the device, now reset, did not send (Linux
        /// e1000_clean_tx_ring), and count what it did
        fn purge_tx(&self, dev: NetDevBorrow) {
            self.stop_tx();
            let sent = self.tx.lock().as_mut().map(TxRing::take_sent);
            dev.tx_sent(with_fcs(sent.unwrap_or_default()));
            loop {
                let skb = self.tx.lock().as_mut().and_then(TxRing::take);
                if skb.is_none() {
                    return;
                }
            }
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
            let mut last = None;
            let mut processed = 0usize;
            while processed < limit {
                let idx = rx.next;
                match rx.peek() {
                    RxOutcome::Pending => break,
                    RxOutcome::Error { .. } => {
                        dev.inc_rx_errors();
                    }
                    RxOutcome::Dropped { .. } => {
                        dev.inc_rx_dropped();
                    }
                    RxOutcome::Packet { frame_len } => {
                        match Skb::alloc(NET_SKB_PAD + 2, frame_len, true) {
                            Some(mut skb) => {
                                if let Some(dst) = skb.put_mut(frame_len) {
                                    rx.bufs[idx].copy_to_slice(0, dst);
                                    dev.rx_packet(frame_len + ETH_FCS_LEN);
                                    if dst[0] & 1 != 0 {
                                        dev.inc_multicast();
                                    }
                                    out[*out_n] = Some(skb);
                                    *out_n += 1;
                                } else {
                                    dev.inc_rx_dropped();
                                }
                            }
                            None => dev.inc_rx_dropped(),
                        }
                    }
                }
                last = Some(rx.repost_and_advance());
                processed += 1;
            }
            if let Some(i) = last {
                wmb();
                self.io().write32(reg::RDT, i as u32);
            }
            processed
        }

        /// The link is `up` or not: the carrier, and whether frames are
        /// taken for transmit. True if it was lost with frames in the
        /// ring.
        fn set_link(&self, dev: NetDevBorrow, up: bool) -> bool {
            if up {
                dev.carrier_on();
            } else {
                dev.carrier_off();
            }
            let mut tx = self.tx.lock();
            tx.as_mut().is_some_and(|tx| tx.set_link(up))
        }

        /// No more frames are taken for transmit: the lock waits for one
        /// being queued
        fn stop_tx(&self) {
            if let Some(tx) = self.tx.lock().as_mut() {
                tx.stop();
            }
        }

        fn update_carrier(&self, dev: &NetDevRef) {
            let link = decode_status_link(self.io().read32(reg::STATUS));
            if link.up == dev.carrier_ok() {
                return;
            }
            if link.up {
                printkln!(
                    "e1000e: {} link up ({} Mbps, {} duplex)",
                    dev.name(),
                    link.speed.unwrap_or(0),
                    if link.full_duplex { "full" } else { "half" }
                );
            } else {
                printkln!("e1000e: {} link down", dev.name());
            }
            if self.set_link(dev.borrow(), link.up) {
                dev.borrow().restart();
            }
        }

        /// MSI-X vector 0 (RXQ0): auto-cleared by `EIAC` and auto-masked by `CTRL_EXT.EIAME`.
        fn isr_msix_rx(&self) -> IrqReturn {
            self.irqs.fetch_add(1, Ordering::Relaxed);
            self.pending_icr.fetch_or(icr::RXQ0, Ordering::AcqRel);
            if let Some(napi) = self.napi_ref() {
                napi.schedule();
            }
            IrqReturn::Handled
        }

        /// MSI-X vector 1 (TXQ0): auto-cleared by `EIAC` and auto-masked by `CTRL_EXT.EIAME`.
        fn isr_msix_tx(&self) -> IrqReturn {
            self.irqs.fetch_add(1, Ordering::Relaxed);
            self.pending_icr.fetch_or(icr::TXQ0, Ordering::AcqRel);
            if let Some(napi) = self.napi_ref() {
                napi.schedule();
            }
            IrqReturn::Handled
        }

        /// MSI-X OTHER vector (link/misc, or TXQ0+OTHER when 2 vectors allocated).
        fn isr_msix_other(&self) -> IrqReturn {
            let io = self.io();
            let cause = io.read32(reg::ICR);
            // Reading ICR clears all bits; re-trigger any pending auto-cleared queue causes.
            let repost = cause & self.irq_cfg.eiac_mask;
            if repost != 0 {
                io.write32(reg::ICS, repost);
            }
            self.irqs.fetch_add(1, Ordering::Relaxed);
            self.pending_icr
                .fetch_or(cause | icr::OTHER, Ordering::AcqRel);
            if let Some(napi) = self.napi_ref() {
                napi.schedule();
            }
            IrqReturn::Handled
        }

        /// Single-vector MSI (or 1-vector MSI-X) handler.
        fn isr_msi(&self) -> IrqReturn {
            let io = self.io();
            let cause = io.read32(reg::ICR);
            io.write32(reg::IMC, 0xFFFF_FFFF);
            self.irqs.fetch_add(1, Ordering::Relaxed);
            self.pending_icr
                .fetch_or(cause | icr::INT_ASSERTED, Ordering::AcqRel);
            if let Some(napi) = self.napi_ref() {
                napi.schedule();
            }
            IrqReturn::Handled
        }

        /// Shared legacy INTx handler (`ICR.INT_ASSERTED` distinguishes ours).
        fn isr_legacy(&self) -> IrqReturn {
            let io = self.io();
            let cause = io.read32(reg::ICR);
            if cause == 0 || cause == u32::MAX || (cause & icr::INT_ASSERTED) == 0 {
                self.irqs_not_ours.fetch_add(1, Ordering::Relaxed);
                return IrqReturn::None;
            }
            io.write32(reg::IMC, 0xFFFF_FFFF);
            self.irqs.fetch_add(1, Ordering::Relaxed);
            self.pending_icr.fetch_or(cause, Ordering::AcqRel);
            if let Some(napi) = self.napi_ref() {
                napi.schedule();
            }
            IrqReturn::Handled
        }

        fn poll(&self, budget: usize) -> usize {
            let dev = self.netdev();
            let cause = self.pending_icr.swap(0, Ordering::AcqRel);
            if cause & icr::LSC != 0
                && let Some(d) = dev.as_ref()
            {
                self.update_carrier(d);
            }
            // Batch 16 SKBs (256 B) to keep the NAPI RX stack shallow.
            const RX_BATCH: usize = 16;
            let mut frames: [Option<Skb>; RX_BATCH] = [const { None }; RX_BATCH];
            let mut work = 0usize;
            if let Some(d) = dev.as_ref() {
                self.clean_tx(d.borrow());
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
                && self.rearm(dev.as_ref())
            {
                napi.schedule();
            }
            drop(dev);
            work
        }

        fn rearm(&self, dev: Option<&NetDevRef>) -> bool {
            let rx = self.rx.lock();
            if rx.as_ref().is_none_or(|r| r.napi_off) {
                return false;
            }
            if !dev.is_some_and(NetDevRef::is_running) {
                return false;
            }
            let io = self.io();
            enable_irqs_raw(&io, self.chip, self.irq_cfg);
            if self.pending_icr.load(Ordering::SeqCst) != 0 {
                disable_irqs_raw(&io, self.chip.has_msix);
                return true;
            }
            false
        }

        fn open(&self, nd: NetDevBorrow) -> ModResult<()> {
            let io = self.io();
            if !self.hw.lock().prepare(&io) {
                return Err(EIO);
            }
            let (rx_dma, rx_bytes, rx_slots) = {
                let mut rx = self.rx.lock();
                let rx = rx.as_mut().ok_or(ENODEV)?;
                rx.reset_descriptors();
                rx.napi_off = false;
                (rx.dma_addr_raw(), rx.byte_len(), rx.len())
            };
            let (tx_dma, tx_bytes) = {
                let mut tx = self.tx.lock();
                let tx = tx.as_mut().ok_or(ENODEV)?;
                let (dma, len) = tx.reset(HwState::tx_fifo_limit(&io));
                (dma.raw(), len)
            };
            self.pci().enable_bus_master();
            {
                let hw = self.hw.lock();
                hw.hw_start(&io, rx_dma, rx_bytes, rx_slots, tx_dma, tx_bytes);
            }
            // The ring is empty: nothing to restart for
            let _ = self.set_link(nd, decode_status_link(io.read32(reg::STATUS)).up);
            // Look at the link again once polling (Linux
            // e1000e_trigger_lsc): a change after the read above may have
            // been acknowledged by a shared line's ISR before the NAPI could
            // be scheduled. Set before the enable, so that no cause an ISR
            // adds after it is lost
            self.pending_icr.store(icr::LSC, Ordering::Release);
            if let Some(napi) = self.napi_ref() {
                napi.enable();
                napi.schedule();
            }
            enable_irqs_raw(&io, self.chip, self.irq_cfg);
            Ok(())
        }

        fn stop(&self, dev: NetDevBorrow) {
            if let Some(napi) = self.napi_ref() {
                napi.disable();
            }
            if let Some(rx) = self.rx.lock().as_mut() {
                rx.napi_off = true;
            }
            self.stop_tx();
            let io = self.io();
            self.hw.lock().hw_quiesce(&io);
            // Bus mastering goes off before the skbs do: the reset may have
            // failed, and the device would still read them
            self.pci().disable_device();
            self.purge_tx(dev);
        }

        /// Linux e1000e_set_rx_mode; other unicast addresses than the
        /// first are left to promiscuous mode
        fn set_rx_mode(&self, mode: &RxMode<'_>) {
            let io = self.io();
            let mut hw = self.hw.lock();
            hw.promisc = mode.promisc;
            hw.allmulti = mode.allmulti;
            hw.set_mc_list(&io, mode.mc);
            hw.apply_rx_mode(&io);
        }

        fn free_rings(&self) {
            let rx = self.rx.lock().take();
            drop(rx);
            let tx = self.tx.lock().take();
            drop(tx);
        }
    }

    /// # Safety
    /// Kernel calls with `ctx` from `Arc::into_raw(E1000e)` and owned `skb`.
    unsafe extern "C" fn e1000e_xmit(ctx: *mut c_void, skb: *mut HkSkb) -> i32 {
        // SAFETY: `ctx` points to live `E1000e`.
        let dev = unsafe { &*ctx.cast::<E1000e>() };
        // SAFETY: kernel transfers ownership of `skb`; `Drop` calls `hk_skb_free`.
        let skb = unsafe { Skb::from_raw(skb) };
        match dev.transmit(skb) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    /// # Safety
    /// Kernel calls with `ctx` from `Arc::into_raw(E1000e)` and live `dev`.
    unsafe extern "C" fn e1000e_open(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
        // SAFETY: `ctx` points to live `E1000e`.
        let d = unsafe { &*ctx.cast::<E1000e>() };
        // SAFETY: `dev` is live during `open`.
        let nd = unsafe { NetDevBorrow::from_raw(dev) };
        match d.open(nd) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    /// # Safety
    /// Kernel calls with `ctx` from `Arc::into_raw(E1000e)` and live `dev`.
    unsafe extern "C" fn e1000e_stop(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
        // SAFETY: `ctx` points to live `E1000e`.
        let d = unsafe { &*ctx.cast::<E1000e>() };
        // SAFETY: `dev` is live during `stop`.
        d.stop(unsafe { NetDevBorrow::from_raw(dev) });
        0
    }

    /// # Safety
    /// Kernel calls with `ctx` from `Arc::into_raw(E1000e)`.
    unsafe extern "C" fn e1000e_set_rx_mode(ctx: *mut c_void, mode: *const HkRxMode) {
        // SAFETY: `ctx` points to live `E1000e`.
        let d = unsafe { &*ctx.cast::<E1000e>() };
        // SAFETY: `mode` is live for this call.
        d.set_rx_mode(&unsafe { RxMode::from_raw(mode) });
    }

    /// # Safety
    /// Kernel calls with `ctx` from `Arc::into_raw(E1000e)` and writable `out`.
    unsafe extern "C" fn e1000e_ethtool(ctx: *mut c_void, out: *mut HkEthtoolInfo) {
        // SAFETY: `ctx` points to live `E1000e`.
        let d = unsafe { &*ctx.cast::<E1000e>() };
        let link = decode_status_link(d.io().read32(reg::STATUS));
        let modes = ethtool::link_mode::BIT_10BASE_T_HALF
            | ethtool::link_mode::BIT_10BASE_T_FULL
            | ethtool::link_mode::BIT_100BASE_T_HALF
            | ethtool::link_mode::BIT_100BASE_T_FULL
            | ethtool::link_mode::BIT_1000BASE_T_FULL
            | ethtool::link_mode::BIT_AUTONEG
            | ethtool::link_mode::BIT_TP;
        let mut info = ethtool::info_default("e1000e");
        info.has_link_settings = true;
        info.speed = link.speed.unwrap_or(ethtool::SPEED_UNKNOWN);
        info.duplex = if !link.up {
            ethtool::DUPLEX_UNKNOWN
        } else if link.full_duplex {
            ethtool::DUPLEX_FULL
        } else {
            ethtool::DUPLEX_HALF
        };
        info.port = ethtool::PORT_TP;
        info.autoneg = ethtool::AUTONEG_ENABLE;
        info.supported = modes;
        info.advertising = modes;
        info.has_ring = true;
        info.has_msglevel = true;
        info.msglevel = ethtool::MSG_DRV_PROBE_LINK;
        info.ring = HkEthtoolRing {
            rx_max_pending: 4096,
            tx_max_pending: 4096,
            rx_pending: RING_SIZE as u32,
            tx_pending: TX_RING_SIZE as u32,
        };
        // SAFETY: `out` is a valid writable `HkEthtoolInfo`.
        unsafe { *out = info };
    }

    /// # Safety
    /// Kernel calls under RTNL right before publishing `dev`.
    unsafe extern "C" fn e1000e_post_alloc(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
        // SAFETY: `ctx` points to live `E1000e`.
        let d = unsafe { &*ctx.cast::<E1000e>() };
        // SAFETY: `dev` is a live `Arc<NetDevice>`.
        let nd = unsafe { NetDevBorrow::from_raw(dev) };
        let Some(weak) = nd.downgrade() else {
            return ENOMEM;
        };
        if decode_status_link(d.io().read32(reg::STATUS)).up {
            nd.carrier_on();
        } else {
            nd.carrier_off();
        }
        *d.netdev.lock() = Some(weak);
        0
    }

    /// # Safety
    /// Kernel calls once when `ModNetDevOps` drops.
    unsafe extern "C" fn e1000e_drop_ops_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Arc::into_raw` in `e1000e_setup`.
            unsafe { drop(Arc::from_raw(ctx.cast::<E1000e>())) };
        }
    }

    struct E1000eBound {
        netdev: SpinLock<Option<NetDevRegistration>>,
        device: Arc<E1000e>,
        irq: SpinLock<Option<IrqSlot>>,
    }

    impl E1000eBound {
        fn shutdown(&self) {
            let name = self
                .netdev
                .lock()
                .as_ref()
                .map(NetDevRegistration::name)
                .unwrap_or_default();
            let polls = self.device.napi_ref().map_or(0, NapiHandle::polls);
            printkln!(
                "e1000e: {} irqs={} not_ours={} napi_polls={}",
                name,
                self.device.irqs.load(Ordering::Relaxed),
                self.device.irqs_not_ours.load(Ordering::Relaxed),
                polls,
            );
            disable_irqs_raw(&self.device.io(), self.device.chip.has_msix);
        }

        fn remove(&self) {
            let nd = self.netdev.lock().take();
            if let Some(mut nd) = nd {
                nd.unregister();
            }
            let d = &self.device;
            let off = d.rx.lock().as_ref().is_none_or(|r| r.napi_off);
            if !off && let Some(napi) = d.napi_ref() {
                napi.disable();
            }
            {
                let io = d.io();
                let hw = d.hw.lock();
                hw.hw_quiesce(&io);
            }
            // Drop IRQ handlers BEFORE releasing IRQ vectors, NAPI, and DMA rings.
            let slot = self.irq.lock().take();
            if let Some(slot) = slot {
                drop(slot.handlers);
                drop(slot._vectors);
            }
            let napi_ptr = d.napi.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !napi_ptr.is_null() {
                // SAFETY: `napi_ptr` came from `Box::into_raw`; IRQ freed & NAPI disabled.
                unsafe { drop(Box::from_raw(napi_ptr)) };
            }
            let weak = d.netdev.lock().take();
            drop(weak);
            d.pci().disable_device();
            d.free_rings();
        }
    }

    fn to_irq_mode(mode: PciIrqMode) -> IrqMode {
        match mode {
            PciIrqMode::Msix => IrqMode::Msix,
            PciIrqMode::Msi => IrqMode::Msi,
            PciIrqMode::Legacy => IrqMode::Legacy,
        }
    }

    fn irq_mode_str(mode: IrqMode) -> &'static str {
        match mode {
            IrqMode::Msix => "MSI-X",
            IrqMode::Msi => "MSI",
            IrqMode::Legacy => "INTx",
        }
    }

    fn request_irq_handlers(
        vectors: &PciIrqVectors,
        device: &Arc<E1000e>,
        cfg: IrqConfig,
    ) -> ModResult<Vec<PciIrqHandler>> {
        let mut handlers = Vec::new();
        handlers
            .try_reserve_exact(cfg.num_vectors.max(1))
            .map_err(|_| ENOMEM)?;
        match cfg.mode {
            IrqMode::Msix if cfg.num_vectors >= 3 => {
                let d0 = Arc::clone(device);
                handlers.push(vectors.request(0, move |_irq| d0.isr_msix_rx())?);
                let d1 = Arc::clone(device);
                handlers.push(vectors.request(1, move |_irq| d1.isr_msix_tx())?);
                let d2 = Arc::clone(device);
                handlers.push(vectors.request(2, move |_irq| d2.isr_msix_other())?);
            }
            IrqMode::Msix if cfg.num_vectors == 2 => {
                let d0 = Arc::clone(device);
                handlers.push(vectors.request(0, move |_irq| d0.isr_msix_rx())?);
                let d1 = Arc::clone(device);
                handlers.push(vectors.request(1, move |_irq| d1.isr_msix_other())?);
            }
            IrqMode::Msix | IrqMode::Msi => {
                let d0 = Arc::clone(device);
                handlers.push(vectors.request(0, move |_irq| d0.isr_msi())?);
            }
            IrqMode::Legacy => {
                let d0 = Arc::clone(device);
                handlers.push(vectors.request(0, move |_irq| d0.isr_legacy())?);
            }
        }
        Ok(handlers)
    }

    fn e1000e_setup(
        pdev_ref: DeviceRef,
        pci: PciDev,
        chip: ChipInfo,
        mmio_phys: u64,
        mmio_len: usize,
    ) -> ModResult<E1000eBound> {
        // SAFETY: validated BAR0 MMIO region of this Intel e1000e PCI function.
        let Some(regs) = (unsafe { IoRemap::new(mmio_phys, mmio_len) }) else {
            printkln!("e1000e: failed to ioremap BAR0 ({:#x})", mmio_phys);
            return Err(ENODEV);
        };
        let flash = if chip.family == crate::regs::MacFamily::PchLpt
            && pci.bar_is_mmio(1)
            && pci.bar_size(1) >= 0x14
            && let Some(addr) = pci.bar_addr(1).filter(|&addr| addr != 0)
        {
            // SAFETY: BAR1 covers the Lynx Point flash sequencer through FDATA0.
            Some(unsafe { IoRemap::new(addr, 0x14) }.ok_or(ENOMEM)?)
        } else {
            None
        };
        let io = MmioRegIo::new(regs.as_iomem(), flash.as_ref().map(IoRemap::as_iomem));
        if io.read32(reg::STATUS) == u32::MAX {
            printkln!("e1000e: PCI MMIO read failed (0xFFFFFFFF)");
            return Err(EIO);
        }

        let mut hw_state = HwState::new(chip);
        if !hw_state.hw_reset(&io) {
            printkln!("e1000e: reset or PHY initialization failed");
            return Err(EIO);
        }
        let addr = hw_state
            .read_mac(&io)
            .map_or_else(EthAddr::random, EthAddr::Perm);
        let mac = *addr.bytes();
        hw_state.mac = mac;

        let rx_ring = RxRing::alloc(DMA_MASK_64, RING_SIZE)?;
        let tx_ring = TxRing::new(TX_LIMITS)?;

        let irq_vectors = if chip.has_msix {
            pci.alloc_irq_vectors(1, 3, PCI_IRQ_ALL_TYPES)?
        } else {
            pci.alloc_irq_vectors(1, 1, PCI_IRQ_MSI | PCI_IRQ_LEGACY)?
        };
        let irq_mode = to_irq_mode(irq_vectors.mode());
        let num_vecs = irq_vectors.len();
        let irq_cfg = IrqConfig::new(chip, irq_mode, num_vecs);
        hw_state.irq = irq_cfg;
        let irq0 = irq_vectors.irq_vector(0).unwrap_or(0);

        let hw_lock = SleepMutex::try_new(hw_state, 1)?;
        let rx_lock = SpinLock::try_new(Some(rx_ring), 5)?;
        let tx_lock = SpinLock::try_new(Some(tx_ring), 6)?;
        let netdev_weak_lock = SpinLock::try_new(None, 7)?;
        let netdev_slot = SpinLock::try_new(None, 3)?;
        let irq_slot = SpinLock::try_new(None, 4)?;

        let device = try_arc(E1000e {
            pdev: pdev_ref.clone(),
            regs,
            flash,
            chip,
            irq_cfg,
            hw: hw_lock,
            rx: rx_lock,
            tx: tx_lock,
            napi: AtomicPtr::new(core::ptr::null_mut()),
            netdev: netdev_weak_lock,
            pending_icr: AtomicU32::new(0),
            irqs: AtomicU64::new(0),
            irqs_not_ours: AtomicU64::new(0),
        })?;

        let weak_dev = Arc::downgrade(&device);
        let napi_box = try_box(NapiHandle::create(NAPI_POLL_WEIGHT, move |budget| {
            weak_dev.upgrade().map_or(0, |d| d.poll(budget))
        })?)?;
        device
            .napi
            .store(Box::into_raw(napi_box), Ordering::Release);

        let cleanup_napi = |d: &E1000e| {
            let p = d.napi.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !p.is_null() {
                // SAFETY: the NAPI was never enabled; `p` came from `Box::into_raw`.
                unsafe {
                    drop(Box::from_raw(p));
                }
            }
        };

        let irq_handlers = match request_irq_handlers(&irq_vectors, &device, irq_cfg) {
            Ok(h) => h,
            Err(e) => {
                printkln!("e1000e: failed to request IRQ handlers ({})", e);
                cleanup_napi(&device);
                return Err(e);
            }
        };

        let ops = HkNetDevOps {
            ctx: Arc::into_raw(Arc::clone(&device))
                .cast_mut()
                .cast::<c_void>(),
            xmit: e1000e_xmit,
            open: Some(e1000e_open),
            stop: Some(e1000e_stop),
            set_rx_mode: Some(e1000e_set_rx_mode),
            ethtool_info: Some(e1000e_ethtool),
            post_alloc: Some(e1000e_post_alloc),
            drop_ctx: Some(e1000e_drop_ops_ctx),
            mtu: 1500,
            max_mtu: 1500,
            features: if chip.tx_offload() {
                HK_NETIF_F_SG | HK_NETIF_F_HW_CSUM | HK_NETIF_F_TSO
            } else {
                0
            },
            unicast_filter: false,
            set_link: None,
            set_ring: None,
            set_channels: None,
        };
        // SAFETY: `ops` callbacks match `E1000e`; `register_raw` drops `ctx` on failure.
        let netdev = match unsafe {
            NetDevRegistration::register_raw("eth%d", addr, Some(&pdev_ref), true, ops)
        } {
            Ok(nd) => nd,
            Err(e) => {
                device.hw.lock().hw_quiesce(&device.io());
                drop(irq_handlers);
                drop(irq_vectors);
                cleanup_napi(&device);
                return Err(e);
            }
        };

        printkln!(
            "e1000e: {} (Intel {}) at {} MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} IRQ {} ({} x{})",
            netdev.name(),
            chip.name,
            pci.bus_id(),
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
            irq0,
            irq_mode_str(irq_mode),
            num_vecs,
        );

        *netdev_slot.lock() = Some(netdev);
        *irq_slot.lock() = Some(IrqSlot {
            handlers: irq_handlers,
            _vectors: irq_vectors,
        });
        Ok(E1000eBound {
            netdev: netdev_slot,
            device,
            irq: irq_slot,
        })
    }

    /// # Safety
    /// Kernel PCI bus invokes `probe` on a matching `dev`.
    unsafe extern "C" fn e1000e_pci_probe(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        let slot = match try_box(MaybeUninit::<E1000eBound>::uninit()) {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `dev` is a live PCI `HkDevice`.
        let pci = unsafe { PciDev::from_raw(dev) };
        // SAFETY: `dev` is a live `Arc<Device>`.
        let Some(pdev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
            return ENODEV;
        };

        let Some(chip) = identify_device(pci.device_id()) else {
            return ENODEV;
        };
        if !pci.bar_is_mmio(0) {
            printkln!("e1000e: BAR0 is not MMIO on {}", pci.bus_id());
            return ENODEV;
        }
        let Some(mmio_phys) = pci.bar_addr(0).filter(|&a| a != 0) else {
            printkln!("e1000e: BAR0 unassigned on {}", pci.bus_id());
            return ENODEV;
        };
        let raw_size = pci.bar_size(0);
        let mmio_len = usize::try_from(raw_size)
            .unwrap_or(BAR0_MAX_MAP)
            .min(BAR0_MAX_MAP);
        if mmio_len < BAR0_MIN_SIZE {
            printkln!(
                "e1000e: BAR0 too small ({:#x}) on {}",
                raw_size,
                pci.bus_id()
            );
            return ENODEV;
        }

        pci.enable_memory_space();
        pci.disable_device();

        let bound = match e1000e_setup(pdev_ref, pci, chip, mmio_phys, mmio_len) {
            Ok(b) => b,
            Err(e) => {
                pci.disable_device();
                return e;
            }
        };
        let boxed = Box::write(slot, bound);
        // SAFETY: `bound_out` is a valid writable output pointer from PCI probe.
        unsafe { *bound_out = Box::into_raw(boxed).cast::<c_void>() };
        0
    }

    /// # Safety
    /// `bound` came from `e1000e_pci_probe`.
    unsafe extern "C" fn e1000e_pci_remove(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` points to live `E1000eBound`.
            unsafe { &*bound.cast::<E1000eBound>() }.remove();
        }
    }

    /// # Safety
    /// `bound` came from `e1000e_pci_probe`.
    unsafe extern "C" fn e1000e_pci_shutdown(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` points to live `E1000eBound`.
            unsafe { &*bound.cast::<E1000eBound>() }.shutdown();
        }
    }

    /// # Safety
    /// `bound` came from `Box::into_raw(E1000eBound)` in `e1000e_pci_probe`.
    unsafe extern "C" fn e1000e_pci_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: transfers ownership back to drop `E1000eBound`.
            unsafe { drop(Box::from_raw(bound.cast::<E1000eBound>())) };
        }
    }

    static DRIVER: AtomicPtr<PciDriver> = AtomicPtr::new(core::ptr::null_mut());

    extern "C" fn e1000e_init() -> i32 {
        static IDS: [PciId; 20] = [
            PciId::device(VENDOR_INTEL, dev_id::I82574L),
            PciId::device(VENDOR_INTEL, dev_id::I82574LA),
            PciId::device(VENDOR_INTEL, dev_id::I82571EB_COPPER),
            PciId::device(VENDOR_INTEL, dev_id::I82571EB_QUAD_COPPER_LP),
            PciId::device(VENDOR_INTEL, dev_id::I82572EI_COPPER),
            PciId::device(VENDOR_INTEL, dev_id::I82572EI_FIBER),
            PciId::device(VENDOR_INTEL, dev_id::I82572EI),
            PciId::device(VENDOR_INTEL, dev_id::I82573E),
            PciId::device(VENDOR_INTEL, dev_id::I82573E_IAMT),
            PciId::device(VENDOR_INTEL, dev_id::I82573L),
            PciId::device(VENDOR_INTEL, dev_id::PCH_LPT_I217_LM),
            PciId::device(VENDOR_INTEL, dev_id::PCH_LPT_I217_V),
            PciId::device(VENDOR_INTEL, dev_id::PCH_LPTLP_I218_V),
            PciId::device(VENDOR_INTEL, dev_id::PCH_LPTLP_I218_LM),
            PciId::device(VENDOR_INTEL, dev_id::PCH_I218_LM2),
            PciId::device(VENDOR_INTEL, dev_id::PCH_I218_V2),
            PciId::device(VENDOR_INTEL, dev_id::PCH_SPT_I219_LM2),
            PciId::device(VENDOR_INTEL, dev_id::PCH_SPT_I219_V2),
            PciId::device(VENDOR_INTEL, dev_id::PCH_SPT_I219_LM4),
            PciId::device(VENDOR_INTEL, dev_id::PCH_SPT_I219_V4),
        ];
        let ops = HkDriverOps {
            ctx: core::ptr::null_mut(),
            probe: e1000e_pci_probe,
            remove: Some(e1000e_pci_remove),
            shutdown: Some(e1000e_pci_shutdown),
            drop_bound: Some(e1000e_pci_drop_bound),
            drop_ctx: None,
        };
        // SAFETY: callbacks match `E1000eBound`.
        let drv = match unsafe { PciDriver::register_raw("e1000e", Some("e1000e"), &IDS, ops) } {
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

    extern "C" fn e1000e_exit() {
        let p = DRIVER.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw` in `e1000e_init`.
            unsafe { drop(Box::from_raw(p)) };
        }
    }

    hk_mod::define_module! {
        name: "e1000e",
        license: "MIT",
        description: "Intel PCIe Gigabit Ethernet driver (82574L/82571-82573/I217-I219)",
        alias: "pci:v00008086d000010D3sv*sd*bc*sc*i*",
        alias: "pci:v00008086d000010F6sv*sd*bc*sc*i*",
        alias: "pci:v00008086d0000105Esv*sd*bc*sc*i*",
        alias: "pci:v00008086d000010BCsv*sd*bc*sc*i*",
        alias: "pci:v00008086d0000107Dsv*sd*bc*sc*i*",
        alias: "pci:v00008086d0000107Esv*sd*bc*sc*i*",
        alias: "pci:v00008086d000010B9sv*sd*bc*sc*i*",
        alias: "pci:v00008086d0000108Bsv*sd*bc*sc*i*",
        alias: "pci:v00008086d0000108Csv*sd*bc*sc*i*",
        alias: "pci:v00008086d0000109Asv*sd*bc*sc*i*",
        alias: "pci:v00008086d0000153Asv*sd*bc*sc*i*",
        alias: "pci:v00008086d0000153Bsv*sd*bc*sc*i*",
        alias: "pci:v00008086d00001559sv*sd*bc*sc*i*",
        alias: "pci:v00008086d0000155Asv*sd*bc*sc*i*",
        alias: "pci:v00008086d000015A0sv*sd*bc*sc*i*",
        alias: "pci:v00008086d000015A1sv*sd*bc*sc*i*",
        alias: "pci:v00008086d000015B7sv*sd*bc*sc*i*",
        alias: "pci:v00008086d000015B8sv*sd*bc*sc*i*",
        alias: "pci:v00008086d000015D7sv*sd*bc*sc*i*",
        alias: "pci:v00008086d000015D8sv*sd*bc*sc*i*",
        init: e1000e_init,
        exit: Some(e1000e_exit),
    }
}
