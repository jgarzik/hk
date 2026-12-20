//! Loadable Realtek PCIe/PCI Gigabit Ethernet Driver (`r8169.ko`, Linux
//! `drivers/net/ethernet/realtek/r8169_main.c`).
//!
//! Targets RTL8168g/8111g (Dell OptiPlex 3020) and the broader RTL8169/8168/8101
//! family. Uses MMIO BAR discovery (BAR2 on PCIe RTL8168g+, BAR1 on older
//! RTL8169s/8168b), 64-bit coherent DMA descriptor rings (256 RX / 256 TX slots)
//! with 2 KiB bounce buffers, MSI-X -> MSI -> INTx interrupt fallback, optional
//! `rtl_nic/*.fw` PHY microcode loading via `firmware_request_nowarn`, and NAPI
//! polling in `softnet/N`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod desc;
pub mod fw;
pub mod phy;
pub mod regs;

#[cfg(test)]
mod tests;

#[cfg(not(test))]
mod driver {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::ffi::c_void;
    use core::mem::MaybeUninit;
    use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

    use hk_mod::dev::DeviceRef;
    use hk_mod::dma::{IoRemap, wmb};
    use hk_mod::drv_abi::{
        HkDevice, HkDriverOps, HkEthtoolInfo, HkEthtoolRing, HkNetDev, HkNetDevOps, HkRxMode, HkSkb,
    };
    use hk_mod::err::{EIO, ENODEV, ENOMEM, ModResult};
    use hk_mod::firmware::firmware_request_nowarn;
    use hk_mod::irq::IrqReturn;
    use hk_mod::net::{
        EthAddr, NAPI_POLL_WEIGHT, NET_SKB_PAD, NapiHandle, NetDevBorrow, NetDevRef,
        NetDevRegistration, NetDevWeak, RxMode, Sent, Skb, ethtool,
    };
    use hk_mod::pci::{
        PCI_IRQ_ALL_TYPES, PCI_IRQ_LEGACY, PciDev, PciDriver, PciId, PciIrqHandler, PciIrqMode,
        PciIrqVectors,
    };
    use hk_mod::sync::{SleepMutex, SpinLock};
    use hk_mod::{printkln, try_arc, try_box};

    use crate::desc::{RING_SIZE, RxOutcome, RxRing, TxRing};
    use crate::fw::ParsedFirmware;
    use crate::phy::{HwState, MC_ALL, mc_filter, read_link_info};
    use crate::regs::{
        DEVICE_0E10, DEVICE_2502, DEVICE_2600, DEVICE_3000, DEVICE_5000, DEVICE_8129, DEVICE_8136,
        DEVICE_8161, DEVICE_8162, DEVICE_8167, DEVICE_8168, DEVICE_8169, DEVICE_AT_C107,
        DEVICE_DLINK_4300, DEVICE_DLINK_4302, DEVICE_USR_0116, MacVersion, MmioRegIo,
        REGS_MIN_SIZE, RegIo, VENDOR_AT, VENDOR_DLINK, VENDOR_REALTEK, VENDOR_USR, config,
        extract_xid, identify_chip, intr, reg, tppoll,
    };

    const DMA_MASK_32: u64 = 0xFFFF_FFFF;
    const DMA_MASK_64: u64 = u64::MAX;
    const MAX_MMIO_MAP: usize = 64 * 1024;

    struct IrqSlot {
        handler: PciIrqHandler,
        _vectors: PciIrqVectors,
    }

    struct R8169 {
        pdev: DeviceRef,
        regs: IoRemap,
        mac: [u8; 6],
        supports_gmii: bool,
        irq_mask: u16,
        is_8169: bool,
        fw: Option<ParsedFirmware>,
        /// Thread-context hardware config/PHY/OCP/ERI state (`SleepMutex` class 1).
        hw: SleepMutex<HwState>,
        /// Coherent RX descriptor ring (`SpinLock` class 5).
        rx: SpinLock<Option<RxRing>>,
        /// Coherent TX descriptor ring (`SpinLock` class 6).
        tx: SpinLock<Option<TxRing>>,
        /// Lock-free pointer to owned `Box<NapiHandle>` set before requesting
        /// the IRQ handler and taken/freed on `remove` after IRQ teardown.
        napi: AtomicPtr<NapiHandle>,
        /// Weak reference to the registered `NetDevice` (`SpinLock` class 7).
        netdev: SpinLock<Option<NetDevWeak>>,
        pending_isr: AtomicU32,
        irqs: AtomicU64,
        irqs_not_ours: AtomicU64,
    }

    impl R8169 {
        fn pci(&self) -> PciDev {
            // SAFETY: `self.pdev` owns a live PCI `DeviceRef`.
            unsafe { PciDev::from_raw(self.pdev.as_ptr()) }
        }

        #[inline]
        fn io(&self) -> MmioRegIo {
            MmioRegIo::new(self.regs.as_iomem())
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

        #[inline]
        fn doorbell_tx(&self) {
            wmb();
            self.io().write8(reg::TPPOLL, tppoll::NPQ);
        }

        fn transmit(&self, skb: &Skb) -> ModResult<()> {
            let mut tx = self.tx.lock();
            let tx = tx.as_mut().ok_or(ENODEV)?;
            tx.submit(skb.data())?;
            self.doorbell_tx();
            Ok(())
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
            let mut processed = 0usize;
            while processed < limit {
                let idx = rx.next;
                match rx.peek() {
                    RxOutcome::Pending => break,
                    RxOutcome::Error { .. } => {
                        dev.inc_rx_errors();
                        rx.advance_and_repost();
                    }
                    RxOutcome::Dropped { .. } => {
                        dev.inc_rx_dropped();
                        rx.advance_and_repost();
                    }
                    RxOutcome::Packet {
                        frame_len,
                        multicast,
                        ..
                    } => {
                        match Skb::alloc(NET_SKB_PAD + 2, frame_len, true) {
                            Some(mut skb) => {
                                if let Some(dst) = skb.put_mut(frame_len) {
                                    rx.bufs[idx].copy_to_slice(0, dst);
                                    dev.rx_packet(frame_len);
                                    if multicast || (dst[0] & 1 != 0) {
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
                        rx.advance_and_repost();
                    }
                }
                processed += 1;
            }
            processed
        }

        fn update_carrier(&self, dev: &NetDevRef) {
            let link = read_link_info(&self.io());
            if link.up != dev.carrier_ok() {
                if link.up {
                    dev.carrier_on();
                } else {
                    dev.carrier_off();
                }
                if link.up {
                    printkln!(
                        "r8169: {} link up ({} Mbps, {} duplex)",
                        dev.name(),
                        link.speed.unwrap_or(0),
                        if link.full_duplex { "full" } else { "half" }
                    );
                } else {
                    printkln!("r8169: {} link down", dev.name());
                }
            }
        }

        fn isr(&self) -> IrqReturn {
            let io = self.io();
            let status = io.read16(reg::ISR);
            if status == intr::ALL || (status & self.irq_mask) == 0 {
                self.irqs_not_ours.fetch_add(1, Ordering::Relaxed);
                return IrqReturn::None;
            }
            self.irqs.fetch_add(1, Ordering::Relaxed);
            io.write16(reg::IMR, 0);
            io.write16(reg::ISR, status);
            self.pending_isr
                .fetch_or(u32::from(status), Ordering::AcqRel);
            if let Some(napi) = self.napi_ref() {
                napi.schedule();
            }
            IrqReturn::Handled
        }

        /// Take back what the device has sent (Linux rtl_tx)
        fn clean_tx(&self) -> Sent {
            let mut tx = self.tx.lock();
            let Some(tx) = tx.as_mut() else {
                return Sent::default();
            };
            // Linux 8168 burst quirk: re-kick NPQ if more TX descriptors
            // remain queued after reclaiming a completed batch.
            if tx.reclaim() > 0 && tx.pending() > 0 {
                self.doorbell_tx();
            }
            tx.take_sent()
        }

        fn poll(&self, budget: usize) -> usize {
            let dev = self.netdev();
            let isr = self.pending_isr.swap(0, Ordering::AcqRel) as u16;
            if isr & intr::LINK_CHG != 0
                && let Some(d) = dev.as_ref()
            {
                self.update_carrier(d);
            }
            if isr & intr::SYS_ERR != 0 && self.is_8169 {
                printkln!("r8169: PCI system error (ISR={:#06x})", isr);
            }
            let sent = self.clean_tx();

            // Batch 16 SKBs (256 B) to keep the NAPI RX stack shallow.
            const RX_BATCH: usize = 16;
            let mut frames: [Option<Skb>; RX_BATCH] = [const { None }; RX_BATCH];
            let mut work = 0usize;
            if let Some(d) = dev.as_ref() {
                d.borrow().tx_sent(sent);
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

            if work < budget {
                // Clear RX overflow/FIFO overflow after descriptors are reposted.
                self.io()
                    .write16(reg::ISR, intr::RX_OVERFLOW | intr::RX_FIFO_OVER);
                if let Some(napi) = self.napi_ref()
                    && napi.complete_done(work)
                    && self.rearm(dev.as_ref())
                {
                    napi.schedule();
                }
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
            io.write16(reg::IMR, self.irq_mask);
            if self.pending_isr.load(Ordering::SeqCst) != 0 {
                io.write16(reg::IMR, 0);
                return true;
            }
            false
        }

        fn open(&self, nd: NetDevBorrow) -> ModResult<()> {
            let io = self.io();
            if !self.hw.lock().hw_reset(&io) {
                return Err(EIO);
            }
            let rx_dma = {
                let mut rx = self.rx.lock();
                let rx = rx.as_mut().ok_or(ENODEV)?;
                rx.reset_descriptors();
                rx.dma_addr_raw()
            };
            let tx_dma = {
                let mut tx = self.tx.lock();
                let tx = tx.as_mut().ok_or(ENODEV)?;
                tx.reset_descriptors();
                tx.dma_addr_raw()
            };
            {
                let mut hw = self.hw.lock();
                hw.write_mac(&io, self.mac);
                if let Err(e) = hw.init_phy(&io, self.fw.as_ref()) {
                    printkln!("r8169: PHY configuration failed ({:?})", e);
                    return Err(EIO);
                }
                if !hw.prepare_mac(&io, rx_dma, tx_dma) {
                    printkln!("r8169: PCIe PHY configuration timed out");
                    return Err(EIO);
                }
                self.pci().enable_bus_master();
                hw.hw_start(&io);
            }
            let link = read_link_info(&io);
            if link.up {
                nd.carrier_on();
            } else {
                nd.carrier_off();
            }
            if let Some(rx) = self.rx.lock().as_mut() {
                rx.napi_off = false;
            }
            // Look at the link again once polling: a change after the read
            // above may have been acknowledged by a shared line's ISR before
            // the NAPI could be scheduled. Set before the enable, so that no
            // cause an ISR adds after it is lost
            self.pending_isr
                .store(u32::from(intr::LINK_CHG), Ordering::Release);
            if let Some(napi) = self.napi_ref() {
                napi.enable();
                napi.schedule();
            }
            io.write16(reg::IMR, self.irq_mask);
            Ok(())
        }

        fn stop(&self, dev: NetDevBorrow) {
            if let Some(napi) = self.napi_ref() {
                napi.disable();
            }
            if let Some(rx) = self.rx.lock().as_mut() {
                rx.napi_off = true;
            }
            let io = self.io();
            self.hw.lock().hw_quiesce(&io);
            self.pci().disable_device();
            let sent = self.tx.lock().as_mut().map(TxRing::take_sent);
            dev.tx_sent(sent.unwrap_or_default());
        }

        fn set_rx_mode(&self, mode: &RxMode<'_>) {
            let io = self.io();
            let running = self.netdev().is_some_and(|d| d.is_running());
            let mut hw = self.hw.lock();
            hw.promisc = mode.promisc;
            // Ver35 cannot filter by group (Linux rtl_set_rx_mode)
            let all = mode.allmulti || hw.mac_version == MacVersion::Ver35;
            hw.mc_filter = if mode.promisc || all {
                MC_ALL
            } else {
                mc_filter(mode.mc)
            };
            if running {
                hw.apply_rx_mode(&io, hw.mc_filter);
            }
        }

        fn free_rings(&self) {
            let rx = self.rx.lock().take();
            drop(rx);
            let tx = self.tx.lock().take();
            drop(tx);
        }
    }

    /// # Safety
    /// Kernel calls with `ctx` from `Arc::into_raw(R8169)` and owned `skb`.
    unsafe extern "C" fn r8169_xmit(ctx: *mut c_void, skb: *mut HkSkb) -> i32 {
        // SAFETY: `ctx` points to live `R8169`.
        let dev = unsafe { &*ctx.cast::<R8169>() };
        // SAFETY: kernel transfers ownership of `skb`; `Drop` calls `hk_skb_free`.
        let skb = unsafe { Skb::from_raw(skb) };
        match dev.transmit(&skb) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    /// # Safety
    /// Kernel calls with `ctx` from `Arc::into_raw(R8169)` and live `dev`.
    unsafe extern "C" fn r8169_open(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
        // SAFETY: `ctx` points to live `R8169`.
        let d = unsafe { &*ctx.cast::<R8169>() };
        // SAFETY: `dev` is live during `open`.
        let nd = unsafe { NetDevBorrow::from_raw(dev) };
        match d.open(nd) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    /// # Safety
    /// Kernel calls with `ctx` from `Arc::into_raw(R8169)` and live `dev`.
    unsafe extern "C" fn r8169_stop(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
        // SAFETY: `ctx` points to live `R8169`.
        let d = unsafe { &*ctx.cast::<R8169>() };
        // SAFETY: `dev` is live during `stop`.
        d.stop(unsafe { NetDevBorrow::from_raw(dev) });
        0
    }

    /// # Safety
    /// Kernel calls with `ctx` from `Arc::into_raw(R8169)`.
    unsafe extern "C" fn r8169_set_rx_mode(ctx: *mut c_void, mode: *const HkRxMode) {
        // SAFETY: `ctx` points to live `R8169`.
        let d = unsafe { &*ctx.cast::<R8169>() };
        // SAFETY: `mode` is live for this call.
        d.set_rx_mode(&unsafe { RxMode::from_raw(mode) });
    }

    /// # Safety
    /// Kernel calls with `ctx` from `Arc::into_raw(R8169)` and writable `out`.
    unsafe extern "C" fn r8169_ethtool(ctx: *mut c_void, out: *mut HkEthtoolInfo) {
        // SAFETY: `ctx` points to live `R8169`.
        let d = unsafe { &*ctx.cast::<R8169>() };
        let link = read_link_info(&d.io());
        let mut modes = ethtool::link_mode::BIT_10BASE_T_HALF
            | ethtool::link_mode::BIT_10BASE_T_FULL
            | ethtool::link_mode::BIT_100BASE_T_HALF
            | ethtool::link_mode::BIT_100BASE_T_FULL
            | ethtool::link_mode::BIT_AUTONEG
            | ethtool::link_mode::BIT_TP;
        if d.supports_gmii {
            modes |= ethtool::link_mode::BIT_1000BASE_T_FULL;
        }
        let mut info = ethtool::info_default("r8169");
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
        info.ring = HkEthtoolRing {
            rx_max_pending: RING_SIZE as u32,
            tx_max_pending: RING_SIZE as u32,
            rx_pending: RING_SIZE as u32,
            tx_pending: RING_SIZE as u32,
        };
        // SAFETY: `out` is a valid writable `HkEthtoolInfo`.
        unsafe { *out = info };
    }

    /// # Safety
    /// Kernel calls under RTNL right before publishing `dev`.
    unsafe extern "C" fn r8169_post_alloc(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
        // SAFETY: `ctx` points to live `R8169`.
        let d = unsafe { &*ctx.cast::<R8169>() };
        // SAFETY: `dev` is a live `Arc<NetDevice>`.
        let nd = unsafe { NetDevBorrow::from_raw(dev) };
        let Some(weak) = nd.downgrade() else {
            return ENOMEM;
        };
        if read_link_info(&d.io()).up {
            nd.carrier_on();
        } else {
            nd.carrier_off();
        }
        *d.netdev.lock() = Some(weak);
        0
    }

    /// # Safety
    /// Kernel calls once when `ModNetDevOps` drops.
    unsafe extern "C" fn r8169_drop_ops_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Arc::into_raw` in `r8169_setup`.
            unsafe { drop(Arc::from_raw(ctx.cast::<R8169>())) };
        }
    }

    struct R8169Bound {
        netdev: SpinLock<Option<NetDevRegistration>>,
        device: Arc<R8169>,
        irq: SpinLock<Option<IrqSlot>>,
    }

    impl R8169Bound {
        fn shutdown(&self) {
            let name = self.device.netdev().map(|d| d.name()).unwrap_or_default();
            let polls = self.device.napi_ref().map_or(0, NapiHandle::polls);
            printkln!(
                "r8169: {} irqs={} not_ours={} napi_polls={}",
                name,
                self.device.irqs.load(Ordering::Relaxed),
                self.device.irqs_not_ours.load(Ordering::Relaxed),
                polls,
            );
            self.device.io().write16(reg::IMR, 0);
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
            // Drop IRQ handler BEFORE releasing IRQ vectors and DMA rings.
            let slot = self.irq.lock().take();
            if let Some(slot) = slot {
                drop(slot.handler);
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

    /// Select the first usable MMIO BAR (BAR2 on PCIe RTL8168g+, BAR1 on older
    /// RTL8169s/8168b where BAR0 is I/O space).
    fn select_mmio_bar(pci: &PciDev) -> Option<(u32, u64, usize)> {
        for bar in 0..6u32 {
            if !pci.bar_is_mmio(bar) {
                continue;
            }
            let Some(addr) = pci.bar_addr(bar) else {
                continue;
            };
            if addr == 0 {
                continue;
            }
            let raw_size = pci.bar_size(bar);
            let size = usize::try_from(raw_size).unwrap_or(MAX_MMIO_MAP);
            if size >= REGS_MIN_SIZE {
                return Some((bar, addr, size.min(MAX_MMIO_MAP)));
            }
        }
        None
    }

    fn load_optional_firmware(fw_name: Option<&str>) -> Option<ParsedFirmware> {
        let name = fw_name?;
        let Ok(raw) = firmware_request_nowarn(name) else {
            printkln!("r8169: optional firmware {} not present, continuing", name);
            return None;
        };
        match ParsedFirmware::parse(raw.data(), name) {
            Ok(parsed) => {
                printkln!(
                    "r8169: loaded firmware {} (version '{}', {} actions)",
                    name,
                    parsed.version,
                    parsed.actions.len()
                );
                Some(parsed)
            }
            Err(e) => {
                printkln!("r8169: ignoring invalid firmware {} ({:?})", name, e);
                None
            }
        }
    }

    fn irq_mode_str(mode: PciIrqMode) -> &'static str {
        match mode {
            PciIrqMode::Msix => "MSI-X",
            PciIrqMode::Msi => "MSI",
            PciIrqMode::Legacy => "INTx",
        }
    }

    fn r8169_setup(
        pdev_ref: DeviceRef,
        pci: PciDev,
        bar: u32,
        mmio_phys: u64,
        mmio_len: usize,
    ) -> ModResult<R8169Bound> {
        // SAFETY: validated MMIO BAR of this Realtek PCI function.
        let Some(regs) = (unsafe { IoRemap::new(mmio_phys, mmio_len) }) else {
            printkln!("r8169: failed to ioremap BAR{} ({:#x})", bar, mmio_phys);
            return Err(ENODEV);
        };
        let io = MmioRegIo::new(regs.as_iomem());

        let txconfig = io.read32(reg::TCR);
        if txconfig == u32::MAX {
            printkln!("r8169: PCI MMIO read failed (0xFFFFFFFF)");
            return Err(EIO);
        }
        let supports_gmii = pci.device_id() != DEVICE_8136;
        let xid = extract_xid(txconfig);
        let Some(chip) = identify_chip(xid, supports_gmii) else {
            printkln!("r8169: unknown Realtek chip XID {:#05x}", xid);
            return Err(ENODEV);
        };

        let initial_cp = io.read16(reg::CPLUS_CMD);
        let mut hw_state = HwState::new(chip.mac_version, supports_gmii, initial_cp);
        let irq_mask = hw_state.irq_mask;
        let is_8169 = chip.mac_version.is_8169();

        // Disable MSI on legacy RTL8169 PCI chips where MSI is unreliable.
        if is_8169 {
            hw_state.unlock_config(&io);
            let cfg2 = io.read8(reg::CONFIG2);
            io.write8(reg::CONFIG2, cfg2 & !config::CFG2_MSI_ENABLE);
            hw_state.lock_config(&io);
        }

        hw_state.irq_mask_and_ack(&io);
        hw_state.hw_init(&io);
        if !hw_state.hw_reset(&io) {
            printkln!("r8169: MAC reset timed out");
            return Err(EIO);
        }

        let addr = hw_state
            .read_mac(&io)
            .map_or_else(EthAddr::random, EthAddr::Perm);
        let mac = *addr.bytes();
        if matches!(addr, EthAddr::Random(_)) {
            hw_state.write_mac(&io, mac);
        }

        let fw = load_optional_firmware(chip.fw_name);
        if let Err(e) = hw_state.init_phy(&io, fw.as_ref()) {
            printkln!("r8169: initial PHY configuration failed ({:?})", e);
            return Err(EIO);
        }

        let dma_mask = if chip.mac_version.supports_64bit_dma() {
            DMA_MASK_64
        } else {
            DMA_MASK_32
        };
        let rx_ring = RxRing::alloc(dma_mask, RING_SIZE)?;
        let tx_ring = TxRing::alloc(dma_mask, RING_SIZE)?;

        let irq_flags = if chip.mac_version.supports_msi() {
            PCI_IRQ_ALL_TYPES
        } else {
            PCI_IRQ_LEGACY
        };
        let irq_vectors = pci.alloc_irq_vectors(1, 1, irq_flags)?;
        let irq_mode = irq_vectors.mode();
        let irq_num = irq_vectors.irq_vector(0).unwrap_or(0);

        let hw_lock = SleepMutex::try_new(hw_state, 1)?;
        let rx_lock = SpinLock::try_new(Some(rx_ring), 5)?;
        let tx_lock = SpinLock::try_new(Some(tx_ring), 6)?;
        let netdev_weak_lock = SpinLock::try_new(None, 7)?;
        let netdev_slot = SpinLock::try_new(None, 3)?;
        let irq_slot = SpinLock::try_new(None, 4)?;

        let device = try_arc(R8169 {
            pdev: pdev_ref.clone(),
            regs,
            mac,
            supports_gmii,
            irq_mask,
            is_8169,
            fw,
            hw: hw_lock,
            rx: rx_lock,
            tx: tx_lock,
            napi: AtomicPtr::new(core::ptr::null_mut()),
            netdev: netdev_weak_lock,
            pending_isr: AtomicU32::new(0),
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

        let cleanup_napi = |d: &R8169| {
            let p = d.napi.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !p.is_null() {
                // SAFETY: the NAPI was never enabled; `p` came from `Box::into_raw`.
                unsafe {
                    drop(Box::from_raw(p));
                }
            }
        };

        let irq_dev = Arc::clone(&device);
        let irq_handler = match irq_vectors.request(0, move |_irq| irq_dev.isr()) {
            Ok(h) => h,
            Err(e) => {
                printkln!("r8169: failed to request IRQ ({})", e);
                cleanup_napi(&device);
                return Err(e);
            }
        };

        let ops = HkNetDevOps {
            ctx: Arc::into_raw(Arc::clone(&device))
                .cast_mut()
                .cast::<c_void>(),
            xmit: r8169_xmit,
            open: Some(r8169_open),
            stop: Some(r8169_stop),
            set_rx_mode: Some(r8169_set_rx_mode),
            ethtool_info: Some(r8169_ethtool),
            post_alloc: Some(r8169_post_alloc),
            drop_ctx: Some(r8169_drop_ops_ctx),
            mtu: 1500,
            max_mtu: 1500,
            features: 0,
            unicast_filter: false,
            set_link: None,
            set_ring: None,
            set_channels: None,
        };
        // SAFETY: `ops` callbacks match `R8169`; `register_raw` drops `ctx` on failure.
        let netdev = match unsafe {
            NetDevRegistration::register_raw("eth%d", addr, Some(&pdev_ref), true, ops)
        } {
            Ok(nd) => nd,
            Err(e) => {
                device.hw.lock().hw_quiesce(&device.io());
                drop(irq_handler);
                drop(irq_vectors);
                cleanup_napi(&device);
                return Err(e);
            }
        };

        printkln!(
            "r8169: {} ({}, XID {:#05x}) at {} BAR{} MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} IRQ {} ({})",
            netdev.name(),
            chip.name,
            xid,
            pci.bus_id(),
            bar,
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
            irq_num,
            irq_mode_str(irq_mode),
        );

        *netdev_slot.lock() = Some(netdev);
        *irq_slot.lock() = Some(IrqSlot {
            handler: irq_handler,
            _vectors: irq_vectors,
        });
        Ok(R8169Bound {
            netdev: netdev_slot,
            device,
            irq: irq_slot,
        })
    }

    /// # Safety
    /// Kernel PCI bus invokes `probe` on a matching `dev`.
    unsafe extern "C" fn r8169_pci_probe(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        let slot = match try_box(MaybeUninit::<R8169Bound>::uninit()) {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `dev` is a live PCI `HkDevice`.
        let pci = unsafe { PciDev::from_raw(dev) };
        // SAFETY: `dev` is a live `Arc<Device>`.
        let Some(pdev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
            return ENODEV;
        };

        let Some((bar, mmio_phys, mmio_len)) = select_mmio_bar(&pci) else {
            printkln!("r8169: no usable MMIO BAR on {}", pci.bus_id());
            return ENODEV;
        };

        pci.enable_memory_space();
        pci.disable_device();

        let bound = match r8169_setup(pdev_ref, pci, bar, mmio_phys, mmio_len) {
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
    /// `bound` came from `r8169_pci_probe`.
    unsafe extern "C" fn r8169_pci_remove(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` points to live `R8169Bound`.
            unsafe { &*bound.cast::<R8169Bound>() }.remove();
        }
    }

    /// # Safety
    /// `bound` came from `r8169_pci_probe`.
    unsafe extern "C" fn r8169_pci_shutdown(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` points to live `R8169Bound`.
            unsafe { &*bound.cast::<R8169Bound>() }.shutdown();
        }
    }

    /// # Safety
    /// `bound` came from `Box::into_raw(R8169Bound)` in `r8169_pci_probe`.
    unsafe extern "C" fn r8169_pci_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: transfers ownership back to drop `R8169Bound`.
            unsafe { drop(Box::from_raw(bound.cast::<R8169Bound>())) };
        }
    }

    static DRIVER: AtomicPtr<PciDriver> = AtomicPtr::new(core::ptr::null_mut());

    extern "C" fn r8169_init() -> i32 {
        static IDS: [PciId; 16] = [
            PciId::device(VENDOR_REALTEK, DEVICE_2502),
            PciId::device(VENDOR_REALTEK, DEVICE_2600),
            PciId::device(VENDOR_REALTEK, DEVICE_8129),
            PciId::device(VENDOR_REALTEK, DEVICE_8136),
            PciId::device(VENDOR_REALTEK, DEVICE_8161),
            PciId::device(VENDOR_REALTEK, DEVICE_8162),
            PciId::device(VENDOR_REALTEK, DEVICE_8167),
            PciId::device(VENDOR_REALTEK, DEVICE_8168),
            PciId::device(VENDOR_REALTEK, DEVICE_8169),
            PciId::device(VENDOR_REALTEK, DEVICE_3000),
            PciId::device(VENDOR_REALTEK, DEVICE_5000),
            PciId::device(VENDOR_REALTEK, DEVICE_0E10),
            PciId::device(VENDOR_DLINK, DEVICE_DLINK_4300),
            PciId::device(VENDOR_DLINK, DEVICE_DLINK_4302),
            PciId::device(VENDOR_AT, DEVICE_AT_C107),
            PciId::device(VENDOR_USR, DEVICE_USR_0116),
        ];
        let ops = HkDriverOps {
            ctx: core::ptr::null_mut(),
            probe: r8169_pci_probe,
            remove: Some(r8169_pci_remove),
            shutdown: Some(r8169_pci_shutdown),
            drop_bound: Some(r8169_pci_drop_bound),
            drop_ctx: None,
        };
        // SAFETY: callbacks match `R8169Bound`.
        let drv = match unsafe { PciDriver::register_raw("r8169", Some("r8169"), &IDS, ops) } {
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

    extern "C" fn r8169_exit() {
        let p = DRIVER.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw` in `r8169_init`.
            unsafe { drop(Box::from_raw(p)) };
        }
    }

    hk_mod::define_module! {
        name: "r8169",
        license: "MIT",
        description: "Realtek RTL8169/8168/8111/8101 Gigabit Ethernet driver",
        alias: "pci:v000010ECd00002502sv*sd*bc*sc*i*",
        alias: "pci:v000010ECd00002600sv*sd*bc*sc*i*",
        alias: "pci:v000010ECd00008129sv*sd*bc*sc*i*",
        alias: "pci:v000010ECd00008136sv*sd*bc*sc*i*",
        alias: "pci:v000010ECd00008161sv*sd*bc*sc*i*",
        alias: "pci:v000010ECd00008162sv*sd*bc*sc*i*",
        alias: "pci:v000010ECd00008167sv*sd*bc*sc*i*",
        alias: "pci:v000010ECd00008168sv*sd*bc*sc*i*",
        alias: "pci:v000010ECd00008169sv*sd*bc*sc*i*",
        alias: "pci:v000010ECd00003000sv*sd*bc*sc*i*",
        alias: "pci:v000010ECd00005000sv*sd*bc*sc*i*",
        alias: "pci:v000010ECd00000E10sv*sd*bc*sc*i*",
        alias: "pci:v00001186d00004300sv*sd*bc*sc*i*",
        alias: "pci:v00001186d00004302sv*sd*bc*sc*i*",
        alias: "pci:v00001259d0000C107sv*sd*bc*sc*i*",
        alias: "pci:v000016ECd00000116sv*sd*bc*sc*i*",
        init: r8169_init,
        exit: Some(r8169_exit),
    }
}
