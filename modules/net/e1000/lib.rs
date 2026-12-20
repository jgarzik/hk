//! Loadable Intel 82540EM / 82545EM (e1000) Network Driver (`e1000.ko`,
//! Linux `drivers/net/ethernet/intel/e1000/e1000_main.c`).
//!
//! Uses PCI BAR0 MMIO, 32-bit coherent DMA descriptor rings, 2 KiB receive
//! buffers that frames are copied from, transmit from the skbs' own memory
//! with checksum and TCP segmentation offload (`hk-intel-tx`), shareable INTx interrupts, NAPI polling in `softnet/N`, and
//! opaque `Skb` ownership transfer across the kernel/module netdev ABI.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{MaybeUninit, offset_of};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use hk_mod::dev::DeviceRef;
use hk_mod::dma::{DmaBox, DmaRing, IoRemap, wmb};
use hk_mod::drv_abi::{
    HK_NETIF_F_HW_CSUM, HK_NETIF_F_SG, HK_NETIF_F_TSO, HkDevice, HkDriverOps, HkEthtoolInfo,
    HkEthtoolRing, HkNetDev, HkNetDevOps, HkRxMode, HkSkb,
};
use hk_mod::err::{ENODEV, ENOMEM, ModResult};
use hk_mod::irq::{IrqRegistration, IrqReturn};
use hk_mod::net::{
    EthAddr, NAPI_POLL_WEIGHT, NET_SKB_PAD, NapiHandle, NetDevBorrow, NetDevRef,
    NetDevRegistration, NetDevWeak, RxMode, Skb, ethtool, intel_mta,
};
use hk_mod::pci::{PciDev, PciDriver, PciId};
use hk_mod::sync::{SpinLock, msleep};
use hk_mod::{printkln, try_arc, try_box};

use hk_intel_tx::{Frame, Limits, TX_BATCH, TX_RING_SIZE, TxRing};

/// What the 8254x takes
const TX_LIMITS: Limits = Limits {
    dma_mask: DMA_MASK_32,
    // ETH_ZLEN: shorter frames "may get corrupted during padding by HW"
    min_len: 60,
    max_len: MAX_FRAME,
    // Linux E1000_MAX_DATA_PER_TXD
    max_per_txd: 4096,
    is_8254x: true,
};

const VENDOR_INTEL: u16 = 0x8086;
const DEVICE_82540EM: u16 = 0x100E;
const DEVICE_82545EM_COPPER: u16 = 0x100F;
const DMA_MASK_32: u64 = 0xFFFF_FFFF;

mod reg {
    pub const CTRL: u32 = 0x0000;
    pub const STATUS: u32 = 0x0008;
    pub const ICR: u32 = 0x00C0;
    pub const ITR: u32 = 0x00C4;
    pub const ICS: u32 = 0x00C8;
    pub const IMS: u32 = 0x00D0;
    pub const IMC: u32 = 0x00D8;
    pub const RCTL: u32 = 0x0100;
    pub const TCTL: u32 = 0x0400;
    pub const TIPG: u32 = 0x0410;
    pub const RDBAL: u32 = 0x2800;
    pub const RDBAH: u32 = 0x2804;
    pub const RDLEN: u32 = 0x2808;
    pub const RDH: u32 = 0x2810;
    pub const RDT: u32 = 0x2818;
    pub const RDTR: u32 = 0x2820;
    pub const TDBAL: u32 = 0x3800;
    pub const TDBAH: u32 = 0x3804;
    pub const TDLEN: u32 = 0x3808;
    pub const TDH: u32 = 0x3810;
    pub const TDT: u32 = 0x3818;
    pub const MTA: u32 = 0x5200;
    pub const RAL0: u32 = 0x5400;
    pub const RAH0: u32 = 0x5404;
}

mod ctrl {
    pub const ASDE: u32 = 1 << 5;
    pub const SLU: u32 = 1 << 6;
    pub const RST: u32 = 1 << 26;
}

mod status {
    pub const LU: u32 = 1 << 1;
}

mod rctl {
    pub const EN: u32 = 1 << 1;
    /// Unicast and multicast promiscuous
    pub const UPE: u32 = 1 << 3;
    pub const MPE: u32 = 1 << 4;
    pub const BAM: u32 = 1 << 15;
    pub const BSIZE_2048: u32 = 0;
    pub const SECRC: u32 = 1 << 26;
}

mod tctl {
    pub const EN: u32 = 1 << 1;
    pub const PSP: u32 = 1 << 3;
    pub const CT_SHIFT: u32 = 4;
    pub const COLD_SHIFT: u32 = 12;
}

mod int {
    pub const TXDW: u32 = 1 << 0;
    pub const LSC: u32 = 1 << 2;
    pub const RXSEQ: u32 = 1 << 3;
    pub const RXDMT0: u32 = 1 << 4;
    pub const RXO: u32 = 1 << 6;
    pub const RXT0: u32 = 1 << 7;
    pub const ENABLE: u32 = RXT0 | TXDW | RXDMT0 | RXSEQ | LSC | RXO;
}

const RAH_AV: u32 = 1 << 31;
const RX_RING_SIZE: usize = 128;
const BUF_SIZE: usize = 2048;
const MAX_FRAME: usize = 1518;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RxDesc {
    buffer_addr: u64,
    length: u16,
    checksum: u16,
    status: u8,
    errors: u8,
    special: u16,
}

const _: () = assert!(core::mem::size_of::<RxDesc>() == 16);

hk_mod::pod!(RxDesc {
    buffer_addr,
    length,
    checksum,
    status,
    errors,
    special,
});

mod rxd_stat {
    pub const DD: u8 = 1 << 0;
    pub const EOP: u8 = 1 << 1;
}

struct RxRing {
    desc: DmaRing<RxDesc>,
    bufs: Vec<DmaBox>,
    next: usize,
    napi_off: bool,
}

struct E1000 {
    pdev: DeviceRef,
    regs: IoRemap,
    mac: [u8; 6],
    rx: SpinLock<Option<RxRing>>,
    tx: SpinLock<Option<TxRing>>,
    /// Lock-free pointer to owned `Box<NapiHandle>` set before `request_irq`
    /// and taken/freed on `remove` after `irq` is freed.
    napi: AtomicPtr<NapiHandle>,
    netdev: SpinLock<Option<NetDevWeak>>,
    pending_icr: AtomicU32,
    /// Promiscuous mode wanted; written under RTNL
    promisc: AtomicBool,
    allmulti: AtomicBool,
    irqs: AtomicU64,
    irqs_not_ours: AtomicU64,
}

impl E1000 {
    fn pci(&self) -> PciDev {
        // SAFETY: `self.pdev` owns a live PCI `DeviceRef`.
        unsafe { PciDev::from_raw(self.pdev.as_ptr()) }
    }

    fn read_reg(&self, offset: u32) -> u32 {
        self.regs.read32(offset as usize)
    }

    fn write_reg(&self, offset: u32, value: u32) {
        self.regs.write32(offset as usize, value);
    }

    fn read_mac(&self) -> [u8; 6] {
        let ral = self.read_reg(reg::RAL0);
        let rah = self.read_reg(reg::RAH0);
        [
            ral as u8,
            (ral >> 8) as u8,
            (ral >> 16) as u8,
            (ral >> 24) as u8,
            rah as u8,
            (rah >> 8) as u8,
        ]
    }

    fn reset(&self) {
        self.write_reg(reg::IMC, 0xFFFF_FFFF);
        self.write_reg(reg::CTRL, ctrl::RST);
        for _ in 0..100_000 {
            if self.read_reg(reg::CTRL) & ctrl::RST == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        self.write_reg(reg::IMC, 0xFFFF_FFFF);
        let _ = self.read_reg(reg::ICR);
    }

    fn set_mac_filter(&self) {
        let m = self.mac;
        let ral = u32::from_le_bytes([m[0], m[1], m[2], m[3]]);
        let rah = u32::from(m[4]) | (u32::from(m[5]) << 8) | RAH_AV;
        self.write_reg(reg::RAL0, ral);
        self.write_reg(reg::RAH0, rah);
        for i in 0..128 {
            self.write_reg(reg::MTA + i * 4, 0);
        }
    }

    /// Give the device an empty receive ring and turn the receiver on
    /// (Linux e1000_setup_rctl, e1000_configure_rx)
    fn init_rx(&self) {
        let mut rx = self.rx.lock();
        let Some(rx) = rx.as_mut() else { return };
        rx.next = 0;
        for i in 0..RX_RING_SIZE {
            rx.desc.write(
                i,
                RxDesc {
                    buffer_addr: rx.bufs[i].dma_addr().raw(),
                    ..RxDesc::default()
                },
            );
        }
        let phys = rx.desc.dma_addr().raw();
        wmb();
        self.write_reg(reg::RDBAL, phys as u32);
        self.write_reg(reg::RDBAH, (phys >> 32) as u32);
        self.write_reg(reg::RDLEN, rx.desc.byte_len() as u32);
        self.write_reg(reg::RDH, 0);
        self.write_reg(reg::RDT, (RX_RING_SIZE - 1) as u32);
        self.write_reg(reg::RDTR, 0);
        self.write_reg(reg::RCTL, self.rctl());
    }

    /// Receive control with the receiver on, as the mode asks (Linux
    /// e1000_setup_rctl, e1000_set_rx_mode)
    fn rctl(&self) -> u32 {
        let mode = if self.promisc.load(Ordering::Relaxed) {
            rctl::UPE | rctl::MPE
        } else if self.allmulti.load(Ordering::Relaxed) {
            rctl::MPE
        } else {
            0
        };
        rctl::EN | rctl::BAM | rctl::BSIZE_2048 | rctl::SECRC | mode
    }

    /// Filter by `mode` (RTNL held, the device up; Linux
    /// e1000_set_rx_mode). Other unicast addresses than the first are
    /// left to promiscuous mode.
    fn set_rx_mode(&self, mode: &RxMode<'_>) {
        self.promisc.store(mode.promisc, Ordering::Relaxed);
        self.allmulti.store(mode.allmulti, Ordering::Relaxed);
        for (i, v) in (0u32..).zip(intel_mta::<128>(mode.mc)) {
            self.write_reg(reg::MTA + i * 4, v);
        }
        if self.read_reg(reg::RCTL) & rctl::EN != 0 {
            self.write_reg(reg::RCTL, self.rctl());
        }
    }

    /// Give the device an empty transmit ring and turn the transmitter
    /// on (Linux e1000_configure_tx)
    fn init_tx(&self) {
        let mut tx = self.tx.lock();
        let Some(tx) = tx.as_mut() else { return };
        let (dma, len) = tx.reset(TX_LIMITS.max_per_txd);
        let phys = dma.raw();
        wmb();
        self.write_reg(reg::TDBAL, phys as u32);
        self.write_reg(reg::TDBAH, (phys >> 32) as u32);
        self.write_reg(reg::TDLEN, len as u32);
        self.write_reg(reg::TDH, 0);
        self.write_reg(reg::TDT, 0);
        self.write_reg(reg::TIPG, 0x0060_200A);
        self.write_reg(
            reg::TCTL,
            tctl::EN | tctl::PSP | (0x10 << tctl::CT_SHIFT) | (0x40 << tctl::COLD_SHIFT),
        );
    }

    /// The link is `up` or not: the carrier, and whether frames are taken
    /// for transmit. True if it was lost with frames in the ring.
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

    /// Stop the hardware and forget what is in the rings, so that nothing
    /// of now is delivered or sent after the next open (Linux e1000_down)
    fn down(&self, dev: NetDevBorrow) {
        self.write_reg(reg::RCTL, self.read_reg(reg::RCTL) & !rctl::EN);
        self.stop_tx();
        self.write_reg(reg::TCTL, self.read_reg(reg::TCTL) & !tctl::EN);
        // Flush both and let a frame under way finish
        let _ = self.read_reg(reg::STATUS);
        msleep(10);
        if let Some(napi) = self.napi_ref() {
            napi.disable();
        }
        // After the last poll, which may have seen a link
        dev.carrier_off();
        self.mask();
        self.reset();
        self.purge_tx(dev);
        self.pending_icr.store(0, Ordering::Release);
    }

    fn link_up(&self) -> bool {
        self.read_reg(reg::STATUS) & status::LU != 0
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
            // (only freed after `unregister_netdev`, `napi_disable`, and `free_irq`).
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
        self.write_reg(reg::TDT, tail as u32);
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
            dev.tx_sent(sent);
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
        dev.tx_sent(sent.unwrap_or_default());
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
        let mut n = 0usize;
        while n < limit {
            let i = rx.next;
            let st: u8 = rx.desc.read_field(i, offset_of!(RxDesc, status));
            if st & rxd_stat::DD == 0 {
                break;
            }
            rx.desc.sync_for_cpu();
            let len = usize::from(rx.desc.read_field::<u16>(i, offset_of!(RxDesc, length)));
            let errors: u8 = rx.desc.read_field(i, offset_of!(RxDesc, errors));
            if st & rxd_stat::EOP == 0 || errors != 0 || !(14..=MAX_FRAME).contains(&len) {
                dev.inc_rx_errors();
            } else {
                match Skb::alloc(NET_SKB_PAD + 2, len, true) {
                    Some(mut skb) => {
                        if let Some(dst) = skb.put_mut(len) {
                            rx.bufs[i].copy_to_slice(0, dst);
                            dev.rx_packet(len);
                            if dst[0] & 1 != 0 {
                                dev.inc_multicast();
                            }
                            out[*out_n] = Some(skb);
                            *out_n += 1;
                            n += 1;
                        } else {
                            dev.inc_rx_dropped();
                        }
                    }
                    None => dev.inc_rx_dropped(),
                }
            }
            rx.desc.write_field(i, offset_of!(RxDesc, status), 0u8);
            rx.desc.write_field(i, offset_of!(RxDesc, errors), 0u8);
            rx.desc.write_field(i, offset_of!(RxDesc, length), 0u16);
            last = Some(i);
            rx.next = (i + 1) % RX_RING_SIZE;
        }
        if let Some(i) = last {
            wmb();
            self.write_reg(reg::RDT, i as u32);
        }
        n
    }

    fn handle_link_change(&self) {
        let Some(dev) = self.netdev() else { return };
        let up = self.link_up();
        if up == dev.carrier_ok() {
            return;
        }
        printkln!(
            "e1000: {} link {}",
            dev.name(),
            if up { "up" } else { "down" }
        );
        if self.set_link(dev.borrow(), up) {
            dev.borrow().restart();
        }
    }

    fn isr(&self) -> IrqReturn {
        let icr = self.read_reg(reg::ICR);
        if icr == 0 {
            self.irqs_not_ours.fetch_add(1, Ordering::Relaxed);
            return IrqReturn::None;
        }
        self.irqs.fetch_add(1, Ordering::Relaxed);
        self.write_reg(reg::IMC, 0xFFFF_FFFF);
        self.pending_icr.fetch_or(icr, Ordering::AcqRel);
        if let Some(napi) = self.napi_ref() {
            napi.schedule();
        }
        IrqReturn::Handled
    }

    fn poll(&self, budget: usize) -> usize {
        let icr = self.pending_icr.swap(0, Ordering::AcqRel);
        if icr & int::LSC != 0 {
            self.handle_link_change();
        }
        // Batch 16 SKBs (256 B) instead of 64 (1024 B) to keep the NAPI
        // RX stack shallow above `receive_skb -> ip_rcv -> tcp_v4_rcv`.
        const RX_BATCH: usize = 16;
        let mut frames: [Option<Skb>; RX_BATCH] = [const { None }; RX_BATCH];
        let dev = self.netdev();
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
        let _rx = self.rx.lock();
        if !dev.is_some_and(NetDevRef::is_running) {
            return false;
        }
        self.write_reg(reg::IMS, int::ENABLE);
        if self.pending_icr.load(Ordering::SeqCst) != 0 {
            self.write_reg(reg::IMC, 0xFFFF_FFFF);
            return true;
        }
        false
    }

    fn mask(&self) {
        let mut rx = self.rx.lock();
        if let Some(rx) = rx.as_mut() {
            rx.napi_off = true;
        }
        self.write_reg(reg::IMC, 0xFFFF_FFFF);
    }

    fn free_rings(&self) {
        let rx = self.rx.lock().take();
        drop(rx);
        let tx = self.tx.lock().take();
        drop(tx);
    }
}

/// # Safety
/// Kernel calls with `ctx` from `Arc::into_raw(E1000)` and owned `skb`.
unsafe extern "C" fn e1000_xmit(ctx: *mut c_void, skb: *mut HkSkb) -> i32 {
    // SAFETY: `ctx` points to live `E1000`.
    let dev = unsafe { &*ctx.cast::<E1000>() };
    // SAFETY: kernel transfers ownership of `skb`; `Drop` calls `hk_skb_free`.
    let skb = unsafe { Skb::from_raw(skb) };
    match dev.transmit(skb) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// # Safety
/// Kernel calls with `ctx` from `Arc::into_raw(E1000)` and live `dev`.
unsafe extern "C" fn e1000_open(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
    // SAFETY: `ctx` points to live `E1000`.
    let d = unsafe { &*ctx.cast::<E1000>() };
    // SAFETY: `dev` is live during `open`.
    let nd = unsafe { NetDevBorrow::from_raw(dev) };
    let c = d.read_reg(reg::CTRL);
    d.write_reg(reg::CTRL, c | ctrl::SLU | ctrl::ASDE);
    // Linux e1000_configure: probe and stop leave the device reset
    d.set_mac_filter();
    d.init_tx();
    d.init_rx();
    d.write_reg(reg::ITR, 0);
    // The ring is empty: nothing to restart for
    let _ = d.set_link(nd, d.link_up());
    if let Some(napi) = d.napi_ref() {
        napi.enable();
    }
    if let Some(rx) = d.rx.lock().as_mut() {
        rx.napi_off = false;
    }
    d.write_reg(reg::IMS, int::ENABLE);
    // Have the poll look at the link once more
    d.write_reg(reg::ICS, int::LSC);
    0
}

/// # Safety
/// Kernel calls with `ctx` from `Arc::into_raw(E1000)` and live `dev`.
unsafe extern "C" fn e1000_stop(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
    // SAFETY: `ctx` points to live `E1000`.
    let d = unsafe { &*ctx.cast::<E1000>() };
    // SAFETY: `dev` is live during `stop`.
    d.down(unsafe { NetDevBorrow::from_raw(dev) });
    0
}

/// # Safety
/// Kernel calls with `ctx` from `Arc::into_raw(E1000)`.
unsafe extern "C" fn e1000_set_rx_mode(ctx: *mut c_void, mode: *const HkRxMode) {
    // SAFETY: `ctx` points to live `E1000`.
    let d = unsafe { &*ctx.cast::<E1000>() };
    // SAFETY: `mode` is live for this call.
    d.set_rx_mode(&unsafe { RxMode::from_raw(mode) });
}

/// # Safety
/// Kernel calls with `ctx` from `Arc::into_raw(E1000)` and writable `out`.
unsafe extern "C" fn e1000_ethtool(ctx: *mut c_void, out: *mut HkEthtoolInfo) {
    // SAFETY: `ctx` points to live `E1000`.
    let d = unsafe { &*ctx.cast::<E1000>() };
    let up = d.link_up();
    let modes = ethtool::link_mode::BIT_10BASE_T_HALF
        | ethtool::link_mode::BIT_10BASE_T_FULL
        | ethtool::link_mode::BIT_100BASE_T_HALF
        | ethtool::link_mode::BIT_100BASE_T_FULL
        | ethtool::link_mode::BIT_1000BASE_T_FULL
        | ethtool::link_mode::BIT_AUTONEG
        | ethtool::link_mode::BIT_TP;
    let mut info = ethtool::info_default("e1000");
    info.has_link_settings = true;
    info.speed = if up { 1000 } else { ethtool::SPEED_UNKNOWN };
    info.duplex = if up {
        ethtool::DUPLEX_FULL
    } else {
        ethtool::DUPLEX_UNKNOWN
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
        rx_pending: RX_RING_SIZE as u32,
        tx_pending: TX_RING_SIZE as u32,
    };
    // SAFETY: `out` is a valid writable `HkEthtoolInfo`.
    unsafe { *out = info };
}

/// # Safety
/// Kernel calls under RTNL right before publishing `dev`.
unsafe extern "C" fn e1000_post_alloc(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
    // SAFETY: `ctx` points to live `E1000`.
    let d = unsafe { &*ctx.cast::<E1000>() };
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
/// Kernel calls once when `ModNetDevOps` drops.
unsafe extern "C" fn e1000_drop_ops_ctx(ctx: *mut c_void) {
    if !ctx.is_null() {
        // SAFETY: `ctx` came from `Arc::into_raw` in `e1000_setup`.
        unsafe { drop(Arc::from_raw(ctx.cast::<E1000>())) };
    }
}

struct E1000Bound {
    netdev: SpinLock<Option<NetDevRegistration>>,
    device: Arc<E1000>,
    irq: SpinLock<Option<IrqRegistration>>,
}

impl E1000Bound {
    fn shutdown(&self) {
        let name = self
            .netdev
            .lock()
            .as_ref()
            .map(NetDevRegistration::name)
            .unwrap_or_default();
        let polls = self.device.napi_ref().map_or(0, NapiHandle::polls);
        printkln!(
            "e1000: {} irqs={} not_ours={} napi_polls={}",
            name,
            self.device.irqs.load(Ordering::Relaxed),
            self.device.irqs_not_ours.load(Ordering::Relaxed),
            polls,
        );
        self.device.write_reg(reg::IMC, 0xFFFF_FFFF);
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
        d.reset();
        let irq = self.irq.lock().take();
        drop(irq);
        let napi_ptr = d.napi.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !napi_ptr.is_null() {
            // SAFETY: `napi_ptr` came from `Box::into_raw`; IRQ is freed and NAPI disabled.
            unsafe { drop(Box::from_raw(napi_ptr)) };
        }
        let weak = d.netdev.lock().take();
        drop(weak);
        d.free_rings();
        d.pci().disable_device();
    }
}

fn alloc_bufs(n: usize) -> ModResult<Vec<DmaBox>> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| ENOMEM)?;
    for _ in 0..n {
        v.push(DmaBox::alloc(DMA_MASK_32, BUF_SIZE, false).ok_or(ENOMEM)?);
    }
    Ok(v)
}

fn e1000_setup(pdev_ref: DeviceRef, pci: PciDev, mmio_phys: u64) -> ModResult<E1000Bound> {
    // SAFETY: BAR0 of this e1000, its 128 KiB register space.
    let Some(regs) = (unsafe { IoRemap::new(mmio_phys, 128 * 1024) }) else {
        printkln!("e1000: Failed to ioremap MMIO region");
        return Err(ENODEV);
    };

    let rx_desc = DmaRing::<RxDesc>::alloc(DMA_MASK_32, RX_RING_SIZE, false).ok_or(ENOMEM)?;
    let rx_bufs = alloc_bufs(RX_RING_SIZE)?;

    let mut dev = E1000 {
        pdev: pdev_ref.clone(),
        regs,
        mac: [0; 6],
        rx: SpinLock::try_new(
            Some(RxRing {
                desc: rx_desc,
                bufs: rx_bufs,
                next: 0,
                napi_off: true,
            }),
            5,
        )?,
        tx: SpinLock::try_new(Some(TxRing::new(TX_LIMITS)?), 6)?,
        napi: AtomicPtr::new(core::ptr::null_mut()),
        netdev: SpinLock::try_new(None, 7)?,
        pending_icr: AtomicU32::new(0),
        promisc: AtomicBool::new(false),
        allmulti: AtomicBool::new(false),
        irqs: AtomicU64::new(0),
        irqs_not_ours: AtomicU64::new(0),
    };

    dev.reset();
    dev.mac = dev.read_mac();
    let mac = dev.mac;
    printkln!(
        "e1000: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    );

    let netdev_slot = SpinLock::try_new(None, 3)?;
    let irq_slot = SpinLock::try_new(None, 4)?;
    let device = try_arc(dev)?;

    let weak_dev = Arc::downgrade(&device);
    let napi_box = try_box(NapiHandle::create(NAPI_POLL_WEIGHT, move |budget| {
        weak_dev.upgrade().map_or(0, |d| d.poll(budget))
    })?)?;
    device
        .napi
        .store(Box::into_raw(napi_box), Ordering::Release);

    let cleanup_napi = |d: &E1000| {
        let p = d.napi.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: the NAPI was never enabled; `p` came from `Box::into_raw`.
            unsafe { drop(Box::from_raw(p)) };
        }
    };

    let irq_dev = Arc::clone(&device);
    let irq = match pci.request_irq(move |_irq| irq_dev.isr()) {
        Ok(irq) => irq,
        Err(e) => {
            printkln!("e1000: no IRQ ({}), RX disabled", e);
            device.reset();
            cleanup_napi(&device);
            return Err(e);
        }
    };
    printkln!("e1000: IRQ {}", irq.irq());
    printkln!(
        "e1000: link {}",
        if device.link_up() { "up" } else { "down" }
    );

    let ops = HkNetDevOps {
        ctx: Arc::into_raw(Arc::clone(&device))
            .cast_mut()
            .cast::<c_void>(),
        xmit: e1000_xmit,
        open: Some(e1000_open),
        stop: Some(e1000_stop),
        set_rx_mode: Some(e1000_set_rx_mode),
        ethtool_info: Some(e1000_ethtool),
        post_alloc: Some(e1000_post_alloc),
        drop_ctx: Some(e1000_drop_ops_ctx),
        mtu: 1500,
        max_mtu: 1500,
        features: HK_NETIF_F_SG | HK_NETIF_F_HW_CSUM | HK_NETIF_F_TSO,
        unicast_filter: false,
        set_link: None,
        set_ring: None,
        set_channels: None,
    };
    // SAFETY: `ops` callbacks match `E1000`; `register_raw` drops `ctx` on failure.
    let netdev = match unsafe {
        NetDevRegistration::register_raw("eth%d", EthAddr::Perm(mac), Some(&pdev_ref), false, ops)
    } {
        Ok(nd) => nd,
        Err(e) => {
            // Reset hardware before freeing IRQ so no spurious shared interrupt fires.
            device.reset();
            drop(irq);
            cleanup_napi(&device);
            return Err(e);
        }
    };

    *netdev_slot.lock() = Some(netdev);
    *irq_slot.lock() = Some(irq);
    Ok(E1000Bound {
        netdev: netdev_slot,
        device,
        irq: irq_slot,
    })
}

/// # Safety
/// Kernel PCI bus invokes `probe` on a matching `dev`.
unsafe extern "C" fn e1000_pci_probe(
    _ctx: *mut c_void,
    dev: *const HkDevice,
    bound_out: *mut *mut c_void,
) -> i32 {
    let slot = match try_box(MaybeUninit::<E1000Bound>::uninit()) {
        Ok(s) => s,
        Err(e) => return e,
    };
    // SAFETY: `dev` is a live PCI `HkDevice`.
    let pci = unsafe { PciDev::from_raw(dev) };
    // SAFETY: `dev` is a live `Arc<Device>`.
    let Some(pdev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
        return ENODEV;
    };

    printkln!(
        "e1000: probing {:04x}:{:04x} at {}",
        pci.vendor_id(),
        pci.device_id(),
        pci.bus_id()
    );

    let Some(bar0) = pci.bar_addr(0) else {
        printkln!("e1000: BAR0 not configured");
        return ENODEV;
    };
    if bar0 == 0 || !pci.bar_is_mmio(0) {
        printkln!("e1000: BAR0 not MMIO");
        return ENODEV;
    }

    pci.enable_memory_space();
    pci.enable_bus_master();
    let bound = match e1000_setup(pdev_ref, pci, bar0) {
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
/// `bound` came from `e1000_pci_probe`.
unsafe extern "C" fn e1000_pci_remove(bound: *mut c_void) {
    if !bound.is_null() {
        // SAFETY: `bound` points to live `E1000Bound`.
        unsafe { &*bound.cast::<E1000Bound>() }.remove();
    }
}

/// # Safety
/// `bound` came from `e1000_pci_probe`.
unsafe extern "C" fn e1000_pci_shutdown(bound: *mut c_void) {
    if !bound.is_null() {
        // SAFETY: `bound` points to live `E1000Bound`.
        unsafe { &*bound.cast::<E1000Bound>() }.shutdown();
    }
}

/// # Safety
/// `bound` came from `Box::into_raw(E1000Bound)` in `e1000_pci_probe`.
unsafe extern "C" fn e1000_pci_drop_bound(bound: *mut c_void) {
    if !bound.is_null() {
        // SAFETY: transfers ownership back to drop `E1000Bound`.
        unsafe { drop(Box::from_raw(bound.cast::<E1000Bound>())) };
    }
}

static DRIVER: AtomicPtr<PciDriver> = AtomicPtr::new(core::ptr::null_mut());

extern "C" fn e1000_init() -> i32 {
    static IDS: [PciId; 2] = [
        PciId::device(VENDOR_INTEL, DEVICE_82540EM),
        PciId::device(VENDOR_INTEL, DEVICE_82545EM_COPPER),
    ];
    let ops = HkDriverOps {
        ctx: core::ptr::null_mut(),
        probe: e1000_pci_probe,
        remove: Some(e1000_pci_remove),
        shutdown: Some(e1000_pci_shutdown),
        drop_bound: Some(e1000_pci_drop_bound),
        drop_ctx: None,
    };
    // SAFETY: callbacks match `E1000Bound`.
    let drv = match unsafe { PciDriver::register_raw("e1000", Some("e1000"), &IDS, ops) } {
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

extern "C" fn e1000_exit() {
    let p = DRIVER.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if !p.is_null() {
        // SAFETY: `p` came from `Box::into_raw` in `e1000_init`.
        unsafe { drop(Box::from_raw(p)) };
    }
}

#[cfg(not(test))]
hk_mod::define_module! {
    name: "e1000",
    license: "MIT",
    description: "Intel 82540EM/82545EM Gigabit Ethernet driver",
    alias: "pci:v00008086d0000100Esv*sd*bc*sc*i*",
    alias: "pci:v00008086d0000100Fsv*sd*bc*sc*i*",
    init: e1000_init,
    exit: Some(e1000_exit),
}
