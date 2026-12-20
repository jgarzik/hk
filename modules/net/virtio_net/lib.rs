//! Loadable Virtio Network Device Driver (`virtio_net.ko`, Linux
//! `drivers/net/virtio_net.c`).
//!
//! Uses `virtio.ko` split virtqueues, NAPI polling in `softnet/N`, ethtool
//! metadata, and opaque `Skb` ownership transfer across the kernel/module
//! netdev ABI. Received frames are copied out of coherent 2 KiB buffers. An
//! skb to send is mapped and read by the device where it is: a coherent
//! slot holds its struct virtio_net_hdr and, with indirect descriptors,
//! its descriptor table, and the skb stays in `TxQueue::bufs` until the
//! device returns the slot. It is freed with the queue's lock released,
//! since that may wake its socket.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, Ordering};

use hk_mod::dev::DeviceRef;
use hk_mod::dma::{DmaAddr, DmaBox};
use hk_mod::drv_abi::{
    HK_GSO_NONE, HK_GSO_TCP4, HK_GSO_UDP_L4, HK_NETIF_F_GSO_UDP_L4, HK_NETIF_F_HW_CSUM,
    HK_NETIF_F_SG, HK_NETIF_F_TSO, HK_NETIF_F_TSO_ECN, HK_SKB_MAX_SEGS, HkDevice,
    HkEthtoolChannels, HkEthtoolInfo, HkEthtoolRing, HkNetDev, HkNetDevOps, HkRxMode, HkSkb,
    HkSkbTx,
};
use hk_mod::err::{EINVAL, EIO, EMSGSIZE, ENOBUFS, ENODEV, ENOENT, ENOMEM, ModResult};
#[cfg(not(test))]
use hk_mod::net::RxMode;
use hk_mod::net::{
    EthAddr, NAPI_POLL_WEIGHT, NET_SKB_PAD, NapiHandle, NetDevBorrow, NetDevRef,
    NetDevRegistration, NetDevWeak, Sent, Skb, TxSkb, ethtool,
};
use hk_mod::sync::{SleepMutex, SpinLock};
use hk_mod::{printkln, try_arc, try_box};
use hk_virtio_abi::{
    Desc, HkVirtioDev, HkVirtioDriverOps, HkVirtioId, Sg, VIRTIO_DEV_ANY_ID, Virtqueue, VringCb,
    id, set_chain,
};
#[cfg(not(test))]
use hk_virtio_abi::{VirtioDevRef, VirtioDriverReg, VirtioIrq};

mod net_feature {
    pub const CSUM: u32 = 0;
    pub const MAC: u32 = 5;
    pub const HOST_TSO4: u32 = 11;
    pub const HOST_ECN: u32 = 13;
    pub const STATUS: u32 = 16;
    pub const CTRL_VQ: u32 = 17;
    pub const CTRL_RX: u32 = 18;
    pub const HOST_USO: u32 = 56;
}

/// What a device with the virtio features `has` does for its sender
/// (Linux virtnet_probe; NETIF_F_SG and the rest need VIRTIO_NET_F_CSUM)
fn netdev_features(has: impl Fn(u32) -> bool) -> u64 {
    if !has(net_feature::CSUM) {
        return 0;
    }
    [
        (net_feature::HOST_TSO4, HK_NETIF_F_TSO),
        (net_feature::HOST_ECN, HK_NETIF_F_TSO_ECN),
        (net_feature::HOST_USO, HK_NETIF_F_GSO_UDP_L4),
    ]
    .iter()
    .filter(|(f, _)| has(*f))
    .fold(HK_NETIF_F_HW_CSUM | HK_NETIF_F_SG, |v, (_, b)| v | b)
}

/// struct virtio_net_hdr_v1 of the skb `t` describes (Linux
/// virtio_net_hdr_from_skb)
fn tx_hdr(t: &HkSkbTx) -> [u8; HDR_LEN] {
    const NEEDS_CSUM: u8 = 1;
    const GSO_TCPV4: u8 = 1;
    const GSO_UDP_L4: u8 = 5;
    const GSO_ECN: u8 = 0x80;
    let mut h = [0u8; HDR_LEN];
    let mut put = |at: usize, v: u16| h[at..at + 2].copy_from_slice(&v.to_le_bytes());
    if t.gso_type != HK_GSO_NONE {
        // A hint: how much of it is headers
        put(2, t.headlen as u16);
        put(4, t.gso_size);
    }
    if t.csum {
        put(6, t.csum_start);
        put(8, t.csum_offset);
        h[0] = NEEDS_CSUM;
    }
    h[1] = match t.gso_type {
        HK_GSO_TCP4 if t.gso_ecn => GSO_TCPV4 | GSO_ECN,
        HK_GSO_TCP4 => GSO_TCPV4,
        HK_GSO_UDP_L4 => GSO_UDP_L4,
        _ => 0,
    };
    h
}

mod cfg {
    pub const MAC: u32 = 0;
    pub const STATUS: u32 = 6;
}

const S_LINK_UP: u16 = 1;
const HDR_LEN: usize = 12;
const BUF_SIZE: usize = 2048;
const MAX_FRAME: usize = 1518;
/// Descriptors of one skb: its virtio_net_hdr and its pieces
const TX_DESCS: usize = HK_SKB_MAX_SEGS + 1;
/// A transmit slot: the virtio_net_hdr, then the indirect table
const TX_SLOT: usize = 512;
const TX_TABLE: usize = 16;
/// Sent skbs freed at a time, the queue unlocked
const TX_BATCH: usize = 16;

const _: () = assert!(TX_TABLE + TX_DESCS * size_of::<Desc>() <= TX_SLOT);
const RXQ: u16 = 0;
const TXQ: u16 = 1;
/// The control queue: after the one queue pair (no VIRTIO_NET_F_MQ)
const CTRLQ: u16 = 2;

/// Control commands, (class, command)
#[cfg(not(test))]
mod ctrl {
    pub const RX_PROMISC: (u8, u8) = (0, 0);
    pub const RX_ALLMULTI: (u8, u8) = (0, 1);
    pub const MAC_TABLE_SET: (u8, u8) = (1, 0);
    /// The status byte of a command carried out
    pub const OK: u8 = 0;
    pub const HDR: usize = 2;
}

/// One of VIRTIO_NET_CTRL_MAC_TABLE_SET's two tables: the count, then the
/// addresses
fn mac_table(macs: &[[u8; 6]], out: &mut Vec<u8>) -> ModResult<()> {
    let n = u32::try_from(macs.len()).map_err(|_| ENOMEM)?;
    out.try_reserve(4 + macs.len() * 6).map_err(|_| ENOMEM)?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(macs.as_flattened());
    Ok(())
}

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

        fn off(&self, i: usize) -> usize {
            i * BUF_SIZE
        }

        fn dma(&self, i: usize) -> DmaAddr {
            self.mem
                .dma_addr_at(self.off(i))
                .expect("virtio-net pool index in bounds")
        }
    }

    struct RxQueue {
        vq: Virtqueue,
        pool: Pool,
        napi_off: bool,
    }

    struct TxQueue {
        vq: Virtqueue,
        slots: DmaBox,
        /// The skb the device reads, per slot in use
        bufs: Vec<Option<TxSkb>>,
        free: Vec<u16>,
        /// Sent, and not yet in the device's statistics
        sent: Sent,
    }

    impl RxQueue {
        fn post(&mut self, i: usize) {
            let sg = Sg::new(self.pool.dma(i), BUF_SIZE as u32);
            let _ = self.vq.add(&[], &[sg], i);
        }
    }

    impl TxQueue {
        /// What was sent since the last call, for the device's statistics
        fn take_sent(&mut self) -> Sent {
            core::mem::take(&mut self.sent)
        }

        /// Take back up to a batch of skbs the device has sent; how many
        fn reclaim(&mut self, done: &mut [Option<Skb>; TX_BATCH]) -> usize {
            let mut n = 0;
            while n < done.len()
                && let Some((i, _)) = self.vq.get()
            {
                done[n] = self.bufs[i].take().map(TxSkb::unmap);
                // A GSO skb is one packet here (Linux __free_old_xmit)
                if let Some(skb) = &done[n] {
                    self.sent += Sent::one(skb.len() as u64);
                }
                self.free.push(i as u16);
                n += 1;
            }
            n
        }

        /// Hand `skb` to the device behind `hdr` in slot `i` (Linux
        /// xmit_skb); false if the ring is full
        fn add(&mut self, i: usize, hdr: &[u8; HDR_LEN], skb: &TxSkb) -> bool {
            let at = i * TX_SLOT;
            let (Some(hdr_dma), Some(table_dma)) = (
                self.slots.dma_addr_at(at),
                self.slots.dma_addr_at(at + TX_TABLE),
            ) else {
                return false;
            };
            self.slots.copy_from_slice(at, hdr);
            let mut t = [Desc::default(); TX_DESCS];
            let n = skb.segs().len() + 1;
            let t = &mut t[..n];
            set_chain(t, 0, Sg::new(hdr_dma, HDR_LEN as u32), false);
            for (k, (dma, len)) in skb.segs().enumerate() {
                set_chain(t, k + 1, Sg::new(dma, len), false);
            }
            if !self.vq.indirect() {
                return self.vq.add_chain(t, i).is_ok();
            }
            for (k, d) in t.iter().enumerate() {
                let off = at + TX_TABLE + k * size_of::<Desc>();
                self.slots.write_volatile(off, *d);
            }
            self.vq.add_indirect(table_dma, n as u16, i).is_ok()
        }
    }

    /// The control queue (Linux virtnet_info cvq, under cvq_lock): one
    /// command at a time, polled for its answer
    struct CtrlQueue {
        vq: Virtqueue,
    }

    impl CtrlQueue {
        /// Carry out `cmd` with `data`, whose pieces are descriptors of
        /// their own (Linux virtnet_send_command)
        fn send(&mut self, dma_mask: u64, cmd: (u8, u8), data: &[&[u8]]) -> ModResult<()> {
            let len: usize = data.iter().map(|d| d.len()).sum();
            let status = ctrl::HDR + len;
            let mem = DmaBox::alloc(dma_mask, status + 1, false).ok_or(ENOMEM)?;
            let sg = |off: usize, n: usize| -> ModResult<Sg> {
                let n = u32::try_from(n).map_err(|_| ENOMEM)?;
                Ok(Sg::new(mem.dma_addr_at(off).ok_or(ENOMEM)?, n))
            };
            mem.copy_from_slice(0, &[cmd.0, cmd.1]);
            let mut out = Vec::new();
            out.try_reserve_exact(1 + data.len()).map_err(|_| ENOMEM)?;
            out.push(sg(0, ctrl::HDR)?);
            let mut off = ctrl::HDR;
            for d in data {
                mem.copy_from_slice(off, d);
                out.push(sg(off, d.len())?);
                off += d.len();
            }
            mem.copy_from_slice(status, &[!ctrl::OK]);
            self.vq.add(&out, &[sg(status, 1)?], 0).map_err(|_| EIO)?;
            self.vq.kick();
            // The kick traps into the hypervisor, which answers at once
            while self.vq.get().is_none() {
                if self.vq.is_broken() {
                    // The device may yet write to it
                    core::mem::forget(mem);
                    return Err(EIO);
                }
                hk_mod::sync::cond_resched();
                core::hint::spin_loop();
            }
            let mut st = [0u8];
            mem.copy_to_slice(status, &mut st);
            if st[0] == ctrl::OK { Ok(()) } else { Err(EIO) }
        }
    }

    struct VirtioNet {
        vdev: VirtioDevRef,
        rx: SpinLock<Option<RxQueue>>,
        tx: SpinLock<Option<TxQueue>>,
        /// None without the feature
        cvq: SleepMutex<Option<CtrlQueue>>,
        rx_cb: VringCb,
        tx_cb: VringCb,
        /// Lock-free pointer to owned `Box<NapiHandle>` set before `request_irq`
        /// and taken/freed on `remove` after `free_irq`.
        napi: AtomicPtr<NapiHandle>,
        netdev: SpinLock<Option<NetDevWeak>>,
        config_pending: AtomicBool,
        rx_ring_num: u32,
        tx_ring_num: u32,
        /// What the administrator says of the link, which means nothing
        /// here (Linux virtnet_info's speed and duplex): written under
        /// RTNL
        speed: AtomicU32,
        duplex: AtomicU8,
        /// Read once: asking the transport sleeps
        dma_mask: u64,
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

        /// Set the device's filter (Linux virtnet_rx_mode_work). Until
        /// the first time it passes on every frame.
        fn set_rx_mode(&self, mode: &RxMode<'_>) {
            let mut cvq = self.cvq.lock();
            let Some(q) = cvq.as_mut() else {
                return;
            };
            let mask = self.vdev.dma_mask();
            // Each on its own: one that fails keeps no other back
            let told = |what: &str, r: ModResult<()>| {
                if let Err(e) = r {
                    let id = self.vdev.bus_id();
                    printkln!("virtio-net: {}: failed to set {} ({})", id, what, e);
                }
            };
            let on = [mode.promisc.into()];
            told("promiscuous mode", q.send(mask, ctrl::RX_PROMISC, &[&on]));
            let on = [mode.allmulti.into()];
            told("allmulti mode", q.send(mask, ctrl::RX_ALLMULTI, &[&on]));
            let (mut uc, mut mc) = (Vec::new(), Vec::new());
            let set = mac_table(mode.uc, &mut uc)
                .and_then(|()| mac_table(mode.mc, &mut mc))
                .and_then(|()| q.send(mask, ctrl::MAC_TABLE_SET, &[&uc, &mc]));
            told("MAC filter table", set);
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

        /// Linux start_xmit with NAPI: the device interrupts once most of
        /// what it holds is sent, and the poll frees it
        fn transmit(&self, skb: Skb) -> ModResult<()> {
            let info = skb.tx_info();
            if info.len == 0 || (info.gso_type == HK_GSO_NONE && info.len as usize > MAX_FRAME) {
                return Err(EMSGSIZE);
            }
            let hdr = tx_hdr(&info);
            let mut skb = Some(TxSkb::map(skb, self.dma_mask).ok_or(ENOMEM)?);
            let mut done = [const { None }; TX_BATCH];
            // What was sent, and an skb refused, go with no lock held
            if self.queue(&hdr, &mut skb, &mut done)? {
                self.disable_cbs();
                if let Some(napi) = self.napi_ref() {
                    napi.schedule();
                }
            }
            Ok(())
        }

        /// Queue the skb, taking it from `skb`; true if most of what the
        /// device held is sent already: then no interrupt comes for it
        fn queue(
            &self,
            hdr: &[u8; HDR_LEN],
            skb: &mut Option<TxSkb>,
            done: &mut [Option<Skb>; TX_BATCH],
        ) -> ModResult<bool> {
            let mut tx = self.tx.lock();
            let tx = tx.as_mut().ok_or(ENODEV)?;
            tx.reclaim(done);
            let i = tx.free.pop().ok_or(ENOBUFS)?;
            if !skb.as_ref().is_some_and(|s| tx.add(usize::from(i), hdr, s)) {
                tx.free.push(i);
                return Err(ENOBUFS);
            }
            // The device may read it from here on
            tx.bufs[usize::from(i)] = skb.take();
            tx.vq.kick();
            Ok(!tx.vq.enable_cb_delayed())
        }

        /// Free and count what the device has sent (Linux
        /// virtnet_poll_tx)
        fn clean_tx(&self, dev: NetDevBorrow) {
            loop {
                let mut done = [const { None }; TX_BATCH];
                let (n, sent) = match self.tx.lock().as_mut() {
                    Some(tx) => {
                        tx.vq.disable_cb();
                        (tx.reclaim(&mut done), tx.take_sent())
                    }
                    None => return,
                };
                dev.tx_sent(sent);
                if n < TX_BATCH {
                    return;
                }
            }
        }

        fn rx_skb(dev: &NetDevRef, pool: &Pool, i: usize, len: usize) -> Option<Skb> {
            if !(HDR_LEN + 14..=HDR_LEN + MAX_FRAME).contains(&len) {
                dev.inc_rx_errors();
                return None;
            }
            let flen = len - HDR_LEN;
            let Some(mut skb) = Skb::alloc(NET_SKB_PAD + 2, flen, true) else {
                dev.inc_rx_dropped();
                return None;
            };
            let Some(dst) = skb.put_mut(flen) else {
                dev.inc_rx_dropped();
                return None;
            };
            pool.mem.copy_to_slice(pool.off(i) + HDR_LEN, dst);
            dev.rx_packet(flen);
            if dst[0] & 1 != 0 {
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
                if let Some(skb) = Self::rx_skb(dev, &rx.pool, i, len as usize) {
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

        fn disable_cbs(&self) {
            self.rx_cb.disable();
            self.tx_cb.disable();
        }

        fn rearm(&self, is_running: impl FnOnce() -> bool) -> bool {
            let rx = self.rx.lock();
            let Some(rx) = rx.as_ref() else { return false };
            if !is_running() {
                return false;
            }
            let mut pending = !rx.vq.enable_cb();
            if let Some(tx) = self.tx.lock().as_ref() {
                pending |= !tx.vq.enable_cb();
            }
            pending || self.config_pending.load(Ordering::SeqCst)
        }

        fn poll(&self, budget: usize) -> usize {
            let dev = self.netdev();
            if let Some(d) = dev.as_ref()
                && self.config_pending.swap(false, Ordering::AcqRel)
            {
                self.update_carrier_ref(d);
            }

            // Batch 16 SKBs (256 B) instead of 64 (1024 B) to keep the NAPI
            // RX stack shallow above `receive_skb -> ip_rcv -> tcp_v4_rcv`.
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
                && self.rearm(|| dev.as_ref().is_some_and(NetDevRef::is_running))
            {
                self.disable_cbs();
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
            // One poll serves both queues
            self.dev.disable_cbs();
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
        match d.transmit(skb) {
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
            d.disable_cbs();
            if let Some(napi) = d.napi_ref() {
                napi.schedule();
            }
        }
        0
    }

    /// # Safety
    /// Kernel calls with `ctx` = `Arc<VirtioNet>` and live `dev`.
    unsafe extern "C" fn vn_stop(ctx: *mut c_void, dev: *const HkNetDev) -> i32 {
        // SAFETY: `ctx` points to live `VirtioNet`.
        let d = unsafe { &*ctx.cast::<VirtioNet>() };
        if let Some(napi) = d.napi_ref() {
            napi.disable();
        }
        let sent = d.tx.lock().as_mut().map(TxQueue::take_sent);
        // SAFETY: `dev` is live during `stop`.
        unsafe { NetDevBorrow::from_raw(dev) }.tx_sent(sent.unwrap_or_default());
        let mut rx = d.rx.lock();
        if let Some(rx) = rx.as_mut() {
            rx.napi_off = true;
        }
        d.disable_cbs();
        0
    }

    /// # Safety
    /// Kernel calls with `ctx` = `Arc<VirtioNet>` and a live `mode`.
    unsafe extern "C" fn vn_set_rx_mode(ctx: *mut c_void, mode: *const HkRxMode) {
        // SAFETY: `ctx` points to live `VirtioNet`.
        let d = unsafe { &*ctx.cast::<VirtioNet>() };
        // SAFETY: `mode` is live for this call.
        d.set_rx_mode(&unsafe { RxMode::from_raw(mode) });
    }

    /// # Safety
    /// Kernel calls with `ctx` = `Arc<VirtioNet>` and writable `out`.
    unsafe extern "C" fn vn_ethtool(ctx: *mut c_void, out: *mut HkEthtoolInfo) {
        // SAFETY: `ctx` points to live `VirtioNet`.
        let d = unsafe { &*ctx.cast::<VirtioNet>() };
        let mut info = ethtool::info_default("virtio_net");
        info.has_link_settings = true;
        info.speed = d.speed.load(Ordering::Relaxed);
        info.duplex = d.duplex.load(Ordering::Relaxed);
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

    /// Linux virtnet_set_link_ksettings
    ///
    /// # Safety
    /// Kernel calls under RTNL with `ctx` = `Arc<VirtioNet>`.
    unsafe extern "C" fn vn_set_link(ctx: *mut c_void, speed: u32, duplex: u8) -> i32 {
        // SAFETY: `ctx` points to live `VirtioNet`.
        let d = unsafe { &*ctx.cast::<VirtioNet>() };
        d.speed.store(speed, Ordering::Relaxed);
        d.duplex.store(duplex, Ordering::Relaxed);
        0
    }

    /// The rings keep their size: VIRTIO_F_RING_RESET is not used (Linux
    /// virtnet_set_ringparam, whose virtqueue_resize fails so without
    /// it)
    ///
    /// # Safety
    /// Kernel calls under RTNL with `ctx` = `Arc<VirtioNet>`.
    unsafe extern "C" fn vn_set_ring(ctx: *mut c_void, rx: u32, tx: u32) -> i32 {
        // SAFETY: `ctx` points to live `VirtioNet`.
        let d = unsafe { &*ctx.cast::<VirtioNet>() };
        if (rx, tx) == (d.rx_ring_num, d.tx_ring_num) {
            0
        } else if rx == 0 || tx == 0 {
            EINVAL
        } else {
            ENOENT
        }
    }

    /// There is one pair of queues (Linux virtnet_set_channels)
    ///
    /// # Safety
    /// Kernel calls under RTNL.
    unsafe extern "C" fn vn_set_channels(_ctx: *mut c_void, combined: u32) -> i32 {
        if combined == 1 { 0 } else { EINVAL }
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

    fn read_mac(vdev: &VirtioDevRef) -> EthAddr {
        if !vdev.has_feature(net_feature::MAC) {
            return EthAddr::random();
        }
        let mac = vdev.read_config(|d| core::array::from_fn(|i| d.cfg8(cfg::MAC + i as u32)));
        EthAddr::Perm(mac)
    }

    /// The control queue, if the device has one that sets its filter
    fn setup_cvq(vdev: &VirtioDevRef) -> ModResult<Option<CtrlQueue>> {
        match [net_feature::CTRL_VQ, net_feature::CTRL_RX].map(|f| vdev.has_feature(f)) {
            [true, true] => Ok(Some(CtrlQueue {
                vq: vdev.setup_poll_vq(CTRLQ)?,
            })),
            // Linux virtnet_validate_features
            [false, true] => Err(EINVAL),
            _ => Ok(None),
        }
    }

    /// The virtqueues with their buffers. They interrupt through MSI-X,
    /// a vector each and one for the configuration, else INTx (Linux
    /// vp_find_vqs); on an error the caller frees the vectors
    fn setup_queues(vdev: &VirtioDevRef) -> ModResult<(RxQueue, TxQueue)> {
        let dma_mask = vdev.dma_mask();
        let _ = vdev.alloc_vectors(&[0, 0])?; // none for the control queue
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
            let n = tvq.num();
            let len = usize::from(n);
            let slots = DmaBox::alloc(dma_mask, len * TX_SLOT, false).ok_or(ENOMEM)?;
            let mut free = Vec::new();
            free.try_reserve_exact(len).map_err(|_| ENOMEM)?;
            let mut bufs = Vec::new();
            bufs.try_reserve_exact(len).map_err(|_| ENOMEM)?;
            bufs.resize_with(len, || None);
            for k in (0..n).rev() {
                free.push(k);
            }
            Ok((rp, slots, bufs, free))
        })();
        let (rpool, slots, bufs, free) = match bufs {
            Ok(b) => b,
            Err(e) => {
                let _ = vdev.del_vqs([rvq, tvq]);
                return Err(e);
            }
        };
        let mut rx = RxQueue {
            pool: rpool,
            vq: rvq,
            napi_off: true,
        };
        let tx = TxQueue {
            slots,
            bufs,
            free,
            sent: Sent::default(),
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
            // SAFETY: `napi_ptr` came from `Box::into_raw`; the NAPI is disabled (or was never enabled), IRQ freed.
            unsafe { drop(Box::from_raw(napi_ptr)) };
        }
        let weak = d.netdev.lock().take();
        drop(weak);
        let rx = d.rx.lock().take();
        let tx = d.tx.lock().take();
        let (Some(rx), Some(tx)) = (rx, tx) else {
            return;
        };
        let pools = (rx.pool, tx.slots, tx.bufs);
        let cvq = d.cvq.lock().take().map(|c| c.vq);
        if d.vdev
            .del_vqs([rx.vq, tx.vq].into_iter().chain(cvq))
            .is_err()
        {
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
            self.device.disable_cbs();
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

    /// What a probe has set up, taken down again when it is dropped armed:
    /// the device is reset, then its vectors, rings and NAPI are freed
    struct Undo<'a> {
        /// None once the probe got through
        vdev: Option<&'a VirtioDevRef>,
        device: Option<Arc<VirtioNet>>,
    }

    impl Drop for Undo<'_> {
        fn drop(&mut self) {
            let Some(vdev) = self.vdev else {
                return;
            };
            let _ = vdev.reset();
            vdev.free_irq();
            if let Some(d) = &self.device {
                virtnet_del_vqs(d);
            }
        }
    }

    /// The driver's state around the device's queues. Not inlined: its
    /// large frame is gone before the registration goes deep
    #[inline(never)]
    fn new_device(vdev: &VirtioDevRef) -> ModResult<Arc<VirtioNet>> {
        let rx_lock = SpinLock::try_new(None, 5)?;
        let tx_lock = SpinLock::try_new(None, 6)?;
        let nd_weak_lock = SpinLock::try_new(None, 7)?;
        let cvq_lock = SleepMutex::try_new(None, 8)?;
        let (rx, tx) = setup_queues(vdev)?;
        let device = try_arc(VirtioNet {
            vdev: vdev.clone(),
            rx: rx_lock,
            tx: tx_lock,
            cvq: cvq_lock,
            rx_cb: rx.vq.cb(),
            tx_cb: tx.vq.cb(),
            napi: AtomicPtr::new(core::ptr::null_mut()),
            netdev: nd_weak_lock,
            config_pending: AtomicBool::new(false),
            rx_ring_num: u32::from(rx.vq.num()),
            tx_ring_num: u32::from(tx.vq.num()),
            speed: AtomicU32::new(ethtool::SPEED_UNKNOWN),
            duplex: AtomicU8::new(ethtool::DUPLEX_UNKNOWN),
            dma_mask: vdev.dma_mask(),
        });
        match device {
            Ok(d) => {
                *d.rx.lock() = Some(rx);
                *d.tx.lock() = Some(tx);
                Ok(d)
            }
            Err(e) => {
                let pools = (rx.pool, tx.slots, tx.bufs);
                if vdev.del_vqs([rx.vq, tx.vq]).is_err() {
                    core::mem::forget(pools);
                }
                Err(e)
            }
        }
    }

    /// Linux virtnet_probe
    fn probe(dev: &DeviceRef, vdev: &VirtioDevRef) -> ModResult<VirtioNetBound> {
        let netdev_slot = SpinLock::try_new(None, 4)?;
        let addr = read_mac(vdev);
        let mac = addr.bytes();
        let mut undo = Undo {
            vdev: Some(vdev),
            device: None,
        };
        let device = new_device(vdev)?;
        undo.device = Some(Arc::clone(&device));
        *device.cvq.lock() = setup_cvq(vdev)?;

        let weak_dev = Arc::downgrade(&device);
        let napi = NapiHandle::create(NAPI_POLL_WEIGHT, move |budget| {
            weak_dev.upgrade().map_or(0, |d| d.poll(budget))
        })?;
        device
            .napi
            .store(Box::into_raw(try_box(napi)?), Ordering::Release);

        let irq = vdev
            .request_irq(VnIrq {
                dev: Arc::clone(&device),
            })
            .inspect_err(|e| printkln!("virtio-net: no IRQ ({})", e))?;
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
            // Without VIRTIO_NET_F_CTRL_RX the device passes every frame
            set_rx_mode: Some(vn_set_rx_mode),
            ethtool_info: Some(vn_ethtool),
            post_alloc: Some(vn_post_alloc),
            drop_ctx: Some(vn_drop_ops_ctx),
            mtu: 1500,
            max_mtu: 1500,
            features: netdev_features(|f| vdev.has_feature(f)),
            // Without the control queue it passes on every frame anyway
            unicast_filter: true,
            set_link: Some(vn_set_link),
            set_ring: Some(vn_set_ring),
            set_channels: Some(vn_set_channels),
        };
        // SAFETY: `ops` callbacks match `VirtioNet`; `register_raw` drops `ctx` on failure.
        let netdev =
            unsafe { NetDevRegistration::register_raw("eth%d", addr, Some(dev), false, ops) }?;
        undo.vdev = None;

        printkln!(
            "virtio-net: {} MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} {} link {}",
            netdev.name(),
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
            if vdev.msix() {
                "MSI-X".into()
            } else {
                alloc::format!("IRQ {irq}")
            },
            if device.link_up() { "up" } else { "down" }
        );
        *netdev_slot.lock() = Some(netdev);
        Ok(VirtioNetBound {
            netdev: netdev_slot,
            device,
        })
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
        // SAFETY: `dev` is a live `Arc<Device>`.
        let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
            return ENODEV;
        };
        // SAFETY: `vdev_raw` is a live `HkVirtioDev`.
        let Some(vdev) = (unsafe { VirtioDevRef::from_borrowed_raw(vdev_raw) }) else {
            return ENODEV;
        };
        let bound = match probe(&dev_ref, &vdev) {
            Ok(b) => Box::write(slot, b),
            Err(e) => return e,
        };
        // SAFETY: `bound_out` is a valid writable output pointer.
        unsafe { *bound_out = Box::into_raw(bound).cast::<c_void>() };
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
            features: [
                net_feature::CSUM,
                net_feature::MAC,
                net_feature::HOST_TSO4,
                net_feature::HOST_ECN,
                net_feature::STATUS,
                net_feature::CTRL_VQ,
                net_feature::CTRL_RX,
                net_feature::HOST_USO,
            ]
            .iter()
            .fold(0, |v, f| v | 1u64 << f),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn features_need_csum() {
        assert_eq!(netdev_features(|f| f != net_feature::CSUM), 0);
        assert_eq!(
            netdev_features(|f| f == net_feature::CSUM),
            HK_NETIF_F_HW_CSUM | HK_NETIF_F_SG
        );
        let all = netdev_features(|_| true);
        assert_eq!(
            all & !(HK_NETIF_F_HW_CSUM | HK_NETIF_F_SG),
            HK_NETIF_F_TSO | HK_NETIF_F_TSO_ECN | HK_NETIF_F_GSO_UDP_L4
        );
    }

    /// struct virtio_net_hdr_v1: flags, gso_type, hdr_len, gso_size,
    /// csum_start, csum_offset, num_buffers
    #[test]
    fn headers() {
        let mut t = HkSkbTx {
            len: 60,
            headlen: 60,
            ..HkSkbTx::default()
        };
        assert_eq!(tx_hdr(&t), [0; HDR_LEN]);
        (t.csum, t.csum_start, t.csum_offset) = (true, 34, 16);
        assert_eq!(tx_hdr(&t), [1, 0, 0, 0, 0, 0, 34, 0, 16, 0, 0, 0]);
        (t.len, t.headlen) = (30_000, 66);
        (t.gso_type, t.gso_size, t.gso_segs) = (HK_GSO_TCP4, 1448, 21);
        let want = [1, 1, 66, 0, 0xa8, 5, 34, 0, 16, 0, 0, 0];
        assert_eq!(tx_hdr(&t), want);
        t.gso_ecn = true;
        assert_eq!(tx_hdr(&t)[1], 0x81);
        (t.gso_type, t.gso_ecn) = (HK_GSO_UDP_L4, false);
        assert_eq!(tx_hdr(&t)[1], 5);
    }
}
