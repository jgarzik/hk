//! Loadable Generic AHCI 1.x SATA HBA Library (`libahci.ko`, Linux
//! `drivers/ata/libahci.c`).
//!
//! Implements AHCI 1.0–1.3.1 host controller initialization (BIOS/OS handoff
//! `BOHC`, HBA reset, `GHC_AE`/`GHC_IE`, `CAP`/`PI` discovery), per-port
//! coherent DMA (`PxCLB`, `PxFB`, Command Table + PRDT scatter-gather),
//! COMRESET / PHY link detection, IRQ-driven command submission with timeout
//! and `TFES` engine-kick recovery, and clean `rmmod` stop-engine teardown.

#![cfg_attr(not(test), no_std)]

use hk_ata_abi::ahci::{hflags, port_irq};
use hk_ata_abi::ata_err_flags;

/// Map AHCI `PxIS` error bits to `hk-ata-abi` error flags, applying controller
/// quirks (`AHCI_HFLAG_IGN_IRQ_IF_ERR`).
pub const fn classify_port_irq_error(mut px_is: u32, ctrl_hflags: u32) -> u32 {
    if (ctrl_hflags & hflags::IGN_IRQ_IF_ERR) != 0 {
        px_is &= !port_irq::IF_ERR;
    }
    let mut flags = ata_err_flags::OK;
    if (px_is & port_irq::TF_ERR) != 0 {
        flags |= ata_err_flags::DEV;
    }
    if (px_is & (port_irq::HBUS_ERR | port_irq::HBUS_DATA_ERR)) != 0 {
        flags |= ata_err_flags::HBUS;
    }
    if (px_is & (port_irq::IF_ERR | port_irq::UNK_FIS | port_irq::BAD_PMP)) != 0 {
        flags |= ata_err_flags::IF_ERR;
    }
    if (px_is & (port_irq::CONNECT | port_irq::PHYRDY)) != 0 {
        flags |= ata_err_flags::LINK_DOWN;
    }
    if flags == ata_err_flags::OK && (px_is & port_irq::ERROR) != 0 {
        flags = ata_err_flags::DEV;
    }
    flags
}

/// Compute the controller's DMA mask from `HOST_CAP.S64A` and quirk flags.
pub const fn ahci_dma_mask(cap_val: u32, ctrl_hflags: u32) -> u64 {
    if (cap_val & hk_ata_abi::ahci::cap::S64A) != 0 && (ctrl_hflags & hflags::ONLY_32BIT) == 0 {
        u64::MAX
    } else {
        0xFFFF_FFFFu64
    }
}

/// Round a transfer byte length up to AHCI's even-byte PRDT requirement,
/// returning `None` on `usize` overflow.
pub const fn prdt_even_len(byte_len: usize) -> Option<usize> {
    match byte_len.checked_add(1) {
        Some(v) => Some(v & !1),
        None => None,
    }
}

#[cfg(not(test))]
mod ko {
    extern crate alloc;

    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::ptr::{read_volatile, write_volatile};
    use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

    use hk_ata_abi::ahci::{
        AHCI_CMD_TBL_CDB, AHCI_CMD_TBL_HDR_SZ, AHCI_MAX_CMDS, AHCI_MAX_SG, AhciCmdHdr,
        AhciPrdtEntry, bohc, cap, cap2, cmd_hdr_opts, effective_port_map, ghc, hflags, host_reg,
        max_port_slots, port_cmd, port_irq, port_reg, rx_fis_off, ssts, validate_bar_size,
    };
    use hk_ata_abi::fis::{AtaDevClass, AtaTaskfile, PioSetup, RegD2H, RegH2D, status as ata_sts};
    use hk_ata_abi::{
        HkAhciCtrl, HkAtaCmd, HkAtaCmdResult, HkAtaHost, HkAtaHostOps, HkAtaPortProbe,
        ata_err_flags, hk_ata_host_register, hk_ata_host_unregister,
    };
    use hk_mod::dev::DeviceRef;
    use hk_mod::dma::{DmaBox, FRAME_SIZE, IoMem, IoRemap, dma_rmb, dma_wmb, wmb};
    use hk_mod::drv_abi::HkDevice;
    use hk_mod::err::{EBUSY, EINVAL, EIO, ENODEV, ENOMEM, ModResult};
    use hk_mod::sync::{IrqSpinlock, WaitQueue, mdelay, poll_timeout};
    use hk_mod::try_arc;

    use crate::{ahci_dma_mask, classify_port_irq_error, prdt_even_len};

    /// Byte offset of `AhciRxFis` (256-byte aligned) inside `AhciPort::cl_fis`
    /// (right after the 1024-byte `AhciCmdHdr[32]` command list).
    const RX_FIS_OFFSET: usize = 1024;

    /// Write bytes into device-accessible coherent DMA memory via volatile stores
    /// without forming Rust references into shared DMA memory.
    ///
    /// # Safety
    /// `[dst, dst + src.len())` must lie inside a live coherent DMA allocation.
    #[inline]
    unsafe fn dma_write_bytes(dst: *mut u8, src: &[u8]) {
        for (i, &b) in src.iter().enumerate() {
            // SAFETY: caller warrants `dst.add(i)` is valid writable DMA memory.
            unsafe { write_volatile(dst.add(i), b) };
        }
    }

    /// Zero bytes in device-accessible coherent DMA memory via volatile stores.
    ///
    /// # Safety
    /// `[dst, dst + len)` must lie inside a live coherent DMA allocation.
    #[inline]
    unsafe fn dma_zero_bytes(dst: *mut u8, len: usize) {
        for i in 0..len {
            // SAFETY: caller warrants `dst.add(i)` is valid writable DMA memory.
            unsafe { write_volatile(dst.add(i), 0u8) };
        }
    }

    /// Read bytes from device-accessible coherent DMA memory via volatile loads.
    ///
    /// # Safety
    /// `[src, src + dst.len())` must lie inside a live coherent DMA allocation.
    #[inline]
    unsafe fn dma_read_bytes(src: *const u8, dst: &mut [u8]) {
        for (i, slot) in dst.iter_mut().enumerate() {
            // SAFETY: caller warrants `src.add(i)` is valid readable DMA memory.
            *slot = unsafe { read_volatile(src.add(i)) };
        }
    }

    /// Write a `u32` word into coherent DMA memory via volatile store.
    ///
    /// # Safety
    /// `dst` must be 4-byte aligned and inside a live coherent DMA allocation.
    #[inline]
    unsafe fn dma_write_u32(dst: *mut u32, val: u32) {
        // SAFETY: caller contract.
        unsafe { write_volatile(dst, val) };
    }

    /// Read a `u32` word from coherent DMA memory via volatile load.
    ///
    /// # Safety
    /// `src` must be 4-byte aligned and inside a live coherent DMA allocation.
    #[inline]
    unsafe fn dma_read_u32(src: *const u32) -> u32 {
        // SAFETY: caller contract.
        unsafe { read_volatile(src) }
    }

    struct PortIrqState {
        active_slot: Option<u8>,
        completed: bool,
        err_status: u32,
    }

    /// Per-port AHCI state and coherent DMA rings.
    ///
    /// # Invariants
    /// - `cl_fis` is a 4 KiB coherent page holding `PxCLB` (`0..1024`) and `PxFB`
    ///   (`1024..1280`); `cmd_tbl` is a 4 KiB coherent page holding the 128-byte
    ///   Command Table header plus `AHCI_MAX_SG` 16-byte PRDT entries.
    /// - `Drop` halts `PxCMD.ST` and `PxCMD.FRE` before `cl_fis`, `cmd_tbl`, or
    ///   `bounce_pages` are freed, ensuring the HBA cannot DMA into freed pages.
    /// - `irq_lock` is a pure leaf `IrqSpinlock` (class 3); `cmd_wq` wakes occur
    ///   only after releasing `irq_lock`.
    struct AhciPort {
        port_no: u8,
        io: IoMem,
        /// 4 KiB coherent page: `PxCLB` (1024 B at +0) and `PxFB` (256 B at +1024).
        cl_fis: DmaBox,
        /// 4 KiB coherent page: Command Table header (128 B) + up to 168 PRDT entries (2688 B).
        cmd_tbl: DmaBox,
        /// Reusable 4 KiB coherent DMA pages used as scatter-gather PRDT buffers.
        /// Accessed only by the single thread serialized by `libata`'s `AtaPort.state`.
        bounce_pages: hk_mod::sync::SpinLock<Vec<DmaBox>>,
        /// Pure leaf `IrqSpinlock` (class 3) shared with hardirq `hk_ahci_handle_irq`.
        irq_lock: IrqSpinlock<PortIrqState>,
        /// Wait queue woken after releasing `irq_lock` when a command finishes.
        cmd_wq: WaitQueue,
        online: AtomicBool,
    }

    impl Drop for AhciPort {
        fn drop(&mut self) {
            // Ensure command and FIS-RX DMA engines are stopped before `DmaBox`
            // fields drop, even on partial initialization error paths.
            let _ = stop_engine(&self.io);
            let _ = stop_fis_rx(&self.io);
        }
    }

    impl AhciPort {
        fn rx_fis_cpu(&self) -> *mut u8 {
            // SAFETY: `RX_FIS_OFFSET + 256 <= FRAME_SIZE` inside `self.cl_fis`.
            unsafe { self.cl_fis.cpu_addr().add(RX_FIS_OFFSET) }
        }

        fn rx_fis_dma(&self) -> u64 {
            self.cl_fis.dma_addr().as_u64() + (RX_FIS_OFFSET as u64)
        }

        fn cmd_list_cpu(&self) -> *mut u8 {
            self.cl_fis.cpu_addr()
        }

        fn cmd_list_dma(&self) -> u64 {
            self.cl_fis.dma_addr().as_u64()
        }

        fn write_cmd_hdr(&self, slot: usize, hdr: AhciCmdHdr) {
            assert!(slot < AHCI_MAX_CMDS, "AHCI command slot out of bounds");
            // SAFETY: `slot < AHCI_MAX_CMDS`, each `AhciCmdHdr` is 32 bytes inside 1024-byte `PxCLB`.
            let base = unsafe { self.cmd_list_cpu().add(slot * 32) }.cast::<u32>();
            // SAFETY: `base` is 32-byte aligned inside `self.cl_fis`.
            unsafe {
                dma_write_u32(base, hdr.opts);
                dma_write_u32(base.add(1), hdr.prdbc);
                dma_write_u32(base.add(2), hdr.ctba);
                dma_write_u32(base.add(3), hdr.ctbau);
            }
        }

        fn read_cmd_prdbc(&self, slot: usize) -> u32 {
            assert!(slot < AHCI_MAX_CMDS, "AHCI command slot out of bounds");
            // SAFETY: `slot < AHCI_MAX_CMDS`, DW1 (`+4`) is `PRDBC` inside `self.cl_fis`.
            let ptr = unsafe { self.cmd_list_cpu().add(slot * 32 + 4) }.cast::<u32>();
            // SAFETY: 4-byte aligned inside `self.cl_fis`.
            u32::from_le(unsafe { dma_read_u32(ptr) })
        }

        fn write_prdt_entry(&self, idx: usize, entry: AhciPrdtEntry) {
            assert!(idx < AHCI_MAX_SG, "AHCI PRDT index out of bounds");
            // SAFETY: `idx < AHCI_MAX_SG`, `0x80 + 168 * 16 = 2816 <= 4096` inside `self.cmd_tbl`.
            let base = unsafe { self.cmd_tbl.cpu_addr().add(AHCI_CMD_TBL_HDR_SZ + idx * 16) }
                .cast::<u32>();
            // SAFETY: 16-byte aligned inside `self.cmd_tbl`.
            unsafe {
                dma_write_u32(base, entry.dba);
                dma_write_u32(base.add(1), entry.dbau);
                dma_write_u32(base.add(2), entry.reserved);
                dma_write_u32(base.add(3), entry.dbc_i);
            }
        }
    }

    /// Generic AHCI controller state owned via `Arc<AhciController>`.
    ///
    /// # Invariants
    /// - **Drop order**: `ports` MUST be declared before `io` so every
    ///   `AhciPort::drop` halts `PxCMD.ST` / `PxCMD.FRE` via `port.io` while
    ///   `io: IoRemap` is still mapped (Rust drops struct fields in declaration
    ///   order).
    struct AhciController {
        name: String,
        parent: Option<DeviceRef>,
        ports: Vec<Option<AhciPort>>,
        io: IoRemap,
        cap: u32,
        port_map: u32,
        nr_ports: usize,
        nr_slots: usize,
        dma_mask: u64,
        hflags: u32,
        quiesced: AtomicBool,
        ata_host: AtomicPtr<HkAtaHost>,
    }

    // SAFETY: MMIO via `IoRemap` and DMA via `DmaBox` are synchronized by
    // `libata`'s per-port mutex and `AhciPort.irq_lock`.
    unsafe impl Send for AhciController {}
    // SAFETY: same as Send.
    unsafe impl Sync for AhciController {}

    // ========================================================================
    // Low-level AHCI hardware helpers (AHCI 1.3.1 / Linux `libahci.c`)
    // ========================================================================

    fn enable_ahci(io: &IoMem) {
        for _ in 0..5 {
            let tmp = io.read32(host_reg::GHC);
            if (tmp & ghc::AE) != 0 {
                return;
            }
            io.write32(host_reg::GHC, tmp | ghc::AE);
            let _ = io.read32(host_reg::GHC);
            mdelay(1);
        }
    }

    fn bios_handoff(io: &IoMem, version: u32, cap2_val: u32) {
        if version < 0x0001_0200 || (cap2_val & cap2::BOH) == 0 {
            return;
        }
        let b = io.read32(host_reg::BOHC);
        io.write32(host_reg::BOHC, b | bohc::OOS);
        let _ = io.read32(host_reg::BOHC);

        let cleared = poll_timeout(
            || io.read32(host_reg::BOHC),
            |&v| (v & bohc::BOS) == 0,
            1000,
            25_000,
        );
        if let Err(v) = cleared
            && (v & bohc::BB) != 0
        {
            let _ = poll_timeout(
                || io.read32(host_reg::BOHC),
                |&val| (val & bohc::BOS) == 0,
                5000,
                2_000_000,
            );
        }
    }

    fn reset_hba(io: &IoMem, saved_pi: u32) -> ModResult<()> {
        enable_ahci(io);

        let tmp = io.read32(host_reg::GHC);
        if (tmp & ghc::HR) == 0 {
            io.write32(host_reg::GHC, tmp | ghc::HR);
            let _ = io.read32(host_reg::GHC);
        }

        let res = poll_timeout(
            || io.read32(host_reg::GHC),
            |&v| (v & ghc::HR) == 0,
            1000,
            1_000_000,
        );
        if res.is_err() {
            hk_mod::printkln!("libahci: HBA reset timed out");
            return Err(EIO);
        }

        enable_ahci(io);
        if io.read32(host_reg::PI) == 0 && saved_pi != 0 {
            io.write32(host_reg::PI, saved_pi);
            let _ = io.read32(host_reg::PI);
        }
        Ok(())
    }

    fn start_engine(port_io: &IoMem) {
        let cmd = port_io.read32(port_reg::CMD);
        port_io.write32(port_reg::CMD, cmd | port_cmd::ST);
        let _ = port_io.read32(port_reg::CMD);
    }

    fn stop_engine(port_io: &IoMem) -> ModResult<()> {
        let tmp = port_io.read32(port_reg::CMD);
        if (tmp & (port_cmd::ST | port_cmd::CR)) == 0 {
            return Ok(());
        }
        if tmp == u32::MAX {
            return Err(ENODEV);
        }
        port_io.write32(port_reg::CMD, tmp & !port_cmd::ST);
        let _ = port_io.read32(port_reg::CMD);
        poll_timeout(
            || port_io.read32(port_reg::CMD),
            |&v| (v & port_cmd::CR) == 0,
            1000,
            500_000,
        )
        .map(|_| ())
        .map_err(|_| EIO)
    }

    fn start_fis_rx(port: &AhciPort, cap_val: u32, ctrl_hflags: u32) {
        let cl_dma = port.cmd_list_dma();
        let fb_dma = port.rx_fis_dma();

        if (cap_val & cap::S64A) != 0 {
            port.io.write32(port_reg::CLBU, (cl_dma >> 32) as u32);
        } else if (ctrl_hflags & hflags::ONLY_32BIT) != 0 {
            port.io.write32(port_reg::CLBU, 0);
        }
        port.io.write32(port_reg::CLB, cl_dma as u32);

        if (cap_val & cap::S64A) != 0 {
            port.io.write32(port_reg::FBU, (fb_dma >> 32) as u32);
        } else if (ctrl_hflags & hflags::ONLY_32BIT) != 0 {
            port.io.write32(port_reg::FBU, 0);
        }
        port.io.write32(port_reg::FB, fb_dma as u32);

        let cmd = port.io.read32(port_reg::CMD);
        port.io.write32(port_reg::CMD, cmd | port_cmd::FRE);
        let _ = port.io.read32(port_reg::CMD);
    }

    fn stop_fis_rx(port_io: &IoMem) -> ModResult<()> {
        let tmp = port_io.read32(port_reg::CMD);
        if (tmp & (port_cmd::FRE | port_cmd::FR)) == 0 {
            return Ok(());
        }
        if tmp == u32::MAX {
            return Err(ENODEV);
        }
        port_io.write32(port_reg::CMD, tmp & !port_cmd::FRE);
        let _ = port_io.read32(port_reg::CMD);
        poll_timeout(
            || port_io.read32(port_reg::CMD),
            |&v| (v & port_cmd::FR) == 0,
            1000,
            1_000_000,
        )
        .map(|_| ())
        .map_err(|_| EBUSY)
    }

    fn power_up_port(port_io: &IoMem, cap_val: u32) {
        let mut cmd = port_io.read32(port_reg::CMD) & !port_cmd::ICC_MASK;
        cmd |= port_cmd::POD;
        if (cap_val & cap::SSS) != 0 {
            cmd |= port_cmd::SUD;
        }
        port_io.write32(port_reg::CMD, cmd);
        port_io.write32(port_reg::CMD, cmd | port_cmd::ICC_ACTIVE);
        let _ = port_io.read32(port_reg::CMD);
    }

    fn clear_port_pending(port_io: &IoMem) {
        let serr = port_io.read32(port_reg::SERR);
        if serr != 0 {
            port_io.write32(port_reg::SERR, serr);
        }
        let is = port_io.read32(port_reg::IS);
        if is != 0 {
            port_io.write32(port_reg::IS, is);
        }
    }

    /// Recover a port after a timeout or `TFES` error (AHCI 1.3.1 6.2.2.1 /
    /// Linux `ahci_kick_engine`).
    fn kick_engine(ctrl: &AhciController, port: &AhciPort) {
        if let Err(e) = stop_engine(&port.io) {
            hk_mod::printkln!(
                "libahci: port {} failed to stop engine ({}) — taking port offline",
                port.port_no,
                e
            );
            port.online.store(false, Ordering::Release);
            return;
        }
        clear_port_pending(&port.io);

        let tfd = (port.io.read32(port_reg::TFD) & 0xFF) as u8;
        if (tfd & (ata_sts::BSY | ata_sts::DRQ)) != 0 && (ctrl.cap & cap::SCLO) != 0 {
            let cmd = port.io.read32(port_reg::CMD);
            port.io.write32(port_reg::CMD, cmd | port_cmd::CLO);
            let _ = poll_timeout(
                || port.io.read32(port_reg::CMD),
                |&v| (v & port_cmd::CLO) == 0,
                1000,
                500_000,
            );
        }

        start_engine(&port.io);
    }

    /// RAII checkout of `AhciPort::bounce_pages` so growing/using the coherent DMA
    /// scatter-gather pool never allocates or copies while holding a spinlock.
    struct BouncePoolGuard<'a> {
        port: &'a AhciPort,
        pages: Vec<DmaBox>,
    }

    impl<'a> BouncePoolGuard<'a> {
        fn checkout(port: &'a AhciPort) -> Self {
            let pages = core::mem::take(&mut *port.bounce_pages.lock());
            Self { port, pages }
        }
    }

    impl Drop for BouncePoolGuard<'_> {
        fn drop(&mut self) {
            let mut returned = core::mem::take(&mut self.pages);
            {
                let mut slot = self.port.bounce_pages.lock();
                if slot.is_empty() || returned.len() > slot.len() {
                    core::mem::swap(&mut *slot, &mut returned);
                }
            }
            // Any displaced `Vec` (if non-empty) is freed outside the spinlock.
            drop(returned);
        }
    }

    /// COMRESET + link detection + device classification (`HkAtaHostOps::port_reset`).
    #[inline(never)]
    fn port_hardreset(ctrl: &AhciController, port_no: u8) -> ModResult<HkAtaPortProbe> {
        let Some(Some(port)) = ctrl.ports.get(usize::from(port_no)) else {
            return Ok(HkAtaPortProbe::default());
        };

        let _ = stop_engine(&port.io);

        // Seed D2H FIS reception area with BSY so we can detect device D2H arrival.
        let mut d2h_seed = [0u8; 20];
        d2h_seed[0] = hk_ata_abi::fis::fis_type::REG_D2H;
        d2h_seed[2] = ata_sts::BSY;
        // SAFETY: `RX_FIS_D2H_REG + 20 <= 256` inside `port.cl_fis`.
        unsafe { dma_write_bytes(port.rx_fis_cpu().add(rx_fis_off::D2H_REG), &d2h_seed) };
        dma_wmb();
        wmb();

        clear_port_pending(&port.io);

        // Issue SATA COMRESET (disable Partial/Slumber PM transitions during probe).
        let sctl = port.io.read32(port_reg::SCTL);
        let base_sctl = (sctl & !0x0F0F) | ssts::SCTL_IPM_DISABLE_PM;
        port.io
            .write32(port_reg::SCTL, base_sctl | ssts::SCTL_DET_COMRESET);
        let _ = port.io.read32(port_reg::SCTL);
        mdelay(1);
        port.io
            .write32(port_reg::SCTL, base_sctl | ssts::SCTL_DET_NONE);
        let _ = port.io.read32(port_reg::SCTL);

        // Wait for PHY detection: empty ports settle at DET=0; connected drives
        // transition DET=1 -> DET=3 with IPM=1 (active).
        let mut cur_ssts = 0u32;
        for step in 0..200u32 {
            cur_ssts = port.io.read32(port_reg::SSTS);
            if ssts::link_online(cur_ssts) {
                break;
            }
            if ssts::det(cur_ssts) == ssts::DET_NONE && step >= 100 {
                break;
            }
            mdelay(1);
            hk_mod::sync::cond_resched();
        }

        clear_port_pending(&port.io);

        if !ssts::link_online(cur_ssts) {
            port.online.store(false, Ordering::Release);
            port.io.write32(port_reg::IE, 0);
            return Ok(HkAtaPortProbe::default());
        }

        // Wait for device BSY | DRQ to clear after COMRESET (initial D2H Register FIS).
        let ready = poll_timeout(
            || {
                hk_mod::sync::cond_resched();
                (port.io.read32(port_reg::TFD) & 0xFF) as u8
            },
            |&sts| (sts & (ata_sts::BSY | ata_sts::DRQ)) == 0,
            1000,
            5_000_000,
        );
        if ready.is_err() {
            hk_mod::printkln!("libahci: port {} device busy after COMRESET", port_no);
            port.online.store(false, Ordering::Release);
            return Ok(HkAtaPortProbe::default());
        }

        let sig = port.io.read32(port_reg::SIG);
        let class = AtaDevClass::from_signature(sig);
        let mut cmd = port.io.read32(port_reg::CMD);
        if class == AtaDevClass::Atapi {
            cmd |= port_cmd::ATAPI;
        } else {
            cmd &= !port_cmd::ATAPI;
        }
        port.io.write32(port_reg::CMD, cmd);
        let _ = port.io.read32(port_reg::CMD);

        clear_port_pending(&port.io);
        port.io.write32(port_reg::IE, port_irq::DEF_MASK);
        let _ = port.io.read32(port_reg::IE);
        start_engine(&port.io);
        port.online.store(true, Ordering::Release);

        Ok(HkAtaPortProbe {
            link_online: true,
            dev_class: class as u8,
            sata_spd: ssts::spd(cur_ssts) as u8,
            _pad: 0,
            signature: sig,
        })
    }

    /// Execute one synchronous command on `port_no` using slot 0 and PRDT
    /// scatter-gather coherent DMA buffers.
    #[inline(never)]
    fn port_exec_cmd(
        ctrl: &AhciController,
        port_no: u8,
        cmd: &HkAtaCmd,
    ) -> ModResult<HkAtaCmdResult> {
        if ctrl.quiesced.load(Ordering::Acquire) {
            return Err(ENODEV);
        }
        let Some(Some(port)) = ctrl.ports.get(usize::from(port_no)) else {
            return Err(ENODEV);
        };
        if !port.online.load(Ordering::Acquire) {
            return Ok(HkAtaCmdResult {
                err_flags: ata_err_flags::LINK_DOWN,
                ..HkAtaCmdResult::default()
            });
        }

        let proto = cmd.tf.proto();
        let data_len = if (!proto.is_read() && !proto.is_write()) || cmd.data.is_null() {
            0
        } else {
            cmd.data_len
        };
        if data_len > AHCI_MAX_SG * FRAME_SIZE {
            return Err(EINVAL);
        }
        let dma_len = prdt_even_len(data_len).ok_or(EINVAL)?;
        let n_pages = dma_len.div_ceil(FRAME_SIZE);
        if n_pages > AHCI_MAX_SG {
            return Err(EINVAL);
        }

        // Check out reusable coherent DMA scatter-gather pages so reserving and
        // allocating extra `DmaBox` frames never happens under a spinlock.
        let mut pool = BouncePoolGuard::checkout(port);
        if pool.pages.len() < n_pages {
            pool.pages
                .try_reserve(n_pages - pool.pages.len())
                .map_err(|_| ENOMEM)?;
            while pool.pages.len() < n_pages {
                let page = DmaBox::alloc(ctrl.dma_mask, FRAME_SIZE, false).ok_or(ENOMEM)?;
                pool.pages.push(page);
            }
        }

        // Copy write payload into coherent scatter-gather pages.
        if proto.is_write() && data_len > 0 {
            // SAFETY: caller (`libata`) warrants `cmd.data[..data_len]` is readable.
            let src = unsafe { core::slice::from_raw_parts(cmd.data.cast_const(), data_len) };
            let mut off = 0usize;
            for page in pool.pages.iter().take(n_pages) {
                let cpu = page.cpu_addr();
                let take = (data_len - off).min(FRAME_SIZE);
                // SAFETY: `cpu` is a live `FRAME_SIZE` coherent DMA page.
                unsafe { dma_write_bytes(cpu, &src[off..off + take]) };
                if (take & 1) != 0 && take < FRAME_SIZE {
                    // SAFETY: trailing even-length pad byte within `FRAME_SIZE`.
                    unsafe { write_volatile(cpu.add(take), 0u8) };
                }
                off += take;
            }
        }

        // Populate Command Table (CFIS, optional ATAPI CDB, and PRDT entries).
        // SAFETY: `port.cmd_tbl` is 4 KiB coherent DMA memory, exclusively owned by slot 0.
        unsafe { dma_zero_bytes(port.cmd_tbl.cpu_addr(), AHCI_CMD_TBL_HDR_SZ) };
        let fis_bytes = cmd.tf.to_h2d_fis(0, true).to_bytes();
        // SAFETY: `fis_bytes.len() == 20 <= AHCI_CMD_TBL_HDR_SZ`.
        unsafe { dma_write_bytes(port.cmd_tbl.cpu_addr(), &fis_bytes) };
        if proto.is_atapi() {
            // SAFETY: `AHCI_CMD_TBL_CDB + 16 <= AHCI_CMD_TBL_HDR_SZ`.
            unsafe {
                dma_write_bytes(
                    port.cmd_tbl.cpu_addr().add(AHCI_CMD_TBL_CDB),
                    &cmd.atapi_cdb,
                );
            }
        }

        let mut rem = dma_len;
        for (i, page) in pool.pages.iter().take(n_pages).enumerate() {
            let seg_len = rem.min(FRAME_SIZE);
            let prd = AhciPrdtEntry::new(page.dma_addr().as_u64(), seg_len, false).ok_or(EINVAL)?;
            port.write_prdt_entry(i, prd);
            rem -= seg_len;
        }

        let mut hdr_flags = 0u32;
        if proto.is_write() {
            hdr_flags |= cmd_hdr_opts::WRITE;
        }
        if proto.is_atapi() {
            hdr_flags |= cmd_hdr_opts::ATAPI | cmd_hdr_opts::PREFETCH;
        }
        let opts = cmd_hdr_opts::build(RegH2D::DWORDS, hdr_flags, 0, n_pages as u16);
        port.write_cmd_hdr(0, AhciCmdHdr::new(opts, port.cmd_tbl.dma_addr().as_u64()));

        // Order all normal-memory DMA descriptor/payload writes before the device
        // MMIO doorbell write to `PxCI` (aarch64 `dsb st` via `wmb()`).
        dma_wmb();
        wmb();

        {
            let mut st = port.irq_lock.lock();
            st.active_slot = Some(0);
            st.completed = false;
            st.err_status = 0;
            port.io.write32(port_reg::CI, 1u32 << 0);
            let _ = port.io.read32(port_reg::CI);
        }

        let timeout_ms = u64::from(cmd.timeout_ms.max(1000));
        let _woken = port
            .cmd_wq
            .wait_event_timeout_ms(|| port.irq_lock.lock().completed, timeout_ms);

        let (completed, err_status) = {
            let mut st = port.irq_lock.lock();
            let res = (st.completed, st.err_status);
            st.active_slot = None;
            res
        };

        // Order DMA completion reads after HBA completion interrupt.
        dma_rmb();

        if !completed {
            hk_mod::printkln!(
                "libahci: port {} command {:#04x} timed out (PxCI={:#x}, PxTFD={:#x})",
                port.port_no,
                cmd.tf.command,
                port.io.read32(port_reg::CI),
                port.io.read32(port_reg::TFD)
            );
            kick_engine(ctrl, port);
            return Ok(HkAtaCmdResult {
                err_flags: ata_err_flags::TIMEOUT,
                ..HkAtaCmdResult::default()
            });
        }

        let prdbc = port.read_cmd_prdbc(0) as usize;
        let err_flags = if (err_status & port_irq::ERROR) != 0 {
            classify_port_irq_error(err_status, ctrl.hflags)
        } else {
            ata_err_flags::OK
        };

        // Per AHCI 1.3.1 & Linux `ahci_qc_fill_rtf`: only ATA PIO-In omits a
        // trailing D2H Register FIS; ATAPI PACKET always finishes with D2H.
        let mut result_tf =
            if proto == hk_ata_abi::fis::AtaProtocol::PioIn && err_flags == ata_err_flags::OK {
                let mut raw = [0u8; PioSetup::SIZE];
                // SAFETY: `RX_FIS_PIO_SETUP + 20 <= 256` inside `port.cl_fis`.
                unsafe { dma_read_bytes(port.rx_fis_cpu().add(rx_fis_off::PIO_SETUP), &mut raw) };
                AtaTaskfile::from_pio_setup_fis(&PioSetup::from_bytes(&raw))
            } else {
                let mut raw = [0u8; RegD2H::SIZE];
                // SAFETY: `RX_FIS_D2H_REG + 20 <= 256` inside `port.cl_fis`.
                unsafe { dma_read_bytes(port.rx_fis_cpu().add(rx_fis_off::D2H_REG), &mut raw) };
                AtaTaskfile::from_d2h_fis(&RegD2H::from_bytes(&raw))
            };

        if err_flags != ata_err_flags::OK {
            let tfd = port.io.read32(port_reg::TFD);
            if (result_tf.command & (ata_sts::ERR | ata_sts::DF)) == 0 {
                result_tf.command = (tfd & 0xFF) as u8;
                result_tf.feature = ((tfd >> 8) & 0xFF) as u8;
            }
            kick_engine(ctrl, port);
            return Ok(HkAtaCmdResult {
                result_tf,
                transferred: prdbc.min(data_len),
                err_flags,
                _pad: 0,
            });
        }

        // AHCI 1.3.1 §4.2.2 notes PRDBC is optional for non-ATAPI commands on
        // some HBAs; on clean non-ATAPI completion report `data_len` if PRDBC==0.
        let transferred = if !proto.is_atapi()
            && (result_tf.command & (ata_sts::ERR | ata_sts::DF)) == 0
            && data_len > 0
            && prdbc == 0
        {
            data_len
        } else {
            prdbc.min(data_len)
        };

        // Copy only `transferred` bytes out of reused bounce pages so short
        // reads never overwrite trailing caller bytes with stale DMA data.
        if proto.is_read() && transferred > 0 {
            // SAFETY: caller (`libata`) warrants `cmd.data[..data_len]` is writable
            // and `transferred <= data_len`.
            let dst = unsafe { core::slice::from_raw_parts_mut(cmd.data, transferred) };
            let copy_pages = transferred.div_ceil(FRAME_SIZE).min(n_pages);
            let mut off = 0usize;
            for page in pool.pages.iter().take(copy_pages) {
                let cpu = page.cpu_addr();
                let take = (transferred - off).min(FRAME_SIZE);
                // SAFETY: `cpu` is a live `FRAME_SIZE` coherent DMA page.
                unsafe { dma_read_bytes(cpu.cast_const(), &mut dst[off..off + take]) };
                off += take;
            }
        }

        Ok(HkAtaCmdResult {
            result_tf,
            transferred,
            err_flags: ata_err_flags::OK,
            _pad: 0,
        })
    }

    // ========================================================================
    // `libata` <-> `libahci` callbacks
    // ========================================================================

    /// # Safety
    /// Invoked by `libata.ko` with `ctx` pointing to an owned `Arc<AhciController>`.
    unsafe extern "C" fn ahci_ops_port_reset(
        ctx: *mut c_void,
        port: u8,
        out: *mut HkAtaPortProbe,
    ) -> i32 {
        if ctx.is_null() || out.is_null() {
            return EINVAL;
        }
        // SAFETY: `ctx` is a live `Arc<AhciController>`.
        let ctrl = unsafe { &*ctx.cast::<AhciController>() };
        match port_hardreset(ctrl, port) {
            Ok(probe) => {
                // SAFETY: caller provided writable `out`.
                unsafe { *out = probe };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked by `libata.ko` with `ctx` pointing to an owned `Arc<AhciController>`.
    unsafe extern "C" fn ahci_ops_exec_cmd(
        ctx: *mut c_void,
        port: u8,
        cmd: *const HkAtaCmd,
        res_out: *mut HkAtaCmdResult,
    ) -> i32 {
        if ctx.is_null() || cmd.is_null() || res_out.is_null() {
            return EINVAL;
        }
        // SAFETY: `ctx` is a live `Arc<AhciController>`.
        let ctrl = unsafe { &*ctx.cast::<AhciController>() };
        // SAFETY: caller provides readable `cmd`.
        let cmd_val = unsafe { *cmd };
        match port_exec_cmd(ctrl, port, &cmd_val) {
            Ok(res) => {
                // SAFETY: caller provides writable `res_out`.
                unsafe { *res_out = res };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked once when `libata.ko` drops `AtaHostInner`.
    unsafe extern "C" fn ahci_ops_drop_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Arc::into_raw(ctrl.clone())`.
            unsafe { drop(Arc::from_raw(ctx.cast::<AhciController>())) };
        }
    }

    // ========================================================================
    // Exported C-ABI (`hk_ahci_*`)
    // ========================================================================

    #[inline(never)]
    fn init_controller_inner(
        parent: *const HkDevice,
        mmio_phys: u64,
        mmio_len: usize,
        ctrl_hflags: u32,
        name: &str,
    ) -> ModResult<Arc<AhciController>> {
        if mmio_phys == 0 || mmio_len < host_reg::PORT_BASE + host_reg::PORT_STRIDE {
            return Err(EINVAL);
        }
        // SAFETY: caller (`ahci.ko`) validated BAR5 MMIO physical address and size.
        let io = unsafe { IoRemap::new(mmio_phys, mmio_len) }.ok_or(ENOMEM)?;
        let parent_ref = if parent.is_null() {
            None
        } else {
            // SAFETY: `parent` is live during PCI `probe`.
            unsafe { DeviceRef::from_borrowed_raw(parent) }
        };

        enable_ahci(&io);
        let version = io.read32(host_reg::VS);
        let cap_val = io.read32(host_reg::CAP);
        let cap2_val = if version >= 0x0001_0200 {
            io.read32(host_reg::CAP2)
        } else {
            0
        };
        let raw_pi = io.read32(host_reg::PI);

        let port_map = effective_port_map(cap_val, raw_pi);
        let nr_ports = max_port_slots(cap_val, port_map);
        let nr_slots = cap::nr_cmd_slots(cap_val);
        let dma_mask = ahci_dma_mask(cap_val, ctrl_hflags);

        if !validate_bar_size(mmio_len, cap_val, port_map) {
            hk_mod::printkln!(
                "libahci: BAR too small ({:#x}) for {} port slots (PI={:#x})",
                mmio_len,
                nr_ports,
                port_map
            );
            return Err(ENODEV);
        }

        bios_handoff(&io, version, cap2_val);

        reset_hba(&io, port_map)?;

        // Keep global IRQs masked and ports idle until `hk_ahci_start_host`
        // (after PCI quirks and IRQ handler installation).
        let cur_ghc = io.read32(host_reg::GHC);
        io.write32(host_reg::GHC, (cur_ghc & !ghc::IE) | ghc::AE);
        let _ = io.read32(host_reg::GHC);

        let mut ports = Vec::new();
        ports.try_reserve_exact(nr_ports).map_err(|_| ENOMEM)?;
        for p in 0..nr_ports {
            if (port_map & (1u32 << p)) == 0 {
                ports.push(None);
                continue;
            }
            let Some(port_io) = io.sub(host_reg::port_offset(p), host_reg::PORT_STRIDE) else {
                ports.push(None);
                continue;
            };
            let _ = stop_engine(&port_io);
            let _ = stop_fis_rx(&port_io);
            port_io.write32(port_reg::IE, 0);
            clear_port_pending(&port_io);

            let cl_fis = DmaBox::alloc(dma_mask, FRAME_SIZE, false).ok_or(ENOMEM)?;
            let cmd_tbl = DmaBox::alloc(dma_mask, FRAME_SIZE, false).ok_or(ENOMEM)?;
            let port = AhciPort {
                port_no: p as u8,
                io: port_io,
                cl_fis,
                cmd_tbl,
                bounce_pages: hk_mod::sync::SpinLock::try_new(Vec::new(), 3)?,
                irq_lock: IrqSpinlock::try_new(
                    PortIrqState {
                        active_slot: None,
                        completed: false,
                        err_status: 0,
                    },
                    3,
                )?,
                cmd_wq: WaitQueue::try_new()?,
                online: AtomicBool::new(false),
            };
            ports.push(Some(port));
        }

        // Clear any stale global interrupt status bits.
        let stale_is = io.read32(host_reg::IS);
        if stale_is != 0 {
            io.write32(host_reg::IS, stale_is);
        }

        let mut owned_name = String::new();
        owned_name
            .try_reserve_exact(name.len())
            .map_err(|_| ENOMEM)?;
        owned_name.push_str(name);

        hk_mod::printkln!(
            "libahci: AHCI {}.{} ({} ports, {} slots, port_map={:#x}, {}-bit DMA)",
            (version >> 16) & 0xFFFF,
            (version >> 8) & 0xFF,
            nr_ports,
            nr_slots,
            port_map,
            if dma_mask == u64::MAX { 64 } else { 32 },
        );

        try_arc(AhciController {
            name: owned_name,
            parent: parent_ref,
            io,
            cap: cap_val,
            port_map,
            nr_ports,
            nr_slots,
            dma_mask,
            hflags: ctrl_hflags,
            ports,
            quiesced: AtomicBool::new(false),
            ata_host: AtomicPtr::new(core::ptr::null_mut()),
        })
    }

    /// Initialize an AHCI 1.x controller from its BAR5 physical MMIO window.
    ///
    /// # Safety
    /// `[mmio_phys, mmio_phys + mmio_len)` must be a valid AHCI ABAR MMIO window;
    /// `name[..name_len]` and `err_out` (if non-null) must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_ahci_init_controller(
        parent: *const HkDevice,
        mmio_phys: u64,
        mmio_len: usize,
        ctrl_hflags: u32,
        name: *const u8,
        name_len: usize,
        err_out: *mut i32,
    ) -> *mut HkAhciCtrl {
        let set_err = |e: i32| {
            if !err_out.is_null() {
                // SAFETY: caller provided writable `err_out`.
                unsafe { *err_out = e };
            }
        };
        let cname = if name.is_null() || name_len == 0 {
            "ahci"
        } else {
            // SAFETY: caller contract.
            let bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
            core::str::from_utf8(bytes).unwrap_or("ahci")
        };

        match init_controller_inner(parent, mmio_phys, mmio_len, ctrl_hflags, cname) {
            Ok(ctrl) => Arc::into_raw(ctrl).cast_mut().cast::<HkAhciCtrl>(),
            Err(e) => {
                set_err(e);
                core::ptr::null_mut()
            }
        }
    }
    hk_mod::export_symbol!(hk_ahci_init_controller);

    /// Return the controller's effective implemented port mask (`PI`).
    ///
    /// # Safety
    /// `ctrl` must be a live pointer returned by [`hk_ahci_init_controller`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_ahci_port_map(ctrl: *const HkAhciCtrl) -> u32 {
        if ctrl.is_null() {
            return 0;
        }
        // SAFETY: caller contract.
        unsafe { &*ctrl.cast::<AhciController>() }.port_map
    }
    hk_mod::export_symbol!(hk_ahci_port_map);

    /// Return the controller's cached `HOST_CAP` register value.
    ///
    /// # Safety
    /// `ctrl` must be a live pointer returned by [`hk_ahci_init_controller`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_ahci_cap(ctrl: *const HkAhciCtrl) -> u32 {
        if ctrl.is_null() {
            return 0;
        }
        // SAFETY: caller contract.
        unsafe { &*ctrl.cast::<AhciController>() }.cap
    }
    hk_mod::export_symbol!(hk_ahci_cap);

    /// Shared/single-vector AHCI hardirq handler.
    ///
    /// # Safety
    /// `ctrl` must remain live for the entire duration of the IRQ registration.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_ahci_handle_irq(ctrl: *const HkAhciCtrl) -> bool {
        if ctrl.is_null() {
            return false;
        }
        // SAFETY: caller contract (IRQ unregistered before `hk_ahci_free_controller`).
        let c = unsafe { &*ctrl.cast::<AhciController>() };
        let irq_stat = c.io.read32(host_reg::IS);
        if irq_stat == 0 || irq_stat == u32::MAX {
            return false;
        }

        let masked = irq_stat & c.port_map;
        let mut handled = false;
        for p in 0..c.nr_ports {
            if (masked & (1u32 << p)) == 0 {
                continue;
            }
            if let Some(Some(port)) = c.ports.get(p) {
                let wake = {
                    let mut st = port.irq_lock.lock();
                    let px_is = port.io.read32(port_reg::IS);
                    port.io.write32(port_reg::IS, px_is);
                    let eff_is = if (c.hflags & hflags::IGN_IRQ_IF_ERR) != 0 {
                        px_is & !port_irq::IF_ERR
                    } else {
                        px_is
                    };
                    if (eff_is & port_irq::ERROR) != 0 {
                        let serr = port.io.read32(port_reg::SERR);
                        if serr != 0 {
                            port.io.write32(port_reg::SERR, serr);
                        }
                        if st.active_slot.is_some() {
                            st.err_status = eff_is;
                            st.completed = true;
                            st.active_slot = None;
                            true
                        } else {
                            false
                        }
                    } else if let Some(slot) = st.active_slot {
                        let ci = port.io.read32(port_reg::CI);
                        if (ci & (1u32 << slot)) == 0 {
                            st.completed = true;
                            st.active_slot = None;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                };
                if wake {
                    port.cmd_wq.wake_one();
                }
                handled = true;
            }
        }

        // Clear global `HOST_IRQ_STAT` AFTER clearing all `PxIS` (AHCI 1.1 10.6.2)
        // and flush the posted PCIe write so shared INTx deasserts before EOI.
        c.io.write32(host_reg::IS, irq_stat);
        let _ = c.io.read32(host_reg::IS);
        handled
    }
    hk_mod::export_symbol!(hk_ahci_handle_irq);

    /// Enable HBA interrupts and register the controller with `libata.ko`.
    ///
    /// # Safety
    /// `ctrl` must be a live pointer from [`hk_ahci_init_controller`] whose IRQ
    /// handler is already installed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_ahci_start_host(ctrl: *mut HkAhciCtrl) -> i32 {
        if ctrl.is_null() {
            return EINVAL;
        }
        // SAFETY: borrow `Arc<AhciController>` without consuming caller's reference.
        let c =
            core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(ctrl.cast::<AhciController>()) });

        // Arm per-port FIS reception and spin-up now that PCI quirks (e.g.
        // Intel PCS) and the IRQ handler are in place.
        for port in c.ports.iter().flatten() {
            start_fis_rx(port, c.cap, c.hflags);
            power_up_port(&port.io, c.cap);
            clear_port_pending(&port.io);
        }

        // Clear stale global IRQ status and enable `GHC.IE`.
        let stale = c.io.read32(host_reg::IS);
        if stale != 0 {
            c.io.write32(host_reg::IS, stale);
        }
        let cur_ghc = c.io.read32(host_reg::GHC);
        c.io.write32(host_reg::GHC, cur_ghc | ghc::AE | ghc::IE);
        let _ = c.io.read32(host_reg::GHC);

        let ctx_raw = Arc::into_raw(Arc::clone(&c)).cast_mut().cast::<c_void>();
        let ops = HkAtaHostOps {
            ctx: ctx_raw,
            port_reset: ahci_ops_port_reset,
            exec_cmd: ahci_ops_exec_cmd,
            drop_ctx: Some(ahci_ops_drop_ctx),
            port_mask: c.port_map,
            n_ports: c.nr_ports as u8,
            _pad0: [0; 3],
            can_queue: c.nr_slots.min(32) as i32,
            sg_tablesize: AHCI_MAX_SG as u16,
            _pad1: 0,
        };
        let parent_ptr = c
            .parent
            .as_ref()
            .map_or(core::ptr::null(), DeviceRef::as_ptr);
        let mut err = ENOMEM;
        // SAFETY: `c.name` and `ops` are valid; `hk_ata_host_register` takes ownership of `ctx_raw`.
        let host = unsafe {
            hk_ata_host_register(
                c.name.as_ptr(),
                c.name.len(),
                parent_ptr,
                &raw const ops,
                &raw mut err,
            )
        };
        if host.is_null() {
            let g = c.io.read32(host_reg::GHC);
            c.io.write32(host_reg::GHC, g & !ghc::IE);
            return err;
        }
        c.ata_host.store(host, Ordering::Release);
        0
    }
    hk_mod::export_symbol!(hk_ahci_start_host);

    /// Unregister from `libata.ko`, mask all IRQs, and halt every port engine.
    /// Must be called BEFORE freeing the PCI IRQ registration.
    ///
    /// # Safety
    /// `ctrl` must be null or a live pointer from [`hk_ahci_init_controller`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_ahci_quiesce_controller(ctrl: *mut HkAhciCtrl) {
        if ctrl.is_null() {
            return;
        }
        // SAFETY: caller contract.
        let c = unsafe { &*ctrl.cast::<AhciController>() };

        // 1. Unregister from `libata.ko` (drains SCSI devices, disks, and in-flight I/O).
        let host = c.ata_host.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !host.is_null() {
            // SAFETY: `host` came from `hk_ata_host_register`.
            unsafe { hk_ata_host_unregister(host) };
        }

        c.quiesced.store(true, Ordering::Release);

        // 2. Mask global HBA interrupts and flush.
        let g = c.io.read32(host_reg::GHC);
        c.io.write32(host_reg::GHC, g & !ghc::IE);
        let _ = c.io.read32(host_reg::GHC);

        // 3. Mask per-port IRQs and stop command + FIS RX DMA engines.
        for port in c.ports.iter().flatten() {
            port.online.store(false, Ordering::Release);
            port.io.write32(port_reg::IE, 0);
            let _ = stop_engine(&port.io);
            let _ = stop_fis_rx(&port.io);
            clear_port_pending(&port.io);
            port.cmd_wq.wake_all();
        }

        let is = c.io.read32(host_reg::IS);
        if is != 0 {
            c.io.write32(host_reg::IS, is);
        }
    }
    hk_mod::export_symbol!(hk_ahci_quiesce_controller);

    /// Release the caller's owned `HkAhciCtrl` reference, freeing coherent DMA
    /// allocations and unmapping BAR5 MMIO. Call AFTER freeing the IRQ.
    ///
    /// # Safety
    /// `ctrl` must be null or an owned pointer from [`hk_ahci_init_controller`]
    /// not yet freed, with its IRQ registration already torn down.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_ahci_free_controller(ctrl: *mut HkAhciCtrl) {
        if !ctrl.is_null() {
            // SAFETY: releases the owned `Arc<AhciController>` from `hk_ahci_init_controller`.
            unsafe { drop(Arc::from_raw(ctrl.cast::<AhciController>())) };
        }
    }
    hk_mod::export_symbol!(hk_ahci_free_controller);

    extern "C" fn libahci_init() -> i32 {
        hk_mod::printkln!("libahci: generic AHCI 1.x library initialized");
        0
    }

    extern "C" fn libahci_exit() {
        hk_mod::printkln!("libahci: unloaded");
    }

    hk_mod::define_module! {
        name: "libahci",
        license: "MIT",
        description: "Generic AHCI 1.x SATA Host Bus Adapter library",
        init: libahci_init,
        exit: Some(libahci_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hk_ata_abi::ahci::cap;

    #[test]
    fn ahci_helpers() {
        assert_eq!(ahci_dma_mask(cap::S64A, hflags::NONE), u64::MAX);
        assert_eq!(ahci_dma_mask(cap::S64A, hflags::ONLY_32BIT), 0xFFFF_FFFFu64);
        assert_eq!(ahci_dma_mask(0, hflags::NONE), u64::from(u32::MAX));

        assert_eq!(prdt_even_len(0), Some(0));
        assert_eq!(prdt_even_len(1), Some(2));
        assert_eq!(prdt_even_len(512), Some(512));
        assert_eq!(prdt_even_len(513), Some(514));
        assert_eq!(prdt_even_len(usize::MAX), None);

        assert_eq!(
            classify_port_irq_error(port_irq::TF_ERR, hflags::NONE),
            ata_err_flags::DEV
        );
        assert_eq!(
            classify_port_irq_error(port_irq::TF_ERR | port_irq::IF_ERR, hflags::IGN_IRQ_IF_ERR),
            ata_err_flags::DEV
        );
        assert_eq!(
            classify_port_irq_error(port_irq::HBUS_ERR, hflags::NONE),
            ata_err_flags::HBUS
        );
        assert_eq!(
            classify_port_irq_error(port_irq::CONNECT, hflags::NONE),
            ata_err_flags::LINK_DOWN
        );
    }
}
