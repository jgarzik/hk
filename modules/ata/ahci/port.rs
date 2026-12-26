//! One port: its DMA memory, engines, reset and commands (AHCI 1.3.1,
//! Linux `drivers/ata/libahci.c`)

extern crate alloc;

use alloc::vec::Vec;
use core::ptr::write_volatile;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::regs::{
    AHCI_CMD_TBL_CDB, AHCI_CMD_TBL_HDR_SZ, AHCI_MAX_CMDS, AHCI_MAX_SG, AhciCmdHdr, AhciPrdtEntry,
    cap, cmd_hdr_opts, hflags, port_cmd, port_irq, port_reg, rx_fis_off, ssts,
};
use hk_ata_abi::fis::{AtaDevClass, AtaTaskfile, PioSetup, RegD2H, RegH2D, status as ata_sts};
use hk_ata_abi::{HkAtaCmd, HkAtaCmdResult, HkAtaPortProbe, ata_cmd_flags, ata_err_flags};
use hk_mod::abi::PAGE_SIZE;
use hk_mod::dma::{DmaBox, IoMem, dma_rmb, dma_wmb, wmb};
use hk_mod::err::{EBUSY, EINVAL, EIO, ENODEV, ENOMEM, ModResult};
use hk_mod::sync::{IrqSpinlock, WaitQueue, mdelay, poll_timeout};

use crate::ctrl::AhciController;
use crate::dma::{dma_read_bytes, dma_read_u32, dma_write_bytes, dma_write_u32, dma_zero_bytes};
use crate::{classify_port_irq_error, port_dma_idle, prdt_even_len};

/// Byte offset of `AhciRxFis` (256-byte aligned) inside `AhciPort::cl_fis`
/// (right after the 1024-byte `AhciCmdHdr[32]` command list).
const RX_FIS_OFFSET: usize = 1024;

pub(crate) struct PortIrqState {
    pub(crate) active_slot: Option<u8>,
    pub(crate) completed: bool,
    pub(crate) err_status: u32,
}

/// Per-port AHCI state and coherent DMA rings.
///
/// # Invariants
/// - `cl_fis` is a 4 KiB coherent page holding `PxCLB` (`0..1024`) and `PxFB`
///   (`1024..1280`); `cmd_tbl` is a 4 KiB coherent page holding the 128-byte
///   Command Table header plus `AHCI_MAX_SG` 16-byte PRDT entries.
/// - Dropped only while `dma_off`: the HBA may write to `cl_fis` and
///   `bounce_pages` otherwise. `AhciController`'s drop leaks a port that
///   does not stop.
/// - `irq_lock` is a pure leaf `IrqSpinlock` (class 3); `cmd_wq` wakes occur
///   only after releasing `irq_lock`.
pub(crate) struct AhciPort {
    pub(crate) port_no: u8,
    pub(crate) io: IoMem,
    /// 4 KiB coherent page: `PxCLB` (1024 B at +0) and `PxFB` (256 B at +1024).
    pub(crate) cl_fis: DmaBox,
    /// 4 KiB coherent page: Command Table header (128 B) + up to 168 PRDT entries (2688 B).
    pub(crate) cmd_tbl: DmaBox,
    /// Reusable 4 KiB coherent DMA pages used as scatter-gather PRDT buffers.
    /// Accessed only by the single thread serialized by `ata`'s `AtaPort.state`.
    pub(crate) bounce_pages: hk_mod::sync::SpinLock<Vec<DmaBox>>,
    /// Pure leaf `IrqSpinlock` (class 3) shared with the hardirq handler (`intr`).
    pub(crate) irq_lock: IrqSpinlock<PortIrqState>,
    /// Wait queue woken after releasing `irq_lock` when a command finishes.
    pub(crate) cmd_wq: WaitQueue,
    pub(crate) online: AtomicBool,
    /// The HBA does not access this port's memory: before `start_fis_rx`
    /// and after a `halt` that succeeded
    pub(crate) dma_off: AtomicBool,
}

impl AhciPort {
    /// Stop the command engine, then the FIS reception (Linux
    /// ahci_deinit_port); false: the port may still do DMA
    pub(crate) fn halt(&self) -> bool {
        if self.dma_off.load(Ordering::Acquire) {
            return true;
        }
        let _ = stop_engine(&self.io).and_then(|()| stop_fis_rx(&self.io));
        let cmd = self.io.read32(port_reg::CMD);
        let off = port_dma_idle(cmd);
        if !off {
            hk_mod::printkln!(
                "ahci: port {} does not stop (PxCMD={:#x})",
                self.port_no,
                cmd
            );
        }
        self.dma_off.store(off, Ordering::Release);
        off
    }

    /// The port's interrupt: acknowledge it and wake the command it ends
    /// (Linux ahci_port_intr)
    pub(crate) fn intr(&self, ctrl_hflags: u32) {
        if self.ack(ctrl_hflags) {
            self.cmd_wq.wake_one();
        }
    }

    /// Acknowledge the port's interrupt; whether it ends the command
    fn ack(&self, ctrl_hflags: u32) -> bool {
        let mut st = self.irq_lock.lock();
        let mut px_is = self.io.read32(port_reg::IS);
        self.io.write32(port_reg::IS, px_is);
        if (ctrl_hflags & hflags::IGN_IRQ_IF_ERR) != 0 {
            px_is &= !port_irq::IF_ERR;
        }
        let error = (px_is & port_irq::ERROR) != 0;
        if error {
            let serr = self.io.read32(port_reg::SERR);
            if serr != 0 {
                self.io.write32(port_reg::SERR, serr);
            }
        }
        let Some(slot) = st.active_slot else {
            return false;
        };
        if error {
            st.err_status = px_is;
        } else if (self.io.read32(port_reg::CI) & (1u32 << slot)) != 0 {
            return false;
        }
        st.completed = true;
        st.active_slot = None;
        true
    }

    fn rx_fis_cpu(&self) -> *mut u8 {
        // SAFETY: `RX_FIS_OFFSET + 256 <= PAGE_SIZE` inside `self.cl_fis`.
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
        let base =
            unsafe { self.cmd_tbl.cpu_addr().add(AHCI_CMD_TBL_HDR_SZ + idx * 16) }.cast::<u32>();
        // SAFETY: 16-byte aligned inside `self.cmd_tbl`.
        unsafe {
            dma_write_u32(base, entry.dba);
            dma_write_u32(base.add(1), entry.dbau);
            dma_write_u32(base.add(2), entry.reserved);
            dma_write_u32(base.add(3), entry.dbc_i);
        }
    }
}

pub(crate) fn start_engine(port_io: &IoMem) {
    let cmd = port_io.read32(port_reg::CMD);
    port_io.write32(port_reg::CMD, cmd | port_cmd::ST);
    let _ = port_io.read32(port_reg::CMD);
}

pub(crate) fn stop_engine(port_io: &IoMem) -> ModResult<()> {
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

pub(crate) fn start_fis_rx(port: &AhciPort, cap_val: u32, ctrl_hflags: u32) {
    port.dma_off.store(false, Ordering::Release);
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

pub(crate) fn stop_fis_rx(port_io: &IoMem) -> ModResult<()> {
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

pub(crate) fn power_up_port(port_io: &IoMem, cap_val: u32) {
    let mut cmd = port_io.read32(port_reg::CMD) & !port_cmd::ICC_MASK;
    cmd |= port_cmd::POD;
    if (cap_val & cap::SSS) != 0 {
        cmd |= port_cmd::SUD;
    }
    port_io.write32(port_reg::CMD, cmd);
    port_io.write32(port_reg::CMD, cmd | port_cmd::ICC_ACTIVE);
    let _ = port_io.read32(port_reg::CMD);
}

pub(crate) fn clear_port_pending(port_io: &IoMem) {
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
pub(crate) fn kick_engine(ctrl: &AhciController, port: &AhciPort) {
    if let Err(e) = stop_engine(&port.io) {
        hk_mod::printkln!(
            "ahci: port {} failed to stop engine ({}) — taking port offline",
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
pub(crate) struct BouncePoolGuard<'a> {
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
pub(crate) fn port_hardreset(ctrl: &AhciController, port_no: u8) -> ModResult<HkAtaPortProbe> {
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
        hk_mod::printkln!("ahci: port {} device busy after COMRESET", port_no);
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
pub(crate) fn port_exec_cmd(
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
    if data_len > AHCI_MAX_SG * PAGE_SIZE {
        return Err(EINVAL);
    }
    let dma_len = prdt_even_len(data_len).ok_or(EINVAL)?;
    let n_pages = dma_len.div_ceil(PAGE_SIZE);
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
            let page = DmaBox::alloc(ctrl.dma_mask, PAGE_SIZE, false).ok_or(ENOMEM)?;
            pool.pages.push(page);
        }
    }

    // The pages hold an earlier command's data
    if proto.is_read() && cmd.flags & ata_cmd_flags::CLEAR_IN != 0 {
        for page in pool.pages.iter().take(n_pages) {
            // SAFETY: a live `PAGE_SIZE` coherent DMA page.
            unsafe { dma_zero_bytes(page.cpu_addr(), PAGE_SIZE) };
        }
    }

    // Copy write payload into coherent scatter-gather pages.
    if proto.is_write() && data_len > 0 {
        // SAFETY: caller (`ata`) warrants `cmd.data[..data_len]` is readable.
        let src = unsafe { core::slice::from_raw_parts(cmd.data.cast_const(), data_len) };
        let mut off = 0usize;
        for page in pool.pages.iter().take(n_pages) {
            let cpu = page.cpu_addr();
            let take = (data_len - off).min(PAGE_SIZE);
            // SAFETY: `cpu` is a live `PAGE_SIZE` coherent DMA page.
            unsafe { dma_write_bytes(cpu, &src[off..off + take]) };
            if (take & 1) != 0 && take < PAGE_SIZE {
                // SAFETY: trailing even-length pad byte within `PAGE_SIZE`.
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
        let seg_len = rem.min(PAGE_SIZE);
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
            "ahci: port {} command {:#04x} timed out (PxCI={:#x}, PxTFD={:#x})",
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
    // A command that may really have moved nothing has cleared pages.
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
        // SAFETY: caller (`ata`) warrants `cmd.data[..data_len]` is writable
        // and `transferred <= data_len`.
        let dst = unsafe { core::slice::from_raw_parts_mut(cmd.data, transferred) };
        let copy_pages = transferred.div_ceil(PAGE_SIZE).min(n_pages);
        let mut off = 0usize;
        for page in pool.pages.iter().take(copy_pages) {
            let cpu = page.cpu_addr();
            let take = (transferred - off).min(PAGE_SIZE);
            // SAFETY: `cpu` is a live `PAGE_SIZE` coherent DMA page.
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
