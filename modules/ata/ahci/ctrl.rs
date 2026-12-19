//! The controller: handoff from the firmware, reset, interrupt and its ATA
//! host (AHCI 1.3.1, Linux `drivers/ata/libahci.c`)

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use crate::regs::{
    AHCI_MAX_SG, bohc, cap, cap2, effective_port_map, ghc, hflags, host_reg, max_port_slots,
    port_irq, port_reg, validate_bar_size,
};
use hk_ata_abi::{
    HkAtaCmd, HkAtaCmdResult, HkAtaHost, HkAtaHostOps, HkAtaPortProbe, hk_ata_host_register,
    hk_ata_host_unregister,
};
use hk_mod::dev::DeviceRef;
use hk_mod::dma::{DmaBox, FRAME_SIZE, IoMem, IoRemap};
use hk_mod::err::{EINVAL, EIO, ENODEV, ENOMEM, ModResult};
use hk_mod::sync::{IrqSpinlock, ModuleOwner, WaitQueue, mdelay, poll_timeout};
use hk_mod::try_arc;

use crate::ahci_dma_mask;
use crate::port::{
    AhciPort, PortIrqState, clear_port_pending, port_exec_cmd, port_hardreset, power_up_port,
    start_fis_rx, stop_engine, stop_fis_rx,
};

/// Generic AHCI controller state owned via `Arc<AhciController>`.
///
/// Once started it is quiesced before it is dropped; a port whose DMA did
/// not stop by then is leaked with its memory.
pub(crate) struct AhciController {
    pub(crate) parent: DeviceRef,
    pub(crate) ports: Vec<Option<AhciPort>>,
    pub(crate) io: IoRemap,
    pub(crate) cap: u32,
    pub(crate) port_map: u32,
    pub(crate) nr_ports: usize,
    pub(crate) nr_slots: usize,
    pub(crate) dma_mask: u64,
    pub(crate) hflags: u32,
    pub(crate) quiesced: AtomicBool,
    pub(crate) ata_host: AtomicPtr<HkAtaHost>,
}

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
        hk_mod::printkln!("ahci: HBA reset timed out");
        return Err(EIO);
    }

    enable_ahci(io);
    if io.read32(host_reg::PI) == 0 && saved_pi != 0 {
        io.write32(host_reg::PI, saved_pi);
        let _ = io.read32(host_reg::PI);
    }
    Ok(())
}

impl Drop for AhciController {
    fn drop(&mut self) {
        for port in self.ports.iter_mut().filter_map(Option::take) {
            if !port.dma_off.load(Ordering::Acquire) {
                hk_mod::printkln!(
                    "ahci: port {} may still do DMA, its memory is not freed",
                    port.port_no
                );
                core::mem::forget(port);
            }
        }
    }
}

/// # Safety
/// Invoked by `ata.ko` with `ctx` pointing to an owned `Arc<AhciController>`.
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
/// Invoked by `ata.ko` with `ctx` pointing to an owned `Arc<AhciController>`.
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
/// Invoked once when `ata.ko` drops `AtaHostInner`.
unsafe extern "C" fn ahci_ops_drop_ctx(ctx: *mut c_void) {
    if !ctx.is_null() {
        // SAFETY: `ctx` came from `Arc::into_raw(ctrl.clone())`.
        unsafe { drop(Arc::from_raw(ctx.cast::<AhciController>())) };
    }
}

/// What sysfs calls the host (`proc_name`)
const HOST_NAME: &[u8] = b"ahci";

impl AhciController {
    /// Take an AHCI 1.x controller over from the firmware and reset it. Its
    /// interrupts stay masked and its ports idle until `start`
    ///
    /// # Safety
    /// `[mmio_phys, mmio_phys + mmio_len)` is the controller's register
    /// window (BAR 5), and stays so until the result is freed.
    #[inline(never)]
    pub(crate) unsafe fn new(
        parent: DeviceRef,
        mmio_phys: u64,
        mmio_len: usize,
        ctrl_hflags: u32,
    ) -> ModResult<Arc<Self>> {
        if mmio_phys == 0 || mmio_len < host_reg::PORT_BASE + host_reg::PORT_STRIDE {
            return Err(EINVAL);
        }
        // SAFETY: the caller's contract.
        let io = unsafe { IoRemap::new(mmio_phys, mmio_len) }.ok_or(ENOMEM)?;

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
                "ahci: BAR too small ({:#x}) for {} port slots (PI={:#x})",
                mmio_len,
                nr_ports,
                port_map
            );
            return Err(ENODEV);
        }

        bios_handoff(&io, version, cap2_val);

        reset_hba(&io, port_map)?;

        // Keep global IRQs masked and ports idle until `start`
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
                dma_off: AtomicBool::new(true),
            };
            ports.push(Some(port));
        }

        // Clear any stale global interrupt status bits.
        let stale_is = io.read32(host_reg::IS);
        if stale_is != 0 {
            io.write32(host_reg::IS, stale_is);
        }

        hk_mod::printkln!(
            "ahci: AHCI {}.{} ({} ports, {} slots, port_map={:#x}, {}-bit DMA)",
            (version >> 16) & 0xFFFF,
            (version >> 8) & 0xFF,
            nr_ports,
            nr_slots,
            port_map,
            if dma_mask == u64::MAX { 64 } else { 32 },
        );

        try_arc(Self {
            parent,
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

    /// The interrupt handler for all ports; false: not from this controller
    pub(crate) fn handle_irq(&self) -> bool {
        let irq_stat = self.io.read32(host_reg::IS);
        if irq_stat == 0 || irq_stat == u32::MAX {
            return false;
        }

        let masked = irq_stat & self.port_map;
        let mut handled = false;
        for p in 0..self.nr_ports {
            if (masked & (1u32 << p)) == 0 {
                continue;
            }
            if let Some(Some(port)) = self.ports.get(p) {
                let wake = {
                    let mut st = port.irq_lock.lock();
                    let px_is = port.io.read32(port_reg::IS);
                    port.io.write32(port_reg::IS, px_is);
                    let eff_is = if (self.hflags & hflags::IGN_IRQ_IF_ERR) != 0 {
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
        self.io.write32(host_reg::IS, irq_stat);
        let _ = self.io.read32(host_reg::IS);
        handled
    }

    /// Enable the interrupts, whose handler is installed, and register the
    /// host with `ata.ko`, which finds its disks; they pin `owner` while open
    pub(crate) fn start(self: &Arc<Self>, owner: &ModuleOwner) -> ModResult<()> {
        // Arm per-port FIS reception and spin-up now that PCI quirks (e.g.
        // Intel PCS) and the IRQ handler are in place.
        for port in self.ports.iter().flatten() {
            start_fis_rx(port, self.cap, self.hflags);
            power_up_port(&port.io, self.cap);
            clear_port_pending(&port.io);
        }

        // Clear stale global IRQ status and enable `GHC.IE`.
        let stale = self.io.read32(host_reg::IS);
        if stale != 0 {
            self.io.write32(host_reg::IS, stale);
        }
        let cur_ghc = self.io.read32(host_reg::GHC);
        self.io.write32(host_reg::GHC, cur_ghc | ghc::AE | ghc::IE);
        let _ = self.io.read32(host_reg::GHC);

        let ops = HkAtaHostOps {
            ctx: Arc::into_raw(self.clone()).cast_mut().cast::<c_void>(),
            owner: owner.as_ptr(),
            port_reset: ahci_ops_port_reset,
            exec_cmd: ahci_ops_exec_cmd,
            drop_ctx: Some(ahci_ops_drop_ctx),
            port_mask: self.port_map,
            n_ports: self.nr_ports as u8,
            _pad0: [0; 3],
            can_queue: self.nr_slots.min(32) as i32,
            sg_tablesize: AHCI_MAX_SG as u16,
            _pad1: 0,
        };

        let mut err = ENOMEM;
        // SAFETY: the name, the parent and `ops` are valid; the callee owns
        // `ops.ctx` from here on.
        let host = unsafe {
            hk_ata_host_register(
                HOST_NAME.as_ptr(),
                HOST_NAME.len(),
                self.parent.as_ptr(),
                &raw const ops,
                &raw mut err,
            )
        };
        if host.is_null() {
            let g = self.io.read32(host_reg::GHC);
            self.io.write32(host_reg::GHC, g & !ghc::IE);
            return Err(err);
        }
        self.ata_host.store(host, Ordering::Release);
        Ok(())
    }

    /// Stop the DMA of every port, with a reset of the controller if one
    /// does not stop by itself
    fn halt_dma(&self) {
        let halt = || {
            let running = self.ports.iter().flatten().filter(|p| !p.halt());
            running.count() == 0
        };
        if !halt() {
            let _ = reset_hba(&self.io, self.port_map);
            halt();
        }
    }

    /// Unregister from `ata.ko`, mask the interrupts and halt every port's
    /// engines; before the interrupt handler goes
    pub(crate) fn quiesce(&self) {
        // 1. Unregister from `ata.ko` (drains SCSI devices, disks, and in-flight I/O).
        let host = self.ata_host.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !host.is_null() {
            // SAFETY: `host` came from `hk_ata_host_register`.
            unsafe { hk_ata_host_unregister(host) };
        }

        self.quiesced.store(true, Ordering::Release);

        // 2. Mask global HBA interrupts and flush.
        let g = self.io.read32(host_reg::GHC);
        self.io.write32(host_reg::GHC, g & !ghc::IE);
        let _ = self.io.read32(host_reg::GHC);

        // 3. Mask per-port IRQs and stop command + FIS RX DMA engines.
        for port in self.ports.iter().flatten() {
            port.online.store(false, Ordering::Release);
            port.io.write32(port_reg::IE, 0);
        }
        self.halt_dma();
        for port in self.ports.iter().flatten() {
            clear_port_pending(&port.io);
            port.cmd_wq.wake_all();
        }

        let is = self.io.read32(host_reg::IS);
        if is != 0 {
            self.io.write32(host_reg::IS, is);
        }
    }
}
