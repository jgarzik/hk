//! The controller: handoff from the firmware, reset, interrupt and its ATA
//! host (AHCI 1.3.1, Linux `drivers/ata/libahci.c`)

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use hk_ata_abi::ahci::{
    AHCI_MAX_SG, bohc, cap, cap2, effective_port_map, ghc, hflags, host_reg, max_port_slots,
    port_irq, port_reg, validate_bar_size,
};
use hk_ata_abi::{
    HkAhciCtrl, HkAtaCmd, HkAtaCmdResult, HkAtaHost, HkAtaHostOps, HkAtaPortProbe,
    hk_ata_host_register, hk_ata_host_unregister,
};
use hk_mod::dev::DeviceRef;
use hk_mod::dma::{DmaBox, FRAME_SIZE, IoMem, IoRemap};
use hk_mod::drv_abi::HkDevice;
use hk_mod::err::{EINVAL, EIO, ENODEV, ENOMEM, ModResult};
use hk_mod::sync::{IrqSpinlock, WaitQueue, mdelay, poll_timeout};
use hk_mod::try_arc;

use crate::ahci_dma_mask;
use crate::port::{
    AhciPort, PortIrqState, clear_port_pending, port_exec_cmd, port_hardreset, power_up_port,
    start_fis_rx, stop_engine, stop_fis_rx,
};

/// Generic AHCI controller state owned via `Arc<AhciController>`.
///
/// # Invariants
/// - **Drop order**: `ports` MUST be declared before `io` so every
///   `AhciPort::drop` halts `PxCMD.ST` / `PxCMD.FRE` via `port.io` while
///   `io: IoRemap` is still mapped (Rust drops struct fields in declaration
///   order).
pub(crate) struct AhciController {
    pub(crate) name: String,
    pub(crate) parent: Option<DeviceRef>,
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

// SAFETY: MMIO via `IoRemap` and DMA via `DmaBox` are synchronized by
// `libata`'s per-port mutex and `AhciPort.irq_lock`.
unsafe impl Send for AhciController {}
// SAFETY: same as Send.
unsafe impl Sync for AhciController {}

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
    let c = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(ctrl.cast::<AhciController>()) });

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
