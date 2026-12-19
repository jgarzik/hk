//! Loadable ATA/SATA Midlayer & SAT-2/SAT-3 Translator (`libata.ko`, Linux
//! `drivers/ata/libata-core.c`, `drivers/ata/libata-scsi.c`).
//!
//! Registers each ATA host with `scsi_mod.ko` (`hk_scsi_host_*`) so existing
//! `sd_mod.ko` (`/dev/sd*`) and `sg.ko` (`/dev/sg*`) automatically attach to
//! SATA/ATA disks without duplicating block or SG_IO plumbing.

#![cfg_attr(not(test), no_std)]

use hk_ata_abi::fis::{AtaProtocol, AtaTaskfile, cmd as ata_cmd, status as ata_sts, tf_flags};
use hk_ata_abi::sat::{ata_to_sense_error, build_ata_passthru_sense, build_sat_fixed_sense};
use hk_ata_abi::{HkAtaCmdResult, ata_err_flags};
use hk_scsi_abi::{
    HkScsiCompletion, SCSI_DIR_FROM_DEV, SCSI_DIR_NONE, SCSI_DIR_TO_DEV, host_status, sam_status,
};

/// Convert an HBA [`HkAtaCmdResult`] into a SCSI [`HkScsiCompletion`]
/// (SAT-2/SAT-3 status & sense translation, Linux `ata_scsi_qc_complete`).
pub fn translate_ata_result(
    res: &HkAtaCmdResult,
    expected_bytes: usize,
    ck_cond: bool,
    is_passthru: bool,
    lba48: bool,
) -> HkScsiCompletion {
    if (res.err_flags & ata_err_flags::LINK_DOWN) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_NO_CONNECT,
            ..HkScsiCompletion::default()
        };
    }
    if (res.err_flags & ata_err_flags::TIMEOUT) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_TIME_OUT,
            ..HkScsiCompletion::default()
        };
    }
    if (res.err_flags & (ata_err_flags::HBUS | ata_err_flags::IF_ERR)) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_ERROR,
            ..HkScsiCompletion::default()
        };
    }

    let dev_err = (res.err_flags & ata_err_flags::DEV) != 0
        || (res.result_tf.command & (ata_sts::ERR | ata_sts::DF)) != 0;
    let transferred = res.transferred.min(expected_bytes);

    if dev_err {
        let (sense, sense_len) = if is_passthru {
            build_ata_passthru_sense(&res.result_tf, lba48, true)
        } else {
            let (sk, asc, ascq) = ata_to_sense_error(res.result_tf.command, res.result_tf.feature);
            build_sat_fixed_sense(sk, asc, ascq)
        };
        return HkScsiCompletion {
            transferred,
            sam_status: sam_status::CHECK_CONDITION,
            reset_ua: false,
            host_status: host_status::DID_OK,
            sense_len,
            sense,
        };
    }

    if is_passthru && ck_cond {
        let (sense, sense_len) = build_ata_passthru_sense(&res.result_tf, lba48, false);
        return HkScsiCompletion {
            transferred,
            sam_status: sam_status::CHECK_CONDITION,
            reset_ua: false,
            host_status: host_status::DID_OK,
            sense_len,
            sense,
        };
    }

    HkScsiCompletion {
        transferred,
        sam_status: sam_status::GOOD,
        reset_ua: false,
        host_status: host_status::DID_OK,
        sense_len: 0,
        sense: [0; hk_scsi_abi::SCSI_SENSE_BUFFERSIZE],
    }
}

/// Convert an HBA [`HkAtaCmdResult`] into a SCSI [`HkScsiCompletion`] for an
/// ATAPI `PACKET` command, decoding the ATAPI sense key from the upper nibble
/// of the ATA error register (`result_tf.feature >> 4`).
pub fn translate_atapi_result(res: &HkAtaCmdResult, expected_bytes: usize) -> HkScsiCompletion {
    if (res.err_flags & ata_err_flags::LINK_DOWN) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_NO_CONNECT,
            ..HkScsiCompletion::default()
        };
    }
    if (res.err_flags & ata_err_flags::TIMEOUT) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_TIME_OUT,
            ..HkScsiCompletion::default()
        };
    }
    if (res.err_flags & (ata_err_flags::HBUS | ata_err_flags::IF_ERR)) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_ERROR,
            ..HkScsiCompletion::default()
        };
    }

    let dev_err = (res.err_flags & ata_err_flags::DEV) != 0
        || (res.result_tf.command & (ata_sts::ERR | ata_sts::DF)) != 0;
    let transferred = res.transferred.min(expected_bytes);

    if dev_err {
        let sk_raw = (res.result_tf.feature >> 4) & 0x0F;
        let sk = if sk_raw != 0 {
            sk_raw
        } else {
            hk_scsi_abi::sense_key::ABORTED_COMMAND
        };
        let (sense, sense_len) = build_sat_fixed_sense(sk, 0x00, 0x00);
        return HkScsiCompletion {
            transferred,
            sam_status: sam_status::CHECK_CONDITION,
            reset_ua: false,
            host_status: host_status::DID_OK,
            sense_len,
            sense,
        };
    }

    HkScsiCompletion {
        transferred,
        sam_status: sam_status::GOOD,
        reset_ua: false,
        host_status: host_status::DID_OK,
        sense_len: 0,
        sense: [0; hk_scsi_abi::SCSI_SENSE_BUFFERSIZE],
    }
}

/// Build an `ATA_CMD_PACKET` (0xA0) taskfile for an ATAPI SCSI command.
///
/// Matches Linux `ata_scsi_pass_thru` / `atapi_xlat`: caps byte-count limit
/// at 63 KiB, rounds odd byte lengths up to even (AHCI Data FIS 4-byte
/// alignment), and only sets `ATAPI_DMADIR` (bit 2) when IDENTIFY PACKET
/// DEVICE word 62 bit 15 (`atapi_dmadir`) is set.
pub fn build_atapi_packet_tf(direction: u8, byte_len: usize, atapi_dmadir: bool) -> AtaTaskfile {
    let proto = match direction {
        SCSI_DIR_FROM_DEV if byte_len > 0 => AtaProtocol::AtapiDmaIn,
        SCSI_DIR_TO_DEV if byte_len > 0 => AtaProtocol::AtapiDmaOut,
        _ => AtaProtocol::AtapiNoData,
    };
    let mut tf = AtaTaskfile::new_cmd(ata_cmd::PACKET, proto);
    if direction == SCSI_DIR_TO_DEV {
        tf.flags |= tf_flags::WRITE;
    }
    if byte_len > 0 && direction != SCSI_DIR_NONE {
        // ATAPI_PKT_DMA (bit 0) | optional ATAPI_DMADIR (bit 2, 1 = to host)
        tf.feature = 0x01
            | if atapi_dmadir && direction == SCSI_DIR_FROM_DEV {
                0x04
            } else {
                0
            };
        let bcl = ((byte_len.min(63 * 1024) + 1) & !1) as u16;
        tf.lbam = (bcl & 0xFF) as u8;
        tf.lbah = (bcl >> 8) as u8;
    }
    tf
}

#[cfg(not(test))]
mod ko {
    extern crate alloc;

    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicI32, Ordering};

    use hk_ata_abi::fis::{
        AtaDevClass, AtaProtocol, AtaTaskfile, cmd as ata_cmd, status as ata_sts,
    };
    use hk_ata_abi::identify::{AtaIdentify, bytes_to_words_into};
    use hk_ata_abi::sat::{SatTranslation, build_sat_fixed_sense, sat_translate};
    use hk_ata_abi::{
        HkAtaCmd, HkAtaCmdResult, HkAtaHost, HkAtaHostOps, HkAtaPortProbe, ata_err_flags,
    };
    use hk_mod::drv_abi::HkDevice;
    use hk_mod::err::{EINVAL, ENODEV, ENOMEM, ModResult, check};
    use hk_mod::sync::{SleepMutex, with_memalloc_noio};
    use hk_mod::work::Work;
    use hk_mod::{try_arc, try_box};
    use hk_scsi_abi::{
        HkScsiCmd, HkScsiCompletion, HkScsiHost, HkScsiHostOps, SCSI_DIR_FROM_DEV, SCSI_DIR_NONE,
        hk_scsi_host_add, hk_scsi_host_alloc, hk_scsi_host_put, hk_scsi_host_remove,
        hk_scsi_host_scan, host_status, sam_status,
    };

    use crate::{build_atapi_packet_tf, translate_ata_result, translate_atapi_result};

    struct AtaDevInfo {
        identify: AtaIdentify,
        raw_id: Box<[u16; 256]>,
    }

    struct AtaPortState {
        present: bool,
        gone: bool,
        class: AtaDevClass,
        info: Option<Box<AtaDevInfo>>,
    }

    struct AtaPort {
        port_no: u8,
        state: SleepMutex<AtaPortState>,
    }

    struct AtaHostInner {
        ops: HkAtaHostOps,
        ports: Vec<AtaPort>,
    }

    // SAFETY: HBA module warrants `ops.ctx` is thread-safe (`Send + Sync`);
    // all per-port I/O is serialized under `AtaPort.state`.
    unsafe impl Send for AtaHostInner {}
    // SAFETY: same as Send.
    unsafe impl Sync for AtaHostInner {}

    impl Drop for AtaHostInner {
        fn drop(&mut self) {
            if let Some(f) = self.ops.drop_ctx {
                // SAFETY: matches `ops.ctx`; invoked once after SCSI host detached.
                unsafe { f(self.ops.ctx) };
            }
        }
    }

    /// Owned host handle returned as `*mut HkAtaHost` to the HBA module.
    /// Keeps `shost` outside `Arc<AtaHostInner>` so there is no reference cycle
    /// between `ScsiHostDev` and `AtaHostInner`.
    ///
    /// # Invariants
    /// - `shost` is either null or a live `HkScsiHost` owned by this handle until
    ///   `hk_ata_host_unregister` calls `hk_scsi_host_remove` and `hk_scsi_host_put`.
    /// - `inner` holds the `HkAtaHostOps` context until all SCSI transport references
    ///   and this handle are dropped.
    struct AtaHostHandle {
        inner: Arc<AtaHostInner>,
        shost: *mut HkScsiHost,
    }

    // SAFETY: owned exclusively by caller between register and unregister.
    unsafe impl Send for AtaHostHandle {}
    // SAFETY: same as Send.
    unsafe impl Sync for AtaHostHandle {}

    #[inline(never)]
    fn alloc_raw_id_box() -> ModResult<Box<[u16; 256]>> {
        let mut v = Vec::new();
        v.try_reserve_exact(256).map_err(|_| ENOMEM)?;
        v.resize(256, 0u16);
        v.into_boxed_slice().try_into().map_err(|_| ENOMEM)
    }

    #[inline(never)]
    fn exec_identify(ops: &HkAtaHostOps, port_no: u8, ata_op: u8) -> ModResult<Box<AtaDevInfo>> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(512).map_err(|_| ENOMEM)?;
        buf.resize(512, 0u8);
        let tf = AtaTaskfile::new_cmd(ata_op, AtaProtocol::PioIn);
        let cmd = HkAtaCmd {
            tf,
            atapi_cdb: [0; 16],
            data: buf.as_mut_ptr(),
            data_len: buf.len(),
            timeout_ms: 5000,
            _pad: 0,
        };
        let mut res = HkAtaCmdResult::default();
        // SAFETY: `ops.ctx`, `cmd`, and `res` are valid for the synchronous call.
        let rc = unsafe { (ops.exec_cmd)(ops.ctx, port_no, &raw const cmd, &raw mut res) };
        if rc != 0
            || res.err_flags != ata_err_flags::OK
            || (res.result_tf.command & (ata_sts::ERR | ata_sts::DF)) != 0
        {
            return Err(if rc != 0 { rc } else { hk_mod::err::EIO });
        }
        let mut raw_id = alloc_raw_id_box()?;
        bytes_to_words_into(&buf, &mut raw_id);
        drop(buf);
        let identify = AtaIdentify::parse(&raw_id);
        try_box(AtaDevInfo { identify, raw_id })
    }

    #[inline(never)]
    fn probe_single_port(ops: &HkAtaHostOps, port_no: u8) -> AtaPortState {
        let empty = AtaPortState {
            present: false,
            gone: false,
            class: AtaDevClass::None,
            info: None,
        };
        if port_no >= 32 || (ops.port_mask & (1u32 << port_no)) == 0 {
            return empty;
        }
        let mut probe = HkAtaPortProbe::default();
        // SAFETY: `ops.ctx` and `probe` are valid.
        let rc = unsafe { (ops.port_reset)(ops.ctx, port_no, &raw mut probe) };
        if rc != 0 || !probe.link_online {
            return empty;
        }

        let mut class = AtaDevClass::from_raw(probe.dev_class);
        if class == AtaDevClass::None || class == AtaDevClass::Unknown {
            // Fallback: try IDENTIFY DEVICE if link is online with unclear signature.
            class = AtaDevClass::Ata;
        }

        match class {
            AtaDevClass::Ata => {
                if let Ok(info) = exec_identify(ops, port_no, ata_cmd::IDENTIFY)
                    && !info.identify.is_atapi
                    && info.identify.has_lba
                    && info.identify.n_sectors > 0
                {
                    let id = &info.identify;
                    let mb = id
                        .n_sectors
                        .saturating_mul(u64::from(id.logical_sector_size))
                        / (1024 * 1024);
                    hk_mod::printkln!(
                        "ata{}: SATA link up (Gen{}), ATA disk: {} ({} MiB, {} B sectors, {})",
                        port_no,
                        probe.sata_spd,
                        id.model_str(),
                        mb,
                        id.logical_sector_size,
                        if id.has_lba48 { "LBA48" } else { "LBA28" },
                    );
                    return AtaPortState {
                        present: true,
                        gone: false,
                        class: AtaDevClass::Ata,
                        info: Some(info),
                    };
                }
                // Some devices respond to IDENTIFY PACKET DEVICE when IDENTIFY fails.
                if let Ok(info) = exec_identify(ops, port_no, ata_cmd::IDENTIFY_PACKET)
                    && info.identify.is_atapi
                {
                    hk_mod::printkln!(
                        "ata{}: SATA link up (Gen{}), ATAPI device: {}",
                        port_no,
                        probe.sata_spd,
                        info.identify.model_str(),
                    );
                    return AtaPortState {
                        present: true,
                        gone: false,
                        class: AtaDevClass::Atapi,
                        info: Some(info),
                    };
                }
                empty
            }
            AtaDevClass::Atapi => {
                if let Ok(info) = exec_identify(ops, port_no, ata_cmd::IDENTIFY_PACKET) {
                    hk_mod::printkln!(
                        "ata{}: SATA link up (Gen{}), ATAPI device: {}",
                        port_no,
                        probe.sata_spd,
                        info.identify.model_str(),
                    );
                    return AtaPortState {
                        present: true,
                        gone: false,
                        class: AtaDevClass::Atapi,
                        info: Some(info),
                    };
                }
                empty
            }
            _ => empty,
        }
    }

    fn execute_atapi(
        ops: &HkAtaHostOps,
        port_no: u8,
        cmd: &HkScsiCmd,
        atapi_dmadir: bool,
    ) -> ModResult<HkScsiCompletion> {
        let mut atapi_cdb = [0u8; 16];
        let clen = usize::from(cmd.cdb_len).min(16);
        atapi_cdb[..clen].copy_from_slice(&cmd.cdb[..clen]);
        let data_len = if cmd.direction == SCSI_DIR_NONE || cmd.data.is_null() {
            0
        } else {
            cmd.data_len
        };
        let data_ptr = if data_len > 0 {
            cmd.data
        } else {
            core::ptr::null_mut()
        };
        let tf = build_atapi_packet_tf(cmd.direction, data_len, atapi_dmadir);
        let ata_cmd = HkAtaCmd {
            tf,
            atapi_cdb,
            data: data_ptr,
            data_len,
            timeout_ms: cmd.timeout_ms.max(5000),
            _pad: 0,
        };
        let mut res = HkAtaCmdResult::default();
        // SAFETY: `ops.ctx`, `ata_cmd`, and `res` are valid for this call.
        let rc = unsafe { (ops.exec_cmd)(ops.ctx, port_no, &raw const ata_cmd, &raw mut res) };
        if rc != 0 {
            return Err(rc);
        }
        Ok(translate_atapi_result(&res, data_len))
    }

    #[inline(never)]
    fn execute_port_scsi(
        inner: &AtaHostInner,
        target: u8,
        lun: u8,
        cmd: &HkScsiCmd,
    ) -> ModResult<HkScsiCompletion> {
        if lun != 0 || usize::from(target) >= inner.ports.len() {
            return Ok(HkScsiCompletion {
                host_status: host_status::DID_NO_CONNECT,
                ..HkScsiCompletion::default()
            });
        }
        let port = &inner.ports[usize::from(target)];
        let st = port.state.lock();
        if st.gone || !st.present {
            return Ok(HkScsiCompletion {
                host_status: host_status::DID_NO_CONNECT,
                ..HkScsiCompletion::default()
            });
        }

        if st.class == AtaDevClass::Atapi {
            let atapi_dmadir = st.info.as_ref().is_some_and(|i| i.identify.atapi_dmadir);
            return execute_atapi(&inner.ops, port.port_no, cmd, atapi_dmadir);
        }

        let Some(ref info) = st.info else {
            return Ok(HkScsiCompletion {
                host_status: host_status::DID_NO_CONNECT,
                ..HkScsiCompletion::default()
            });
        };

        let cdb_len = usize::from(cmd.cdb_len).min(16);
        let cdb = &cmd.cdb[..cdb_len];
        let data_len = if cmd.direction != SCSI_DIR_NONE && !cmd.data.is_null() {
            cmd.data_len
        } else {
            0
        };
        // Only construct `&mut [u8]` for `SCSI_DIR_FROM_DEV` (writable output
        // buffer). For `SCSI_DIR_TO_DEV` writes, `cmd.data` may alias a live
        // `&[u8]` in `sd_mod`, so never create `&mut [u8]` over it.
        let data_in: &mut [u8] = if cmd.direction == SCSI_DIR_FROM_DEV && data_len > 0 {
            // SAFETY: caller (`scsi_mod`) warrants `cmd.data[..data_len]` is uniquely writable.
            unsafe { core::slice::from_raw_parts_mut(cmd.data, data_len) }
        } else {
            &mut []
        };

        match sat_translate(
            &info.identify,
            &info.raw_id,
            cdb,
            cmd.direction,
            data_in,
            data_len,
        ) {
            SatTranslation::Simulated { transferred } => Ok(HkScsiCompletion {
                transferred,
                sam_status: sam_status::GOOD,
                reset_ua: false,
                host_status: host_status::DID_OK,
                sense_len: 0,
                sense: [0; hk_scsi_abi::SCSI_SENSE_BUFFERSIZE],
            }),
            SatTranslation::SenseError {
                sense_key,
                asc,
                ascq,
            } => {
                let (sense, sense_len) = build_sat_fixed_sense(sense_key, asc, ascq);
                Ok(HkScsiCompletion {
                    transferred: 0,
                    sam_status: sam_status::CHECK_CONDITION,
                    reset_ua: false,
                    host_status: host_status::DID_OK,
                    sense_len,
                    sense,
                })
            }
            SatTranslation::ExecuteAta {
                tf,
                data_dir: _,
                transfer_bytes,
                ck_cond,
                is_passthru,
            } => {
                let data_ptr = if transfer_bytes > 0 {
                    cmd.data
                } else {
                    core::ptr::null_mut()
                };
                let ata_cmd = HkAtaCmd {
                    tf,
                    atapi_cdb: [0; 16],
                    data: data_ptr,
                    data_len: transfer_bytes,
                    timeout_ms: cmd.timeout_ms.max(5000),
                    _pad: 0,
                };
                let mut res = HkAtaCmdResult::default();
                // SAFETY: `ops.ctx`, `ata_cmd`, and `res` are valid for the call.
                let rc = unsafe {
                    (inner.ops.exec_cmd)(
                        inner.ops.ctx,
                        port.port_no,
                        &raw const ata_cmd,
                        &raw mut res,
                    )
                };
                if rc != 0 {
                    return Err(rc);
                }
                Ok(translate_ata_result(
                    &res,
                    transfer_bytes,
                    ck_cond,
                    is_passthru,
                    tf.is_lba48(),
                ))
            }
        }
    }

    /// # Safety
    /// Invoked by `scsi_mod.ko` with `ctx` pointing to an owned `Arc<AtaHostInner>`.
    unsafe extern "C" fn ata_scsi_execute(
        ctx: *mut c_void,
        target: u8,
        lun: u8,
        cmd: *const HkScsiCmd,
        comp_out: *mut HkScsiCompletion,
    ) -> i32 {
        if ctx.is_null() || cmd.is_null() || comp_out.is_null() {
            return EINVAL;
        }
        // SAFETY: `ctx` is live while `HostTransport` holds a ref (`HostOpsGuard`).
        let inner = unsafe { &*ctx.cast::<AtaHostInner>() };
        // SAFETY: caller provides a readable `HkScsiCmd`.
        let cmd_val = unsafe { *cmd };
        let res = with_memalloc_noio(|| execute_port_scsi(inner, target, lun, &cmd_val));
        match res {
            Ok(comp) => {
                // SAFETY: caller provides writable `comp_out`.
                unsafe { *comp_out = comp };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked once by `scsi_mod.ko` when `ScsiHostDev` detaches transport ops.
    unsafe extern "C" fn ata_scsi_drop_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Arc::into_raw(inner.clone())`.
            unsafe { drop(Arc::from_raw(ctx.cast::<AtaHostInner>())) };
        }
    }

    /// Wrapper to transfer `*mut HkScsiHost` into a `SYSTEM_WQ` scan closure.
    #[derive(Clone, Copy)]
    struct ScanHostPtr(*mut HkScsiHost);

    impl ScanHostPtr {
        #[inline]
        fn as_ptr(self) -> *mut HkScsiHost {
            self.0
        }
    }

    // SAFETY: `shost` remains live until after `work.flush()` returns synchronously.
    unsafe impl Send for ScanHostPtr {}

    /// Run `hk_scsi_host_scan` on `SYSTEM_WQ` and wait synchronously (`work.flush()`),
    /// matching `modules/usb/core/hub.rs` so deep `modprobe -> pci_probe -> add_disk ->
    /// partition_scan -> AHCI I/O` call chains stay well within the 16 KiB kernel stack
    /// (including under `LOCKDEP=1` on arm64).
    #[inline(never)]
    fn scan_host_on_wq(shost: *mut HkScsiHost) -> ModResult<()> {
        let rc_out = try_arc(AtomicI32::new(0))?;
        let rc_w = rc_out.clone();
        let ptr = ScanHostPtr(shost);
        let work = Work::try_new(move || {
            // SAFETY: `ptr` remains live until `work.flush()` finishes below.
            let rc = unsafe { hk_scsi_host_scan(ptr.as_ptr()) };
            rc_w.store(rc, Ordering::Release);
        })?;
        work.queue_system();
        work.flush();
        check(rc_out.load(Ordering::Acquire))
    }

    #[inline(never)]
    fn register_host_inner(
        name: &[u8],
        parent: *const HkDevice,
        ops: HkAtaHostOps,
    ) -> ModResult<Box<AtaHostHandle>> {
        let n_ports = usize::from(ops.n_ports).min(32);
        if n_ports == 0 {
            if let Some(f) = ops.drop_ctx {
                // SAFETY: caller transferred `ops.ctx`; release on error.
                unsafe { f(ops.ctx) };
            }
            return Err(ENODEV);
        }

        let mut ports = Vec::new();
        if ports.try_reserve_exact(n_ports).is_err() {
            if let Some(f) = ops.drop_ctx {
                // SAFETY: caller transferred `ops.ctx`; release on OOM.
                unsafe { f(ops.ctx) };
            }
            return Err(ENOMEM);
        }

        for p in 0..n_ports {
            let st = probe_single_port(&ops, p as u8);
            // Lockdep class 0 (below `ScsiHostDev.scan` class 1, matching `UsbMscDevice.state`).
            let state = match SleepMutex::try_new(st, 0) {
                Ok(m) => m,
                Err(e) => {
                    if let Some(f) = ops.drop_ctx {
                        // SAFETY: caller transferred `ops.ctx`; release on OOM.
                        unsafe { f(ops.ctx) };
                    }
                    return Err(e);
                }
            };
            ports.push(AtaPort {
                port_no: p as u8,
                state,
            });
        }

        let inner = try_arc(AtaHostInner { ops, ports })?;
        let ctx_raw = Arc::into_raw(inner.clone()).cast_mut().cast::<c_void>();
        let scsi_ops = HkScsiHostOps {
            ctx: ctx_raw,
            execute: ata_scsi_execute,
            drop_ctx: Some(ata_scsi_drop_ctx),
            num_targets: n_ports as u8,
            _pad0: [0; 3],
            max_channel: 0,
            max_lun: 1,
            can_queue: inner.ops.can_queue.max(1),
            cmd_per_lun: 1,
            sg_tablesize: inner.ops.sg_tablesize.max(1),
        };
        let mut err = ENOMEM;
        // SAFETY: `name` and `scsi_ops` are valid; `hk_scsi_host_alloc` takes ownership of `ctx_raw`.
        let shost = unsafe {
            hk_scsi_host_alloc(name.as_ptr(), name.len(), &raw const scsi_ops, &raw mut err)
        };
        if shost.is_null() {
            return Err(err);
        }

        // SAFETY: `shost` and `parent` are live.
        let add_rc = unsafe { hk_scsi_host_add(shost, parent) };
        if add_rc != 0 {
            // SAFETY: release owned `shost`.
            unsafe { hk_scsi_host_put(shost) };
            return Err(add_rc);
        }

        if let Err(e) = scan_host_on_wq(shost) {
            // SAFETY: tear down and release `shost`.
            unsafe {
                hk_scsi_host_remove(shost);
                hk_scsi_host_put(shost);
            }
            return Err(e);
        }

        match try_box(AtaHostHandle { inner, shost }) {
            Ok(h) => Ok(h),
            Err(e) => {
                // SAFETY: tear down `shost` on OOM.
                unsafe {
                    hk_scsi_host_remove(shost);
                    hk_scsi_host_put(shost);
                }
                Err(e)
            }
        }
    }

    /// Register an ATA/SATA HBA host with `libata.ko`, probe all implemented ports,
    /// and attach a `scsi_mod` host so `sd_mod`/`sg` discover SATA disks.
    ///
    /// # Safety
    /// `name[..name_len]` and `ops` must be valid; `parent` may be null or a live
    /// `HkDevice`. On failure, `ops.drop_ctx` is invoked if set.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_ata_host_register(
        name: *const u8,
        name_len: usize,
        parent: *const HkDevice,
        ops: *const HkAtaHostOps,
        err_out: *mut i32,
    ) -> *mut HkAtaHost {
        let set_err = |e: i32| {
            if !err_out.is_null() {
                // SAFETY: caller provided writable `err_out`.
                unsafe { *err_out = e };
            }
        };
        if ops.is_null() {
            set_err(EINVAL);
            return core::ptr::null_mut();
        }
        // SAFETY: caller contract.
        let ops_val = unsafe { *ops };
        let name_bytes = if name.is_null() || name_len == 0 {
            b"ata".as_slice()
        } else {
            // SAFETY: caller contract.
            unsafe { core::slice::from_raw_parts(name, name_len) }
        };

        match register_host_inner(name_bytes, parent, ops_val) {
            Ok(h) => Box::into_raw(h).cast::<HkAtaHost>(),
            Err(e) => {
                set_err(e);
                core::ptr::null_mut()
            }
        }
    }
    hk_mod::export_symbol!(hk_ata_host_register);

    /// Unregister an ATA host, tearing down its SCSI host, disks, and port state.
    ///
    /// # Safety
    /// `host` must be null or a pointer returned by [`hk_ata_host_register`] not yet freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_ata_host_unregister(host: *mut HkAtaHost) {
        if host.is_null() {
            return;
        }
        // SAFETY: caller transfers exclusive ownership of `Box<AtaHostHandle>`.
        let handle = unsafe { Box::from_raw(host.cast::<AtaHostHandle>()) };
        if !handle.shost.is_null() {
            // SAFETY: removes all SCSI devices/targets and synchronously drains transport calls.
            unsafe { hk_scsi_host_remove(handle.shost) };
            for port in &handle.inner.ports {
                port.state.lock().gone = true;
            }
            // SAFETY: releases our owned reference to `shost`.
            unsafe { hk_scsi_host_put(handle.shost) };
        }
        drop(handle);
    }
    hk_mod::export_symbol!(hk_ata_host_unregister);

    extern "C" fn libata_init() -> i32 {
        hk_mod::printkln!("libata: ATA/SATA midlayer & SAT translator initialized");
        0
    }

    extern "C" fn libata_exit() {
        hk_mod::printkln!("libata: unloaded");
    }

    hk_mod::define_module! {
        name: "libata",
        license: "MIT",
        description: "ATA/SATA midlayer and SCSI-to-ATA Translation (SAT) layer",
        init: libata_init,
        exit: Some(libata_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hk_ata_abi::fis::{error as ata_err, status as ata_sts};
    use hk_scsi_abi::{parse_sense_hdr, sense_key};

    #[test]
    fn ata_result_translation() {
        let mut ok = HkAtaCmdResult::default();
        ok.result_tf.command = ata_sts::DRDY | ata_sts::DSC;
        ok.transferred = 512;
        let c = translate_ata_result(&ok, 512, false, false, false);
        assert!(c.is_good());
        assert_eq!(c.transferred, 512);

        // CK_COND on passthrough -> CHECK_CONDITION + descriptor sense 0x72 / 0x09
        let c = translate_ata_result(&ok, 512, true, true, false);
        assert_eq!(c.sam_status, sam_status::CHECK_CONDITION);
        assert_eq!(c.sense[0], 0x72);
        assert_eq!(c.sense[8], 0x09);
        assert_eq!(
            parse_sense_hdr(&c.sense, c.sense_len as usize),
            (sense_key::RECOVERED_ERROR, 0x00, 0x1D)
        );

        // Device error (UNC) -> MEDIUM_ERROR
        let mut derr = HkAtaCmdResult::default();
        derr.err_flags = ata_err_flags::DEV;
        derr.result_tf.command = ata_sts::DRDY | ata_sts::ERR;
        derr.result_tf.feature = ata_err::UNC;
        let c = translate_ata_result(&derr, 512, false, false, false);
        assert_eq!(c.sam_status, sam_status::CHECK_CONDITION);
        assert_eq!(
            parse_sense_hdr(&c.sense, c.sense_len as usize),
            (sense_key::MEDIUM_ERROR, 0x11, 0x04)
        );

        // Timeout -> DID_TIME_OUT
        let mut tmo = HkAtaCmdResult::default();
        tmo.err_flags = ata_err_flags::TIMEOUT;
        let c = translate_ata_result(&tmo, 512, false, false, false);
        assert_eq!(c.host_status, host_status::DID_TIME_OUT);

        // Zero-byte command (e.g. FLUSH CACHE) must report 0 transferred bytes
        let c = translate_ata_result(&ok, 0, false, false, false);
        assert!(c.is_good());
        assert_eq!(c.transferred, 0);

        // ATAPI packet taskfile (DMADIR gating & odd byte-count rounding) & sense decoding
        let tf = build_atapi_packet_tf(SCSI_DIR_FROM_DEV, 2048, true);
        assert_eq!(tf.command, ata_cmd::PACKET);
        assert_eq!(tf.feature, 0x05);
        assert_eq!(u16::from_le_bytes([tf.lbam, tf.lbah]), 2048);

        let tf_nodir = build_atapi_packet_tf(SCSI_DIR_FROM_DEV, 13, false);
        assert_eq!(tf_nodir.feature, 0x01); // DMADIR clear when word 62 bit 15 is 0
        assert_eq!(u16::from_le_bytes([tf_nodir.lbam, tf_nodir.lbah]), 14); // rounded to even

        let mut atapi_err = HkAtaCmdResult::default();
        atapi_err.err_flags = ata_err_flags::DEV;
        atapi_err.result_tf.command = ata_sts::DRDY | ata_sts::ERR;
        atapi_err.result_tf.feature = sense_key::UNIT_ATTENTION << 4;
        let c = translate_atapi_result(&atapi_err, 2048);
        assert_eq!(c.sam_status, sam_status::CHECK_CONDITION);
        assert_eq!(
            parse_sense_hdr(&c.sense, c.sense_len as usize),
            (sense_key::UNIT_ATTENTION, 0x00, 0x00)
        );
    }
}
