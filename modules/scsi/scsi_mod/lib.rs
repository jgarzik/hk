//! Loadable SCSI Midlayer (`scsi_mod.ko`, Linux `drivers/scsi/`).
//!
//! Owns `/sys/bus/scsi` (`SCSI_BUS`), `/sys/class/scsi_host`,
//! `/sys/class/scsi_device`, `/sys/class/scsi_disk`, and
//! `/sys/class/scsi_generic`, exports `hk_scsi_*` symbols via `__ksymtab`
//! for `sd_mod.ko`, `sg.ko`, and transport modules (`usb_storage.ko`), and
//! implements full safe `rmmod` cleanup.

#![cfg_attr(not(test), no_std)]

#[cfg(not(test))]
extern crate alloc;

mod ioctl;

use hk_mod::err::{EINVAL, ModResult};
use hk_scsi_abi::{HkScsiCompletion, opcode, parse_sense_hdr, sam_status, sense_key};

/// Wildcard value for channel, target ID, or LUN in sysfs `scan` writes
/// (Linux `SCAN_WILD_CARD`).
pub const SCAN_WILD_CARD: u64 = u64::MAX;

/// Command `op` ended in a check condition that a bus reset explains
/// (Linux scsi_check_sense): not "medium may have changed", which some
/// devices report in place of the reset; TEST UNIT READY is told all
fn reports_reset(op: u8, c: &HkScsiCompletion) -> bool {
    let (key, asc, ascq) = parse_sense_hdr(&c.sense, c.sense_len as usize);
    c.sam_status == sam_status::CHECK_CONDITION
        && op != opcode::TEST_UNIT_READY
        && matches!(key, sense_key::UNIT_ATTENTION | sense_key::NOT_READY)
        && (asc, ascq) != (0x28, 0x00)
}

/// SCSI host states (mirrors Linux `enum scsi_host_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScsiHostState {
    Created = 1,
    Running = 2,
    Cancel = 3,
    Del = 4,
    Recovery = 5,
    CancelRecovery = 6,
    DelRecovery = 7,
}

impl ScsiHostState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Running => "running",
            Self::Cancel => "cancel",
            Self::Del => "deleted",
            Self::Recovery => "recovery",
            Self::CancelRecovery => "cancel/recovery",
            Self::DelRecovery => "deleted/recovery",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "created" => Some(Self::Created),
            "running" => Some(Self::Running),
            "cancel" => Some(Self::Cancel),
            "deleted" => Some(Self::Del),
            "recovery" => Some(Self::Recovery),
            "cancel/recovery" => Some(Self::CancelRecovery),
            "deleted/recovery" => Some(Self::DelRecovery),
            _ => None,
        }
    }
}

pub fn host_state_legal(from: ScsiHostState, to: ScsiHostState) -> bool {
    use ScsiHostState::*;
    from == to
        || match to {
            Created => false,
            Running => matches!(from, Created | Recovery),
            Recovery => matches!(from, Running),
            Cancel => matches!(from, Created | Running | CancelRecovery),
            CancelRecovery => matches!(from, Cancel | Recovery),
            Del => matches!(from, Created | Cancel | DelRecovery),
            DelRecovery => matches!(from, CancelRecovery),
        }
}

/// SCSI device states (mirrors Linux `enum scsi_device_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScsiDeviceState {
    Created = 0,
    Running = 1,
    Cancel = 2,
    Del = 3,
    Quiesce = 4,
    Offline = 5,
    TransportOffline = 6,
    Block = 7,
}

impl ScsiDeviceState {
    pub fn accepts_io(self) -> bool {
        matches!(self, Self::Running)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Running => "running",
            Self::Cancel => "cancel",
            Self::Del => "deleted",
            Self::Quiesce => "quiesce",
            Self::Offline => "offline",
            Self::TransportOffline => "transport-offline",
            Self::Block => "blocked",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "created" => Some(Self::Created),
            "running" => Some(Self::Running),
            "cancel" => Some(Self::Cancel),
            "deleted" => Some(Self::Del),
            "quiesce" => Some(Self::Quiesce),
            "offline" => Some(Self::Offline),
            "transport-offline" => Some(Self::TransportOffline),
            "blocked" => Some(Self::Block),
            _ => None,
        }
    }
}

pub fn device_state_legal(from: ScsiDeviceState, to: ScsiDeviceState) -> bool {
    use ScsiDeviceState::*;
    from == to
        || match to {
            Running => matches!(from, Created | Offline | TransportOffline | Quiesce | Block),
            Offline | TransportOffline => matches!(from, Created | Running | Quiesce | Block),
            Cancel => matches!(
                from,
                Created | Running | Quiesce | Offline | TransportOffline
            ),
            Del => matches!(from, Created | Cancel | Offline | TransportOffline | Block),
            Quiesce => matches!(from, Running | Offline | TransportOffline),
            Block => matches!(from, Running | Created),
            Created => false,
        }
}

fn parse_scan_field(tok: &str) -> ModResult<u64> {
    if tok == "-" {
        Ok(SCAN_WILD_CARD)
    } else {
        tok.parse::<u64>().map_err(|_| EINVAL)
    }
}

/// Parse Linux `/sys/class/scsi_host/hostN/scan` input `"<chan> <id> <lun>"`.
pub fn parse_scan_args(data: &[u8]) -> ModResult<(u64, u64, u64)> {
    let s = core::str::from_utf8(data).map_err(|_| EINVAL)?;
    let mut parts = s.split_whitespace();
    let ch = parse_scan_field(parts.next().ok_or(EINVAL)?)?;
    let id = parse_scan_field(parts.next().ok_or(EINVAL)?)?;
    let lun = parse_scan_field(parts.next().ok_or(EINVAL)?)?;
    if parts.next().is_some() {
        return Err(EINVAL);
    }
    Ok((ch, id, lun))
}

#[cfg(not(test))]
pub(crate) mod runtime {
    use alloc::boxed::Box;
    use alloc::collections::BTreeMap;
    use alloc::format;
    use alloc::string::String;
    use alloc::sync::{Arc, Weak};
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::fmt::Write;
    use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU32, Ordering};

    use hk_mod::dev::{
        Bus, Class, DeviceRef, UeventEnv, dev_create_bin_ro, dev_create_file_rw,
        dev_create_file_show, device_args_named, device_create_raw, device_name_raw,
        driver_ctx_raw,
    };
    use hk_mod::drv_abi::{
        HkBus, HkBusOps, HkClass, HkClassOps, HkDevice, HkDriver, HkDriverOps, HkUeventEnv,
        hk_device_data, hk_driver_register, hk_driver_unregister,
    };
    use hk_mod::err::{EBUSY, EINVAL, EIO, ENODEV, ENOMEM, ETIMEDOUT, ModResult};
    use hk_mod::sync::{Ida, SleepMutex, SpinLock};
    use hk_mod::{try_arc, try_box};
    use hk_scsi_abi::{
        Cdb, HkScsiCmd, HkScsiCompletion, HkScsiDev, HkScsiDevInfo, HkScsiHost, HkScsiHostOps,
        HkScsiSgOps, InquiryData, parse_report_luns, parse_sense_hdr, sam_status, sense_key,
    };

    use crate::{
        SCAN_WILD_CARD, ScsiDeviceState, ScsiHostState, device_state_legal, host_state_legal,
        ioctl, parse_scan_args, reports_reset,
    };

    // ========================================================================
    // Global module state (created in `mod_init`, torn down in `mod_exit`)
    // ========================================================================

    struct ScsiModGlobals {
        bus: Bus,
        host_class: Class,
        device_class: Class,
        disk_class: Class,
        generic_class: Class,
        host_index: Ida,
        sg_ops: SleepMutex<Option<HkScsiSgOps>>,
        live_hosts: SleepMutex<Vec<Weak<ScsiHostDev>>>,
    }

    static GLOBALS: AtomicPtr<ScsiModGlobals> = AtomicPtr::new(core::ptr::null_mut());

    fn globals() -> Option<&'static ScsiModGlobals> {
        let p = GLOBALS.load(Ordering::Acquire);
        if p.is_null() {
            None
        } else {
            // SAFETY: `GLOBALS` lives from `mod_init` until `mod_exit` (after all dependents unload).
            Some(unsafe { &*p })
        }
    }

    /// Tagged device-data stored on every device registered on `SCSI_BUS`.
    enum ScsiBusData {
        Host(Arc<ScsiHostDev>),
        Device(Arc<ScsiDevice>),
    }

    /// # Safety
    /// Invoked by kernel when a `SCSI_BUS` device drops; `ptr` came from `Box::into_raw`.
    unsafe extern "C" fn drop_bus_data(ptr: *mut c_void) {
        if !ptr.is_null() {
            // SAFETY: `ptr` came from `Box::into_raw(try_box(ScsiBusData::...))`.
            unsafe { drop(Box::from_raw(ptr.cast::<ScsiBusData>())) };
        }
    }

    fn sdev_from_hk_device(dev: *const HkDevice) -> Option<Arc<ScsiDevice>> {
        if dev.is_null() {
            return None;
        }
        // SAFETY: `dev` is a live `HkDevice`.
        let raw = unsafe { hk_device_data(dev) };
        if raw.is_null() {
            return None;
        }
        // SAFETY: every `SCSI_BUS` device stores `Box<ScsiBusData>` as its `data`.
        match unsafe { &*raw.cast::<ScsiBusData>() } {
            ScsiBusData::Device(s) => Some(s.clone()),
            ScsiBusData::Host(_) => None,
        }
    }

    fn shost_from_hk_device(dev: *const HkDevice) -> Option<Arc<ScsiHostDev>> {
        if dev.is_null() {
            return None;
        }
        // SAFETY: `dev` is a live `HkDevice`.
        let raw = unsafe { hk_device_data(dev) };
        if raw.is_null() {
            return None;
        }
        // SAFETY: `SCSI_HOST_CLASS` and `scsi_host` devices store `Box<ScsiBusData>`.
        match unsafe { &*raw.cast::<ScsiBusData>() } {
            ScsiBusData::Host(h) => Some(h.clone()),
            ScsiBusData::Device(_) => None,
        }
    }

    // ========================================================================
    // SCSI bus & driver matching
    // ========================================================================

    struct ScsiDrvCtx {
        types: Vec<u8>,
        match_any: bool,
        inner: HkDriverOps,
    }

    /// # Safety
    /// Invoked by `base/dd.rs` during `driver_probe_device` with `ctx` pointing to `ScsiDrvCtx`.
    unsafe extern "C" fn scsi_drv_probe(
        ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        // SAFETY: `ctx` is a live `Box<ScsiDrvCtx>`.
        let drv = unsafe { &*ctx.cast::<ScsiDrvCtx>() };
        // SAFETY: forward to inner driver's `probe`.
        unsafe { (drv.inner.probe)(drv.inner.ctx, dev, bound_out) }
    }

    /// # Safety
    /// Invoked once when the SCSI driver unregisters.
    unsafe extern "C" fn scsi_drv_drop_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Box::into_raw(try_box(ScsiDrvCtx))`.
            let drv = unsafe { Box::from_raw(ctx.cast::<ScsiDrvCtx>()) };
            if let Some(f) = drv.inner.drop_ctx {
                // SAFETY: matches `drv.inner.ctx`.
                unsafe { f(drv.inner.ctx) };
            }
        }
    }

    /// # Safety
    /// Invoked by kernel `BusType::matches` for `SCSI_BUS`.
    unsafe extern "C" fn scsi_bus_match(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        drv: *const HkDriver,
    ) -> bool {
        let Some(sdev) = sdev_from_hk_device(dev) else {
            return false;
        };
        if sdev.inq_periph_qual != 0 {
            return false;
        }
        // SAFETY: `drv` is a live `SCSI_BUS` driver.
        let dctx = unsafe { driver_ctx_raw(drv) };
        if dctx.is_null() {
            return false;
        }
        // SAFETY: every driver registered via `hk_scsi_driver_register` stores `ScsiDrvCtx`.
        let scsi_drv = unsafe { &*dctx.cast::<ScsiDrvCtx>() };
        scsi_drv.match_any || scsi_drv.types.contains(&sdev.dev_type)
    }

    /// # Safety
    /// Invoked by kernel `BusType::uevent` for `SCSI_BUS`.
    unsafe extern "C" fn scsi_bus_uevent(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        env: *mut HkUeventEnv,
    ) {
        let Some(sdev) = sdev_from_hk_device(dev) else {
            return;
        };
        // SAFETY: `env` is live for this callback.
        let mut e = unsafe { UeventEnv::from_raw(env) };
        let modalias = format!("MODALIAS=scsi:t-0x{:02x}", sdev.dev_type);
        e.add(&modalias);
    }

    /// # Safety
    /// Invoked by kernel `Class::devnode` for `scsi_generic` (`/dev/sgN`, mode `0o660`).
    unsafe extern "C" fn sg_devnode(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        buf: *mut u8,
        cap: usize,
        len_out: *mut usize,
        mode_out: *mut u16,
    ) -> bool {
        // SAFETY: `dev` is live.
        let name = unsafe { device_name_raw(dev) };
        let bytes = name.as_bytes();
        let n = bytes.len().min(cap);
        if n > 0 && !buf.is_null() {
            // SAFETY: `buf` is writable for `cap` bytes.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n) };
        }
        // SAFETY: `len_out` and `mode_out` are writable.
        unsafe {
            *len_out = n;
            *mode_out = 0o660;
        }
        true
    }

    // ========================================================================
    // ScsiHostDev, ScsiTarget, ScsiDevice
    // ========================================================================

    struct HostIndex(u32);

    impl HostIndex {
        fn alloc() -> Option<Self> {
            let g = globals()?;
            Some(Self(g.host_index.alloc()))
        }
    }

    impl Drop for HostIndex {
        fn drop(&mut self) {
            if let Some(g) = globals() {
                g.host_index.free(self.0);
            }
        }
    }

    struct HostTransport {
        ops: HkScsiHostOps,
        ctx_owned: core::sync::atomic::AtomicBool,
        detached: core::sync::atomic::AtomicBool,
        active_calls: AtomicU32,
    }

    // SAFETY: transport module warrants `ops.ctx` is Send + Sync.
    unsafe impl Send for HostTransport {}
    // SAFETY: transport module warrants `ops.ctx` is Send + Sync.
    unsafe impl Sync for HostTransport {}

    struct HostOpsGuard<'a>(&'a HostTransport);

    impl Drop for HostOpsGuard<'_> {
        fn drop(&mut self) {
            self.0.active_calls.fetch_sub(1, Ordering::AcqRel);
        }
    }

    impl HostTransport {
        fn new(ops: HkScsiHostOps) -> Self {
            Self {
                ops,
                ctx_owned: core::sync::atomic::AtomicBool::new(true),
                detached: core::sync::atomic::AtomicBool::new(false),
                active_calls: AtomicU32::new(0),
            }
        }

        fn execute(&self, target: u8, lun: u8, cmd: &HkScsiCmd) -> ModResult<HkScsiCompletion> {
            self.active_calls.fetch_add(1, Ordering::SeqCst);
            if self.detached.load(Ordering::SeqCst) {
                self.active_calls.fetch_sub(1, Ordering::AcqRel);
                return Err(ENODEV);
            }
            let _guard = HostOpsGuard(self);
            let mut comp = HkScsiCompletion::default();
            // SAFETY: `cmd` and `comp` are valid while `_guard` is held.
            let rc = unsafe { (self.ops.execute)(self.ops.ctx, target, lun, cmd, &raw mut comp) };
            if rc == 0 { Ok(comp) } else { Err(rc) }
        }

        /// Synchronously detach transport callbacks and invoke `drop_ctx` before the
        /// transport module (e.g., `usb_storage.ko`) unloads, so orphaned
        /// `Arc<ScsiDevice>` / `Arc<ScsiHostDev>` refs never jump into unmapped `.text`.
        fn detach(&self) {
            self.detached.store(true, Ordering::SeqCst);
            while self.active_calls.load(Ordering::SeqCst) != 0 {
                hk_mod::sync::cond_resched();
            }
            if self.ctx_owned.swap(false, Ordering::AcqRel)
                && let Some(f) = self.ops.drop_ctx
            {
                // SAFETY: `detached == true`, `active_calls == 0`, single-drop via `ctx_owned`.
                unsafe { f(self.ops.ctx) };
            }
        }
    }

    impl Drop for HostTransport {
        fn drop(&mut self) {
            if self.ctx_owned.swap(false, Ordering::AcqRel)
                && let Some(f) = self.ops.drop_ctx
            {
                // SAFETY: matches `ops.ctx`.
                unsafe { f(self.ops.ctx) };
            }
        }
    }

    struct HostScanState {
        removed: bool,
        targets: BTreeMap<(u32, u32), Arc<ScsiTarget>>,
        devices: BTreeMap<(u32, u32, u64), Arc<ScsiDevice>>,
    }

    pub(crate) struct ScsiHostDev {
        host_idx: HostIndex,
        transport: HostTransport,
        proc_name: String,
        can_queue: i32,
        cmd_per_lun: i16,
        sg_tablesize: u16,
        unique_id: u32,
        max_channel: u32,
        max_id: u32,
        max_lun: u64,
        state: SpinLock<ScsiHostState>,
        host_busy: AtomicU32,
        /// Bus resets after a failed command: a lone event count, which
        /// each device compares with its `resets_seen`
        resets: AtomicU32,
        scan: SleepMutex<HostScanState>,
        shost_gendev: SpinLock<Option<DeviceRef>>,
        shost_dev: SpinLock<Option<DeviceRef>>,
    }

    impl ScsiHostDev {
        pub fn host_no(&self) -> u32 {
            self.host_idx.0
        }

        pub fn cmd_per_lun(&self) -> i16 {
            self.cmd_per_lun
        }

        pub fn sg_tablesize(&self) -> u16 {
            self.sg_tablesize
        }

        pub fn state(&self) -> ScsiHostState {
            *self.state.lock()
        }

        pub fn set_state(&self, new: ScsiHostState) -> ModResult<()> {
            let mut st = self.state.lock();
            if !host_state_legal(*st, new) {
                return Err(EINVAL);
            }
            *st = new;
            Ok(())
        }

        pub fn gendev(&self) -> Option<DeviceRef> {
            self.shost_gendev.lock().clone()
        }
    }

    struct ScsiTarget {
        dev: DeviceRef,
    }

    struct SgHandle {
        ptr: *mut c_void,
        detach: unsafe extern "C" fn(*mut c_void),
    }

    // SAFETY: `sg.ko` warrants `ptr` is thread-safe and freed via `detach`.
    unsafe impl Send for SgHandle {}
    // SAFETY: same as Send.
    unsafe impl Sync for SgHandle {}

    impl SgHandle {
        fn detach(self) {
            // SAFETY: `self.ptr` came from `HkScsiSgOps::attach`.
            unsafe { (self.detach)(self.ptr) };
        }
    }

    pub(crate) struct ScsiDevice {
        host: Arc<ScsiHostDev>,
        pub channel: u32,
        pub id: u32,
        pub lun: u64,
        pub dev_type: u8,
        pub inq_periph_qual: u8,
        pub scsi_level: u8,
        pub removable: bool,
        pub inquiry: [u8; 36],
        state: SpinLock<ScsiDeviceState>,
        queue_depth: AtomicU32,
        device_busy: AtomicU32,
        device_blocked: AtomicU32,
        iorequest_cnt: AtomicU32,
        iodone_cnt: AtomicU32,
        ioerr_cnt: AtomicU32,
        iotmo_cnt: AtomicU32,
        timeout_secs: AtomicU32,
        /// The host's `resets` when this device last reported one: it
        /// differs while a report is due (Linux expecting_cc_ua). Two
        /// commands may race for one report, as in Linux
        resets_seen: AtomicU32,
        evt_media_change: AtomicU8,
        gendev: SpinLock<Option<DeviceRef>>,
        sdev_dev: SpinLock<Option<DeviceRef>>,
        sg: SpinLock<Option<SgHandle>>,
    }

    impl ScsiDevice {
        pub fn host(&self) -> &Arc<ScsiHostDev> {
            &self.host
        }

        pub fn host_no(&self) -> u32 {
            self.host.host_no()
        }

        pub fn name(&self) -> String {
            format!(
                "{}:{}:{}:{}",
                self.host_no(),
                self.channel,
                self.id,
                self.lun
            )
        }

        pub fn gendev(&self) -> Option<DeviceRef> {
            self.gendev.lock().clone()
        }

        pub fn state(&self) -> ScsiDeviceState {
            *self.state.lock()
        }

        pub fn set_state(&self, new: ScsiDeviceState) -> ModResult<()> {
            let mut st = self.state.lock();
            if !device_state_legal(*st, new) {
                return Err(EINVAL);
            }
            *st = new;
            Ok(())
        }

        pub fn cancel(&self) -> bool {
            let mut st = self.state.lock();
            for to in [ScsiDeviceState::Cancel, ScsiDeviceState::Del] {
                if *st != to && device_state_legal(*st, to) {
                    *st = to;
                    return true;
                }
            }
            false
        }

        pub fn mark_deleted(&self) {
            let _ = self.set_state(ScsiDeviceState::Del);
        }

        pub fn accepts_io(&self) -> bool {
            self.state().accepts_io()
        }

        pub fn queue_depth(&self) -> u32 {
            self.queue_depth.load(Ordering::Acquire)
        }

        pub fn timeout_secs(&self) -> u32 {
            self.timeout_secs.load(Ordering::Acquire)
        }

        pub fn set_timeout_secs(&self, secs: u32) {
            self.timeout_secs.store(secs, Ordering::Release);
        }

        pub fn execute_cmd(&self, cmd: &HkScsiCmd) -> ModResult<HkScsiCompletion> {
            if !self.accepts_io() {
                return Err(ENODEV);
            }
            self.iorequest_cnt.fetch_add(1, Ordering::Relaxed);
            self.device_busy.fetch_add(1, Ordering::AcqRel);
            self.host.host_busy.fetch_add(1, Ordering::AcqRel);

            let mut res = self
                .host
                .transport
                .execute(self.id as u8, self.lun as u8, cmd);
            match &mut res {
                Ok(comp) => comp.reset_ua = self.take_reset_ua(cmd.cdb[0], comp),
                Err(EIO | ETIMEDOUT) => {
                    self.host.resets.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {}
            }

            self.host.host_busy.fetch_sub(1, Ordering::AcqRel);
            self.device_busy.fetch_sub(1, Ordering::AcqRel);
            self.iodone_cnt.fetch_add(1, Ordering::Relaxed);

            match &res {
                Ok(comp) if !comp.is_good() => {
                    self.ioerr_cnt.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) if *e == ETIMEDOUT => {
                    self.ioerr_cnt.fetch_add(1, Ordering::Relaxed);
                    self.iotmo_cnt.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    self.ioerr_cnt.fetch_add(1, Ordering::Relaxed);
                }
                Ok(_) => {}
            }
            res
        }

        /// The sense data is the report due after a reset
        fn take_reset_ua(&self, op: u8, comp: &HkScsiCompletion) -> bool {
            let now = self.host.resets.load(Ordering::Relaxed);
            reports_reset(op, comp) && self.resets_seen.swap(now, Ordering::Relaxed) != now
        }

        fn attach_sg_with(self: &Arc<Self>, ops: &HkScsiSgOps) {
            if self.sg.lock().is_some() {
                return;
            }
            let Some(gd) = self.gendev() else { return };
            let mut sg_ptr: *mut c_void = core::ptr::null_mut();
            // SAFETY: `self` and `gd` are live; `sg_ptr` is writable.
            let rc = unsafe {
                (ops.attach)(
                    ops.ctx,
                    Arc::as_ptr(self).cast::<HkScsiDev>(),
                    gd.as_ptr(),
                    &raw mut sg_ptr,
                )
            };
            if rc == 0 && !sg_ptr.is_null() {
                let handle = SgHandle {
                    ptr: sg_ptr,
                    detach: ops.detach,
                };
                let prev = self.sg.lock().replace(handle);
                if let Some(old) = prev {
                    old.detach();
                }
            }
        }

        fn detach_sg(&self) {
            let old = self.sg.lock().take();
            if let Some(h) = old {
                h.detach();
            }
        }
    }

    fn c_prefix(slice: &[u8]) -> &[u8] {
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        &slice[..end]
    }

    fn teardown_sdev(sdev: &Arc<ScsiDevice>) {
        if !sdev.cancel() {
            return;
        }
        sdev.detach_sg();
        let sdev_dev = sdev.sdev_dev.lock().take();
        if let Some(d) = sdev_dev {
            d.del();
        }
        let gendev = sdev.gendev.lock().take();
        if let Some(d) = gendev {
            d.del();
        }
        sdev.mark_deleted();
    }

    fn scsi_remove_device(sdev: &Arc<ScsiDevice>) {
        let shost = sdev.host();
        let mut scan = shost.scan.lock();
        let key = (sdev.channel, sdev.id, sdev.lun);
        let Some(removed) = scan.devices.remove(&key) else {
            return;
        };
        if !Arc::ptr_eq(&removed, sdev) {
            scan.devices.insert(key, removed);
            return;
        }
        teardown_sdev(sdev);
        let target_key = (sdev.channel, sdev.id);
        let has_luns = scan
            .devices
            .keys()
            .any(|&(c, i, _)| c == sdev.channel && i == sdev.id);
        if !has_luns && let Some(target) = scan.targets.remove(&target_key) {
            target.dev.del();
        }
    }

    // ========================================================================
    // Host & Device Sysfs attributes
    // ========================================================================

    /// # Safety
    /// Invoked by `hk_device_create` for `/sys/class/scsi_host/hostN`.
    unsafe extern "C" fn shost_attrs_cb(_ctx: *mut c_void, dev: *const HkDevice) -> i32 {
        match shost_attrs(dev) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    fn shost_attrs(dev: *const HkDevice) -> ModResult<()> {
        let shost = shost_from_hk_device(dev).ok_or(ENODEV)?;
        let proc_name = shost.proc_name.clone();
        let can_queue = shost.can_queue;
        let cmd_per_lun = shost.cmd_per_lun;
        let sg_tablesize = shost.sg_tablesize;
        let unique_id = shost.unique_id;

        // SAFETY: `dev` is live during `attrs` callback.
        unsafe {
            dev_create_file_show(dev, "proc_name", 0o444, move |o| {
                let _ = writeln!(o, "{proc_name}");
            })?;
            dev_create_file_show(dev, "can_queue", 0o444, move |o| {
                let _ = writeln!(o, "{can_queue}");
            })?;
            dev_create_file_show(dev, "cmd_per_lun", 0o444, move |o| {
                let _ = writeln!(o, "{cmd_per_lun}");
            })?;
            dev_create_file_show(dev, "sg_tablesize", 0o444, move |o| {
                let _ = writeln!(o, "{sg_tablesize}");
            })?;
            dev_create_file_show(dev, "unique_id", 0o444, move |o| {
                let _ = writeln!(o, "{unique_id}");
            })?;
            let w = Arc::downgrade(&shost);
            dev_create_file_show(dev, "host_busy", 0o444, move |o| {
                if let Some(h) = w.upgrade() {
                    let _ = writeln!(o, "{}", h.host_busy.load(Ordering::Acquire));
                }
            })?;
            dev_create_file_show(dev, "supported_mode", 0o444, |o| {
                let _ = writeln!(o, "Initiator");
            })?;
            dev_create_file_show(dev, "active_mode", 0o444, |o| {
                let _ = writeln!(o, "Initiator");
            })?;
            let w_show = Arc::downgrade(&shost);
            let w_store = Arc::downgrade(&shost);
            dev_create_file_rw(
                dev,
                "state",
                0o644,
                move |o| {
                    let h = w_show.upgrade().ok_or(ENODEV)?;
                    let _ = writeln!(o, "{}", h.state().as_str());
                    Ok(())
                },
                move |data| {
                    let h = w_store.upgrade().ok_or(ENODEV)?;
                    let s = core::str::from_utf8(data)
                        .map_err(|_| EINVAL)?
                        .trim_end_matches('\n');
                    let st = ScsiHostState::parse(s).ok_or(EINVAL)?;
                    h.set_state(st)?;
                    Ok(data.len())
                },
            )?;
            let w_scan = Arc::downgrade(&shost);
            dev_create_file_rw(
                dev,
                "scan",
                0o200,
                |_| Err(EIO),
                move |data| {
                    let h = w_scan.upgrade().ok_or(ENODEV)?;
                    let (ch, id, lun) = parse_scan_args(data)?;
                    scsi_scan_host_selected(&h, ch, id, lun)?;
                    Ok(data.len())
                },
            )?;
        }
        Ok(())
    }

    /// # Safety
    /// Invoked by `hk_device_create` for `/sys/bus/scsi/devices/H:C:I:L`.
    unsafe extern "C" fn sdev_attrs_cb(_ctx: *mut c_void, dev: *const HkDevice) -> i32 {
        match sdev_attrs(dev) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    fn sdev_attrs(dev: *const HkDevice) -> ModResult<()> {
        let sdev = sdev_from_hk_device(dev).ok_or(ENODEV)?;
        let dev_type = sdev.dev_type;
        let scsi_level = sdev.scsi_level;
        let vendor: Vec<u8> = hk_mod::try_to_vec(c_prefix(&sdev.inquiry[8..16]))?;
        let model: Vec<u8> = hk_mod::try_to_vec(c_prefix(&sdev.inquiry[16..32]))?;
        let rev: Vec<u8> = hk_mod::try_to_vec(c_prefix(&sdev.inquiry[32..36]))?;

        // SAFETY: `dev` is live during `attrs` callback.
        unsafe {
            dev_create_file_show(dev, "type", 0o444, move |o| {
                let _ = writeln!(o, "{dev_type}");
            })?;
            dev_create_file_show(dev, "scsi_level", 0o444, move |o| {
                let _ = writeln!(o, "{scsi_level}");
            })?;
            dev_create_file_show(dev, "vendor", 0o444, move |o| {
                o.bytes(&vendor);
                o.bytes(b"\n");
            })?;
            dev_create_file_show(dev, "model", 0o444, move |o| {
                o.bytes(&model);
                o.bytes(b"\n");
            })?;
            dev_create_file_show(dev, "rev", 0o444, move |o| {
                o.bytes(&rev);
                o.bytes(b"\n");
            })?;
            dev_create_file_show(dev, "modalias", 0o444, move |o| {
                let _ = writeln!(o, "scsi:t-0x{dev_type:02x}");
            })?;
            dev_create_file_show(dev, "iocounterbits", 0o444, |o| {
                let _ = writeln!(o, "32");
            })?;

            let w = Arc::downgrade(&sdev);
            dev_create_file_show(dev, "queue_depth", 0o444, move |o| {
                if let Some(s) = w.upgrade() {
                    let _ = writeln!(o, "{}", s.queue_depth());
                }
            })?;
            let w = Arc::downgrade(&sdev);
            dev_create_file_show(dev, "device_busy", 0o444, move |o| {
                if let Some(s) = w.upgrade() {
                    let _ = writeln!(o, "{}", s.device_busy.load(Ordering::Acquire));
                }
            })?;
            let w = Arc::downgrade(&sdev);
            dev_create_file_show(dev, "device_blocked", 0o444, move |o| {
                if let Some(s) = w.upgrade() {
                    let _ = writeln!(o, "{}", s.device_blocked.load(Ordering::Acquire));
                }
            })?;
            let w = Arc::downgrade(&sdev);
            dev_create_file_show(dev, "iorequest_cnt", 0o444, move |o| {
                if let Some(s) = w.upgrade() {
                    let _ = writeln!(o, "0x{:x}", s.iorequest_cnt.load(Ordering::Relaxed));
                }
            })?;
            let w = Arc::downgrade(&sdev);
            dev_create_file_show(dev, "iodone_cnt", 0o444, move |o| {
                if let Some(s) = w.upgrade() {
                    let _ = writeln!(o, "0x{:x}", s.iodone_cnt.load(Ordering::Relaxed));
                }
            })?;
            let w = Arc::downgrade(&sdev);
            dev_create_file_show(dev, "ioerr_cnt", 0o444, move |o| {
                if let Some(s) = w.upgrade() {
                    let _ = writeln!(o, "0x{:x}", s.ioerr_cnt.load(Ordering::Relaxed));
                }
            })?;
            let w = Arc::downgrade(&sdev);
            dev_create_file_show(dev, "iotmo_cnt", 0o444, move |o| {
                if let Some(s) = w.upgrade() {
                    let _ = writeln!(o, "0x{:x}", s.iotmo_cnt.load(Ordering::Relaxed));
                }
            })?;
            let w = Arc::downgrade(&sdev);
            dev_create_file_show(dev, "evt_media_change", 0o444, move |o| {
                if let Some(s) = w.upgrade() {
                    let _ = writeln!(o, "{}", s.evt_media_change.load(Ordering::Relaxed));
                }
            })?;

            let w_show = Arc::downgrade(&sdev);
            let w_store = Arc::downgrade(&sdev);
            dev_create_file_rw(
                dev,
                "state",
                0o644,
                move |o| {
                    let s = w_show.upgrade().ok_or(ENODEV)?;
                    let _ = writeln!(o, "{}", s.state().as_str());
                    Ok(())
                },
                move |data| {
                    let s = w_store.upgrade().ok_or(ENODEV)?;
                    let txt = core::str::from_utf8(data)
                        .map_err(|_| EINVAL)?
                        .trim_end_matches('\n');
                    let Some(target @ (ScsiDeviceState::Running | ScsiDeviceState::Offline)) =
                        ScsiDeviceState::parse(txt)
                    else {
                        return Err(EINVAL);
                    };
                    match s.state() {
                        ScsiDeviceState::Running | ScsiDeviceState::Offline => {
                            s.set_state(target)?;
                            Ok(data.len())
                        }
                        _ => Err(EINVAL),
                    }
                },
            )?;

            let w_show = Arc::downgrade(&sdev);
            let w_store = Arc::downgrade(&sdev);
            dev_create_file_rw(
                dev,
                "timeout",
                0o644,
                move |o| {
                    let s = w_show.upgrade().ok_or(ENODEV)?;
                    let _ = writeln!(o, "{}", s.timeout_secs());
                    Ok(())
                },
                move |data| {
                    let s = w_store.upgrade().ok_or(ENODEV)?;
                    let txt = core::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                    let secs = txt.parse::<u32>().map_err(|_| EINVAL)?;
                    if secs == 0 {
                        return Err(EINVAL);
                    }
                    s.set_timeout_secs(secs);
                    Ok(data.len())
                },
            )?;

            let w_rescan = Arc::downgrade(&sdev);
            dev_create_file_rw(
                dev,
                "rescan",
                0o200,
                |_| Err(EIO),
                move |data| {
                    let s = w_rescan.upgrade().ok_or(ENODEV)?;
                    if !s.accepts_io() {
                        return Err(ENODEV);
                    }
                    let _ = probe_inquiry(&s.host.transport, s.id as u8, s.lun as u8);
                    Ok(data.len())
                },
            )?;

            let w_del = Arc::downgrade(&sdev);
            dev_create_file_rw(
                dev,
                "delete",
                0o200,
                |_| Err(EIO),
                move |data| {
                    let s = w_del.upgrade().ok_or(ENODEV)?;
                    let _brk = s.gendev().and_then(|d| d.break_active_protection("delete"));
                    scsi_remove_device(&s);
                    Ok(data.len())
                },
            )?;

            let w_inq = Arc::downgrade(&sdev);
            dev_create_bin_ro(dev, "inquiry", 0o444, 36, move |off, buf| {
                let s = w_inq.upgrade().ok_or(ENODEV)?;
                let start = off as usize;
                if start >= s.inquiry.len() {
                    return Ok(0);
                }
                let n = (s.inquiry.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&s.inquiry[start..start + n]);
                Ok(n)
            })?;
        }
        Ok(())
    }

    // ========================================================================
    // Scanning (Linux drivers/scsi/scsi_scan.c)
    // ========================================================================

    #[inline(never)]
    fn probe_inquiry(transport: &HostTransport, target: u8, lun: u8) -> Option<InquiryData> {
        let mut data = try_box(InquiryData::default()).ok()?;
        for attempt in 0..3 {
            let cmd = HkScsiCmd::read(Cdb::inquiry(36), (&raw mut *data).cast::<u8>(), 36, 5000);
            match transport.execute(target, lun, &cmd) {
                Ok(comp) if comp.is_good() && comp.transferred >= 36 => return Some(*data),
                Ok(comp) if comp.sam_status == sam_status::CHECK_CONDITION => {
                    let (sk, _, _) = parse_sense_hdr(&comp.sense, comp.sense_len as usize);
                    if attempt < 2
                        && (sk == sense_key::UNIT_ATTENTION
                            || sk == sense_key::NOT_READY
                            || sk == sense_key::NO_SENSE)
                    {
                        continue;
                    }
                    return None;
                }
                _ => return None,
            }
        }
        None
    }

    #[inline(never)]
    fn probe_report_luns(transport: &HostTransport, target: u8) -> Option<Vec<u64>> {
        const BUF_LEN: usize = 8 + 64 * 8;
        let mut buf = Vec::new();
        buf.try_reserve_exact(BUF_LEN).ok()?;
        buf.resize(BUF_LEN, 0u8);
        for attempt in 0..3 {
            let cmd = HkScsiCmd::read(
                Cdb::report_luns(BUF_LEN as u32),
                buf.as_mut_ptr(),
                BUF_LEN,
                5000,
            );
            match transport.execute(target, 0, &cmd) {
                Ok(comp) if comp.is_good() => {
                    return parse_report_luns(&buf[..comp.transferred.min(BUF_LEN)]);
                }
                Ok(comp) if comp.sam_status == sam_status::CHECK_CONDITION => {
                    let (sk, _, _) = parse_sense_hdr(&comp.sense, comp.sense_len as usize);
                    if attempt < 2 && sk == sense_key::UNIT_ATTENTION {
                        continue;
                    }
                    return None;
                }
                _ => return None,
            }
        }
        None
    }

    fn scsi_scan_host_selected(
        shost: &Arc<ScsiHostDev>,
        channel: u64,
        id: u64,
        lun: u64,
    ) -> ModResult<()> {
        if channel != SCAN_WILD_CARD && channel > u64::from(shost.max_channel) {
            return Err(EINVAL);
        }
        if id != SCAN_WILD_CARD && id >= u64::from(shost.max_id) {
            return Err(EINVAL);
        }
        if lun != SCAN_WILD_CARD && lun >= shost.max_lun {
            return Err(EINVAL);
        }

        let mut scan = shost.scan.lock();
        if scan.removed || shost.state() != ScsiHostState::Running {
            return Ok(());
        }

        let ch_start = if channel == SCAN_WILD_CARD {
            0
        } else {
            channel as u32
        };
        let ch_end = if channel == SCAN_WILD_CARD {
            shost.max_channel
        } else {
            channel as u32
        };
        let id_start = if id == SCAN_WILD_CARD { 0 } else { id as u32 };
        let id_end = if id == SCAN_WILD_CARD {
            shost.max_id.saturating_sub(1)
        } else {
            id as u32
        };

        for ch in ch_start..=ch_end {
            for tid in id_start..=id_end {
                if lun == SCAN_WILD_CARD {
                    scan_target_all_luns(shost, &mut scan, ch, tid);
                } else {
                    let _ = probe_and_add_lun(shost, &mut scan, ch, tid, lun);
                }
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn scan_target_all_luns(
        shost: &Arc<ScsiHostDev>,
        scan: &mut HostScanState,
        channel: u32,
        id: u32,
    ) {
        let Some(inq0) = probe_inquiry(&shost.transport, id as u8, 0) else {
            return;
        };
        let pq = inq0.peripheral_qualifier();
        if pq == 3 && inq0.device_type() == 0x1F {
            return;
        }
        if pq == 0 {
            let _ = add_lun_with_inquiry(shost, scan, channel, id, 0, &inq0);
        }
        if shost.max_lun <= 1 {
            return;
        }

        let scsi_level = inq0.scsi_level();
        if scsi_level >= 3
            && let Some(luns) = probe_report_luns(&shost.transport, id as u8)
        {
            for l in luns {
                if l == 0 || l >= shost.max_lun {
                    continue;
                }
                let _ = probe_and_add_lun(shost, scan, channel, id, l);
            }
            return;
        }

        let max_seq = shost.max_lun.min(8);
        for l in 1..max_seq {
            match probe_and_add_lun(shost, scan, channel, id, l) {
                Ok(true) => {}
                _ => break,
            }
        }
    }

    #[inline(never)]
    fn probe_and_add_lun(
        shost: &Arc<ScsiHostDev>,
        scan: &mut HostScanState,
        channel: u32,
        id: u32,
        lun: u64,
    ) -> ModResult<bool> {
        if scan.devices.contains_key(&(channel, id, lun)) {
            return Ok(true);
        }
        let Some(inq) = probe_inquiry(&shost.transport, id as u8, lun as u8) else {
            return Ok(false);
        };
        if inq.peripheral_qualifier() != 0 {
            return Ok(false);
        }
        add_lun_with_inquiry(shost, scan, channel, id, lun, &inq)?;
        Ok(true)
    }

    #[inline(never)]
    fn ensure_scsi_target(
        g: &ScsiModGlobals,
        shost: &Arc<ScsiHostDev>,
        host_gendev: &DeviceRef,
        scan: &mut HostScanState,
        channel: u32,
        id: u32,
    ) -> ModResult<(Arc<ScsiTarget>, bool)> {
        if let Some(t) = scan.targets.get(&(channel, id)) {
            return Ok((t.clone(), false));
        }
        let tname = format!("target{}:{}:{}", shost.host_no(), channel, id);
        let mut args = device_args_named(&tname);
        args.parent = host_gendev.as_ptr();
        args.bus = g.bus.as_ptr();
        args.devtype = b"scsi_target".as_ptr();
        args.devtype_len = b"scsi_target".len();
        // SAFETY: all pointers in `args` are valid for the call.
        let tdev = unsafe { device_create_raw(args) }?;
        let t = match try_arc(ScsiTarget { dev: tdev.clone() }) {
            Ok(t) => t,
            Err(e) => {
                tdev.del();
                return Err(e);
            }
        };
        scan.targets.insert((channel, id), t.clone());
        Ok((t, true))
    }

    #[inline(never)]
    fn alloc_sdev(
        shost: &Arc<ScsiHostDev>,
        channel: u32,
        id: u32,
        lun: u64,
        inq: &InquiryData,
    ) -> ModResult<Arc<ScsiDevice>> {
        try_arc(ScsiDevice {
            host: shost.clone(),
            channel,
            id,
            lun,
            dev_type: inq.device_type(),
            inq_periph_qual: inq.peripheral_qualifier(),
            scsi_level: inq.scsi_level(),
            removable: inq.removable(),
            inquiry: inq.as_bytes(),
            state: SpinLock::try_new(ScsiDeviceState::Running, 0)?,
            queue_depth: AtomicU32::new(shost.cmd_per_lun.max(1) as u32),
            device_busy: AtomicU32::new(0),
            device_blocked: AtomicU32::new(0),
            iorequest_cnt: AtomicU32::new(0),
            iodone_cnt: AtomicU32::new(0),
            ioerr_cnt: AtomicU32::new(0),
            iotmo_cnt: AtomicU32::new(0),
            timeout_secs: AtomicU32::new(30),
            resets_seen: AtomicU32::new(shost.resets.load(Ordering::Relaxed)),
            evt_media_change: AtomicU8::new(0),
            gendev: SpinLock::try_new(None, 1)?,
            sdev_dev: SpinLock::try_new(None, 1)?,
            sg: SpinLock::try_new(None, 2)?,
        })
    }

    #[inline(never)]
    fn register_sdev_bus(
        g: &ScsiModGlobals,
        target: &ScsiTarget,
        sdev: &Arc<ScsiDevice>,
        dname: &str,
    ) -> ModResult<DeviceRef> {
        let data_ptr = Box::into_raw(try_box(ScsiBusData::Device(sdev.clone()))?).cast::<c_void>();
        let mut args = device_args_named(dname);
        args.parent = target.dev.as_ptr();
        args.bus = g.bus.as_ptr();
        args.devtype = b"scsi_device".as_ptr();
        args.devtype_len = b"scsi_device".len();
        args.data = data_ptr;
        args.drop_data = Some(drop_bus_data);
        args.attrs = Some(sdev_attrs_cb);
        // SAFETY: all pointers in `args` are valid; `drop_bus_data` owns `data_ptr`.
        unsafe { device_create_raw(args) }
    }

    #[inline(never)]
    fn register_sdev_class(
        g: &ScsiModGlobals,
        gendev: &DeviceRef,
        sdev: &Arc<ScsiDevice>,
        dname: &str,
    ) -> ModResult<DeviceRef> {
        let cls_data = Box::into_raw(try_box(ScsiBusData::Device(sdev.clone()))?).cast::<c_void>();
        let mut cargs = device_args_named(dname);
        cargs.parent = gendev.as_ptr();
        cargs.class = g.device_class.as_ptr();
        cargs.data = cls_data;
        cargs.drop_data = Some(drop_bus_data);
        // SAFETY: all pointers in `cargs` are valid.
        unsafe { device_create_raw(cargs) }
    }

    #[inline(never)]
    fn add_lun_with_inquiry(
        shost: &Arc<ScsiHostDev>,
        scan: &mut HostScanState,
        channel: u32,
        id: u32,
        lun: u64,
        inq: &InquiryData,
    ) -> ModResult<()> {
        let g = globals().ok_or(ENODEV)?;
        if scan.devices.contains_key(&(channel, id, lun)) {
            return Ok(());
        }
        let host_gendev = shost.gendev().ok_or(ENODEV)?;
        let (target, created_target) =
            ensure_scsi_target(g, shost, &host_gendev, scan, channel, id)?;

        let sdev = match alloc_sdev(shost, channel, id, lun, inq) {
            Ok(s) => s,
            Err(e) => {
                if created_target && let Some(t) = scan.targets.remove(&(channel, id)) {
                    t.dev.del();
                }
                return Err(e);
            }
        };

        let dname = sdev.name();
        let gendev = match register_sdev_bus(g, &target, &sdev, &dname) {
            Ok(d) => d,
            Err(e) => {
                if created_target && let Some(t) = scan.targets.remove(&(channel, id)) {
                    t.dev.del();
                }
                return Err(e);
            }
        };
        *sdev.gendev.lock() = Some(gendev.clone());

        let cls_dev = match register_sdev_class(g, &gendev, &sdev, &dname) {
            Ok(d) => d,
            Err(e) => {
                let old = sdev.gendev.lock().take();
                drop(old);
                gendev.del();
                if created_target && let Some(t) = scan.targets.remove(&(channel, id)) {
                    t.dev.del();
                }
                return Err(e);
            }
        };
        *sdev.sdev_dev.lock() = Some(cls_dev);

        // Attach `/dev/sgN` while holding `g.sg_ops` so a concurrent
        // `hk_scsi_unregister_sg_ops` (`rmmod sg`) cannot miss this device.
        {
            let sg_guard = g.sg_ops.lock();
            if let Some(ref ops) = *sg_guard {
                sdev.attach_sg_with(ops);
            }
        }

        scan.devices.insert((channel, id, lun), sdev);
        Ok(())
    }

    // ========================================================================
    // Exported C-ABI (`hk_scsi_*`)
    // ========================================================================

    #[unsafe(no_mangle)]
    pub extern "C" fn hk_scsi_bus() -> *const HkBus {
        globals().map_or(core::ptr::null(), |g| g.bus.as_ptr())
    }
    hk_mod::export_symbol!(hk_scsi_bus);

    #[unsafe(no_mangle)]
    pub extern "C" fn hk_scsi_disk_class() -> *const HkClass {
        globals().map_or(core::ptr::null(), |g| g.disk_class.as_ptr())
    }
    hk_mod::export_symbol!(hk_scsi_disk_class);

    #[unsafe(no_mangle)]
    pub extern "C" fn hk_scsi_generic_class() -> *const HkClass {
        globals().map_or(core::ptr::null(), |g| g.generic_class.as_ptr())
    }
    hk_mod::export_symbol!(hk_scsi_generic_class);

    /// Allocate a `ScsiHostDev` wrapping a transport `HkScsiHostOps`.
    ///
    /// # Safety
    /// `proc_name[..proc_name_len]` and `ops` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_host_alloc(
        proc_name: *const u8,
        proc_name_len: usize,
        ops: *const HkScsiHostOps,
        err_out: *mut i32,
    ) -> *mut HkScsiHost {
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
        // Wrap `ops_val` immediately so `drop_ctx` runs unconditionally on any error path.
        let transport = HostTransport::new(ops_val);
        let pname = if proc_name.is_null() || proc_name_len == 0 {
            String::from("scsi")
        } else {
            // SAFETY: caller contract.
            let bytes = unsafe { core::slice::from_raw_parts(proc_name, proc_name_len) };
            match core::str::from_utf8(bytes) {
                Ok(s) => String::from(s),
                Err(_) => {
                    set_err(EINVAL);
                    return core::ptr::null_mut();
                }
            }
        };
        let Some(host_idx) = HostIndex::alloc() else {
            set_err(ENODEV);
            return core::ptr::null_mut();
        };
        let unique_id = host_idx.0;
        let max_id = u32::from(ops_val.num_targets).max(1);
        let max_channel = ops_val.max_channel;
        let max_lun = ops_val.max_lun.max(1);
        let can_queue = ops_val.can_queue.max(1);
        let cmd_per_lun = ops_val.cmd_per_lun.max(1);
        let sg_tablesize = ops_val.sg_tablesize;

        let build = move || -> ModResult<Arc<ScsiHostDev>> {
            try_arc(ScsiHostDev {
                host_idx,
                transport,
                proc_name: pname,
                can_queue,
                cmd_per_lun,
                sg_tablesize,
                unique_id,
                max_channel,
                max_id,
                max_lun,
                state: SpinLock::try_new(ScsiHostState::Created, 0)?,
                host_busy: AtomicU32::new(0),
                resets: AtomicU32::new(0),
                scan: SleepMutex::try_new(
                    HostScanState {
                        removed: false,
                        targets: BTreeMap::new(),
                        devices: BTreeMap::new(),
                    },
                    1,
                )?,
                shost_gendev: SpinLock::try_new(None, 1)?,
                shost_dev: SpinLock::try_new(None, 1)?,
            })
        };
        match build() {
            Ok(h) => Arc::into_raw(h).cast_mut().cast::<HkScsiHost>(),
            Err(e) => {
                set_err(e);
                core::ptr::null_mut()
            }
        }
    }
    hk_mod::export_symbol!(hk_scsi_host_alloc);

    /// Register a SCSI host under `parent` (`/sys/devices/.../hostN` and `/sys/class/scsi_host/hostN`).
    ///
    /// # Safety
    /// `host` must be a valid pointer from `hk_scsi_host_alloc`; `parent` may be null.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_host_add(
        host: *mut HkScsiHost,
        parent: *const HkDevice,
    ) -> i32 {
        let Some(g) = globals() else {
            return ENODEV;
        };
        if host.is_null() {
            return EINVAL;
        }
        // SAFETY: borrow `Arc<ScsiHostDev>` without altering refcount.
        let shost =
            core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(host.cast::<ScsiHostDev>()) });
        let name = format!("host{}", shost.host_no());

        let Ok(hdata) = try_box(ScsiBusData::Host(Arc::clone(&shost))) else {
            return ENOMEM;
        };
        let mut args = device_args_named(&name);
        args.parent = parent;
        args.bus = g.bus.as_ptr();
        args.devtype = b"scsi_host".as_ptr();
        args.devtype_len = b"scsi_host".len();
        args.data = Box::into_raw(hdata).cast::<c_void>();
        args.drop_data = Some(drop_bus_data);
        // SAFETY: all pointers in `args` are valid.
        let gendev = match unsafe { device_create_raw(args) } {
            Ok(d) => d,
            Err(e) => return e,
        };
        *shost.shost_gendev.lock() = Some(gendev.clone());

        // Publish `shost` in `g.live_hosts` BEFORE creating `cls_dev` (which exposes
        // sysfs `scan`) so a concurrent `hk_scsi_unregister_sg_ops` can never miss a
        // host that already accepted LUN scans.
        {
            let mut hosts = g.live_hosts.lock();
            hosts.retain(|w| w.strong_count() > 0);
            hosts.push(Arc::downgrade(&shost));
        }

        let Ok(cdata) = try_box(ScsiBusData::Host(Arc::clone(&shost))) else {
            g.live_hosts
                .lock()
                .retain(|w| w.upgrade().is_some_and(|h| !Arc::ptr_eq(&h, &shost)));
            let old = shost.shost_gendev.lock().take();
            drop(old);
            gendev.del();
            return ENOMEM;
        };
        let mut cargs = device_args_named(&name);
        cargs.parent = gendev.as_ptr();
        cargs.class = g.host_class.as_ptr();
        cargs.data = Box::into_raw(cdata).cast::<c_void>();
        cargs.drop_data = Some(drop_bus_data);
        cargs.attrs = Some(shost_attrs_cb);
        // SAFETY: all pointers in `cargs` are valid.
        let cls_dev = match unsafe { device_create_raw(cargs) } {
            Ok(d) => d,
            Err(e) => {
                g.live_hosts
                    .lock()
                    .retain(|w| w.upgrade().is_some_and(|h| !Arc::ptr_eq(&h, &shost)));
                let old = shost.shost_gendev.lock().take();
                drop(old);
                gendev.del();
                return e;
            }
        };
        *shost.shost_dev.lock() = Some(cls_dev);
        let _ = shost.set_state(ScsiHostState::Running);
        0
    }
    hk_mod::export_symbol!(hk_scsi_host_add);

    /// Scan all targets and LUNs on `host`.
    ///
    /// # Safety
    /// `host` must be a valid pointer from `hk_scsi_host_alloc`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_host_scan(host: *mut HkScsiHost) -> i32 {
        if host.is_null() {
            return EINVAL;
        }
        // SAFETY: borrow `Arc<ScsiHostDev>`.
        let shost =
            core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(host.cast::<ScsiHostDev>()) });
        match scsi_scan_host_selected(&shost, SCAN_WILD_CARD, SCAN_WILD_CARD, SCAN_WILD_CARD) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }
    hk_mod::export_symbol!(hk_scsi_host_scan);

    /// Tear down all devices/targets on `host` and unregister its sysfs devices.
    ///
    /// # Safety
    /// `host` must be a valid pointer from `hk_scsi_host_alloc`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_host_remove(host: *mut HkScsiHost) {
        if host.is_null() {
            return;
        }
        // SAFETY: borrow `Arc<ScsiHostDev>`.
        let shost =
            core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(host.cast::<ScsiHostDev>()) });
        let _ = shost.set_state(ScsiHostState::Cancel);
        {
            let mut scan = shost.scan.lock();
            if scan.removed {
                return;
            }
            scan.removed = true;
            let devs: Vec<Arc<ScsiDevice>> = scan.devices.values().cloned().collect();
            scan.devices.clear();
            let targets: Vec<Arc<ScsiTarget>> = scan.targets.values().cloned().collect();
            scan.targets.clear();
            for sdev in devs.into_iter().rev() {
                teardown_sdev(&sdev);
            }
            for target in targets.into_iter().rev() {
                target.dev.del();
            }
        }
        if let Some(g) = globals() {
            g.live_hosts
                .lock()
                .retain(|w| w.upgrade().is_some_and(|h| !Arc::ptr_eq(&h, &shost)));
        }
        let shost_dev = shost.shost_dev.lock().take();
        if let Some(d) = shost_dev {
            d.del();
        }
        let shost_gendev = shost.shost_gendev.lock().take();
        if let Some(d) = shost_gendev {
            d.del();
        }
        let _ = shost.set_state(ScsiHostState::Del);
        shost.transport.detach();
    }
    hk_mod::export_symbol!(hk_scsi_host_remove);

    /// Release an owned `HkScsiHost` reference.
    ///
    /// # Safety
    /// `host` must be null or an owned pointer from `hk_scsi_host_alloc`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_host_put(host: *mut HkScsiHost) {
        if !host.is_null() {
            // SAFETY: caller contract.
            unsafe { drop(Arc::from_raw(host.cast::<ScsiHostDev>())) };
        }
    }
    hk_mod::export_symbol!(hk_scsi_host_put);

    /// Extract an owned `*mut HkScsiDev` from a `SCSI_BUS` `HkDevice` (release with `hk_scsi_dev_put`).
    ///
    /// # Safety
    /// `dev` must be a valid `*const HkDevice`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_dev_from_device(dev: *const HkDevice) -> *mut HkScsiDev {
        match sdev_from_hk_device(dev) {
            Some(s) => Arc::into_raw(s).cast_mut().cast::<HkScsiDev>(),
            None => core::ptr::null_mut(),
        }
    }
    hk_mod::export_symbol!(hk_scsi_dev_from_device);

    /// Increment refcount on `sdev`, returning a new owned handle.
    ///
    /// # Safety
    /// `sdev` must be a valid `*const HkScsiDev`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_dev_get(sdev: *const HkScsiDev) -> *mut HkScsiDev {
        if sdev.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: `sdev` is allocated inside `Arc<ScsiDevice>`.
        unsafe { Arc::increment_strong_count(sdev.cast::<ScsiDevice>()) };
        sdev.cast_mut()
    }
    hk_mod::export_symbol!(hk_scsi_dev_get);

    /// Release one owned reference to `sdev`.
    ///
    /// # Safety
    /// `sdev` must be null or an owned pointer from `hk_scsi_dev_from_device` / `hk_scsi_dev_get`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_dev_put(sdev: *mut HkScsiDev) {
        if !sdev.is_null() {
            // SAFETY: caller contract.
            unsafe { drop(Arc::from_raw(sdev.cast::<ScsiDevice>())) };
        }
    }
    hk_mod::export_symbol!(hk_scsi_dev_put);

    /// Populate `out` with `sdev`'s coordinates and INQUIRY metadata.
    ///
    /// # Safety
    /// `sdev` and `out` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_dev_info(
        sdev: *const HkScsiDev,
        out: *mut HkScsiDevInfo,
    ) -> bool {
        if sdev.is_null() || out.is_null() {
            return false;
        }
        // SAFETY: caller contract.
        let s = unsafe { &*sdev.cast::<ScsiDevice>() };
        let mut info = HkScsiDevInfo {
            host_no: s.host_no(),
            channel: s.channel,
            id: s.id,
            _pad0: 0,
            lun: s.lun,
            dev_type: s.dev_type,
            inq_periph_qual: s.inq_periph_qual,
            scsi_level: s.scsi_level,
            removable: s.removable,
            queue_depth: s.queue_depth(),
            timeout_secs: s.timeout_secs(),
            cmd_per_lun: s.host.cmd_per_lun,
            sg_tablesize: s.host.sg_tablesize,
            vendor: [0; 8],
            model: [0; 16],
            rev: [0; 4],
            _pad2: [0; 4],
        };
        info.vendor.copy_from_slice(&s.inquiry[8..16]);
        info.model.copy_from_slice(&s.inquiry[16..32]);
        info.rev.copy_from_slice(&s.inquiry[32..36]);
        // SAFETY: caller contract.
        unsafe { *out = info };
        true
    }
    hk_mod::export_symbol!(hk_scsi_dev_info);

    /// Return `true` if `sdev` currently accepts I/O (`ScsiDeviceState::Running`).
    ///
    /// # Safety
    /// `sdev` must be a valid `*const HkScsiDev`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_dev_accepts_io(sdev: *const HkScsiDev) -> bool {
        if sdev.is_null() {
            return false;
        }
        // SAFETY: caller contract.
        unsafe { &*sdev.cast::<ScsiDevice>() }.accepts_io()
    }
    hk_mod::export_symbol!(hk_scsi_dev_accepts_io);

    /// Execute a SCSI command on `sdev`, writing full SAM/host/sense completion into `comp_out`.
    ///
    /// # Safety
    /// `sdev`, `cmd`, and `comp_out` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_dev_execute(
        sdev: *const HkScsiDev,
        cmd: *const HkScsiCmd,
        comp_out: *mut HkScsiCompletion,
    ) -> i32 {
        if sdev.is_null() || cmd.is_null() || comp_out.is_null() {
            return EINVAL;
        }
        // SAFETY: caller contract.
        let s = unsafe { &*sdev.cast::<ScsiDevice>() };
        // SAFETY: caller contract.
        let c = unsafe { &*cmd };
        match s.execute_cmd(c) {
            Ok(comp) => {
                // SAFETY: caller contract.
                unsafe { *comp_out = comp };
                0
            }
            Err(e) => e,
        }
    }
    hk_mod::export_symbol!(hk_scsi_dev_execute);

    /// Shared SCSI ioctls (`SG_IO`, `SG_GET_VERSION_NUM`, `SG_GET_SCSI_ID`, etc.).
    ///
    /// # Safety
    /// `sdev` and `ret_out` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_dev_ioctl(
        sdev: *const HkScsiDev,
        cmd: u32,
        arg: u64,
        ret_out: *mut i64,
    ) -> i32 {
        if sdev.is_null() || ret_out.is_null() {
            return EINVAL;
        }
        // SAFETY: caller contract.
        let s = unsafe { &*sdev.cast::<ScsiDevice>() };
        match ioctl::scsi_ioctl(s, cmd, arg) {
            Ok(v) => {
                // SAFETY: caller contract.
                unsafe { *ret_out = v };
                0
            }
            Err(e) => e,
        }
    }
    hk_mod::export_symbol!(hk_scsi_dev_ioctl);

    /// Register a SCSI upper-level driver (e.g. `sd`) on `SCSI_BUS`.
    ///
    /// # Safety
    /// `name`, optional `mod_name`, `types[..type_count]`, and `ops` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_driver_register(
        name: *const u8,
        name_len: usize,
        mod_name: *const u8,
        mod_name_len: usize,
        types: *const u8,
        type_count: usize,
        match_any: bool,
        ops: *const HkDriverOps,
    ) -> *mut HkDriver {
        let drop_inner = |o: &HkDriverOps| {
            if let Some(f) = o.drop_ctx {
                // SAFETY: registration failed before ownership passed to `hk_driver_register`.
                unsafe { f(o.ctx) };
            }
        };
        if ops.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: caller contract.
        let inner = unsafe { *ops };
        let Some(g) = globals() else {
            drop_inner(&inner);
            return core::ptr::null_mut();
        };
        if type_count > 0 && types.is_null() {
            drop_inner(&inner);
            return core::ptr::null_mut();
        }
        if name.is_null() || name_len == 0 {
            drop_inner(&inner);
            return core::ptr::null_mut();
        }
        // SAFETY: caller contract.
        if core::str::from_utf8(unsafe { core::slice::from_raw_parts(name, name_len) }).is_err() {
            drop_inner(&inner);
            return core::ptr::null_mut();
        }
        if !mod_name.is_null() && mod_name_len > 0 {
            // SAFETY: caller contract.
            let mslice = unsafe { core::slice::from_raw_parts(mod_name, mod_name_len) };
            if core::str::from_utf8(mslice).is_err() {
                drop_inner(&inner);
                return core::ptr::null_mut();
            }
        }
        let mut type_vec = Vec::new();
        if type_vec.try_reserve_exact(type_count).is_err() {
            drop_inner(&inner);
            return core::ptr::null_mut();
        }
        if type_count > 0 {
            // SAFETY: caller contract.
            let slice = unsafe { core::slice::from_raw_parts(types, type_count) };
            type_vec.extend_from_slice(slice);
        }
        let Ok(ctx_box) = try_box(ScsiDrvCtx {
            types: type_vec,
            match_any,
            inner,
        }) else {
            drop_inner(&inner);
            return core::ptr::null_mut();
        };
        let wrapped = HkDriverOps {
            ctx: Box::into_raw(ctx_box).cast::<c_void>(),
            probe: scsi_drv_probe,
            remove: inner.remove,
            shutdown: inner.shutdown,
            drop_bound: inner.drop_bound,
            drop_ctx: Some(scsi_drv_drop_ctx),
        };
        // SAFETY: `name` and `mod_name` are verified UTF-8, `g.bus` is non-null, so
        // `hk_driver_register` unconditionally takes ownership of `wrapped.ctx` (dropping
        // it via `scsi_drv_drop_ctx` either on registration error or on unregister).
        unsafe {
            hk_driver_register(
                name,
                name_len,
                g.bus.as_ptr(),
                mod_name,
                mod_name_len,
                &raw const wrapped,
            )
        }
    }
    hk_mod::export_symbol!(hk_scsi_driver_register);

    /// Unregister a SCSI upper-level driver registered by `hk_scsi_driver_register`.
    ///
    /// # Safety
    /// `drv` must be null or a pointer returned by `hk_scsi_driver_register`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_driver_unregister(drv: *mut HkDriver) {
        if !drv.is_null() {
            // SAFETY: caller contract.
            unsafe { hk_driver_unregister(drv) };
        }
    }
    hk_mod::export_symbol!(hk_scsi_driver_unregister);

    /// Register the `sg` class-interface callbacks and retroactively attach to
    /// every live `ScsiDevice` across all registered hosts.
    ///
    /// # Safety
    /// `ops` must be valid and its callbacks must remain live until `hk_scsi_unregister_sg_ops`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_scsi_register_sg_ops(ops: *const HkScsiSgOps) -> i32 {
        let Some(g) = globals() else {
            return ENODEV;
        };
        if ops.is_null() {
            return EINVAL;
        }
        // SAFETY: caller contract.
        let ops_val = unsafe { *ops };
        {
            let mut slot = g.sg_ops.lock();
            if slot.is_some() {
                return EBUSY;
            }
            *slot = Some(ops_val);
        }
        // Snapshot live hosts so we never hold `live_hosts` across `shost.scan`.
        let hosts: Vec<Arc<ScsiHostDev>> = g
            .live_hosts
            .lock()
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for shost in hosts {
            let scan = shost.scan.lock();
            if scan.removed {
                continue;
            }
            for sdev in scan.devices.values() {
                sdev.attach_sg_with(&ops_val);
            }
        }
        0
    }
    hk_mod::export_symbol!(hk_scsi_register_sg_ops);

    /// Unregister the `sg` class-interface callbacks and detach `/dev/sgN` from
    /// every live `ScsiDevice` across all registered hosts.
    #[unsafe(no_mangle)]
    pub extern "C" fn hk_scsi_unregister_sg_ops() {
        let Some(g) = globals() else {
            return;
        };
        *g.sg_ops.lock() = None;
        let hosts: Vec<Arc<ScsiHostDev>> = g
            .live_hosts
            .lock()
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for shost in hosts {
            let scan = shost.scan.lock();
            for sdev in scan.devices.values() {
                sdev.detach_sg();
            }
        }
    }
    hk_mod::export_symbol!(hk_scsi_unregister_sg_ops);

    // ========================================================================
    // Module lifecycle (`mod_init` / `mod_exit`)
    // ========================================================================

    extern "C" fn scsi_mod_init() -> i32 {
        let init = || -> ModResult<Box<ScsiModGlobals>> {
            let bus_ops = HkBusOps {
                ctx: core::ptr::null_mut(),
                matches: scsi_bus_match,
                uevent: Some(scsi_bus_uevent),
                drv_attrs: None,
                drop_ctx: None,
            };
            // SAFETY: callbacks live for module's lifetime (unregistered in `mod_exit`).
            let bus = unsafe { Bus::register_raw("scsi", bus_ops) }?;
            // SAFETY: default class with no callbacks.
            let host_class = unsafe { Class::register_raw("scsi_host", None) }?;
            // SAFETY: default class with no callbacks.
            let device_class = unsafe { Class::register_raw("scsi_device", None) }?;
            // SAFETY: default class with no callbacks.
            let disk_class = unsafe { Class::register_raw("scsi_disk", None) }?;
            let sg_cls_ops = HkClassOps {
                ctx: core::ptr::null_mut(),
                devnode: Some(sg_devnode),
                uevent: None,
                drop_ctx: None,
                is_block: false,
                _pad: [0; 7],
            };
            // SAFETY: `sg_devnode` lives for module's lifetime.
            let generic_class = unsafe { Class::register_raw("scsi_generic", Some(sg_cls_ops)) }?;
            let host_index = Ida::try_new()?;
            let sg_ops = SleepMutex::try_new(None, 2)?;
            let live_hosts = SleepMutex::try_new(Vec::new(), 3)?;
            try_box(ScsiModGlobals {
                bus,
                host_class,
                device_class,
                disk_class,
                generic_class,
                host_index,
                sg_ops,
                live_hosts,
            })
        };
        match init() {
            Ok(g) => {
                GLOBALS.store(Box::into_raw(g), Ordering::Release);
                hk_mod::printkln!("scsi_mod: SCSI subsystem initialized");
                0
            }
            Err(e) => e,
        }
    }

    extern "C" fn scsi_mod_exit() {
        let p = GLOBALS.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` was created in `scsi_mod_init`; all dependent modules
            // (`sd_mod`, `sg`, `usb_storage`) have already been unloaded.
            unsafe { drop(Box::from_raw(p)) };
        }
        hk_mod::printkln!("scsi_mod: unloaded");
    }

    hk_mod::define_module! {
        name: "scsi_mod",
        license: "MIT",
        description: "SCSI midlayer (bus, classes, scanning, SG_IO)",
        init: scsi_mod_init,
        exit: Some(scsi_mod_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scsi_host_and_device_state_transitions() {
        use ScsiDeviceState as D;
        use ScsiHostState as H;
        assert!(host_state_legal(H::Created, H::Running));
        assert!(host_state_legal(H::Running, H::Recovery));
        assert!(host_state_legal(H::Recovery, H::Running));
        assert!(host_state_legal(H::Running, H::Cancel));
        assert!(host_state_legal(H::Cancel, H::Del));
        assert!(!host_state_legal(H::Running, H::Del));
        assert!(!host_state_legal(H::Del, H::Running));

        assert!(device_state_legal(D::Running, D::Cancel));
        assert!(device_state_legal(D::Cancel, D::Del));
        assert!(!device_state_legal(D::Del, D::Running));
        assert!(!device_state_legal(D::Cancel, D::Running));
        assert!(!device_state_legal(D::Running, D::Del));
        assert!(device_state_legal(D::Offline, D::Running));
    }

    /// After a reset a unit attention is the reset's, but never "medium
    /// may have changed"
    #[test]
    fn what_reports_a_reset() {
        let r = |op, key, asc| {
            let (sense, sense_len) = hk_scsi_abi::build_fixed_sense(key, asc, 0);
            let c = HkScsiCompletion {
                sam_status: sam_status::CHECK_CONDITION,
                sense_len,
                sense,
                ..HkScsiCompletion::default()
            };
            reports_reset(op, &c)
        };
        assert!(r(opcode::WRITE_10, sense_key::UNIT_ATTENTION, 0x29));
        assert!(r(opcode::WRITE_10, sense_key::NOT_READY, 0x04));
        assert!(!r(opcode::WRITE_10, sense_key::UNIT_ATTENTION, 0x28));
        assert!(!r(opcode::TEST_UNIT_READY, sense_key::UNIT_ATTENTION, 0x29));
        assert!(!r(opcode::WRITE_10, sense_key::MEDIUM_ERROR, 0x11));
        assert!(!reports_reset(
            opcode::WRITE_10,
            &HkScsiCompletion::default()
        ));
    }

    #[test]
    fn scsi_scan_arg_parsing() {
        assert_eq!(
            parse_scan_args(b"- - -\n").unwrap(),
            (SCAN_WILD_CARD, SCAN_WILD_CARD, SCAN_WILD_CARD)
        );
        assert_eq!(parse_scan_args(b"0 1 2\n").unwrap(), (0, 1, 2));
        assert_eq!(parse_scan_args(b"0 - 3").unwrap(), (0, SCAN_WILD_CARD, 3));
        assert!(parse_scan_args(b"0 1").is_err());
        assert!(parse_scan_args(b"0 1 2 3").is_err());
        assert!(parse_scan_args(b"0 abc 2").is_err());
    }
}
