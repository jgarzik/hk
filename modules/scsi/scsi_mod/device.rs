//! SCSI devices: their commands, removal, and the C ABI for `sd_mod.ko` and
//! `sg.ko` (Linux `drivers/scsi/scsi.c`, `scsi_lib.c`)

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

use hk_mod::dev::DeviceRef;
use hk_mod::drv_abi::HkDevice;
use hk_mod::err::{EINVAL, EIO, ENODEV, ETIMEDOUT, ModResult};
use hk_mod::sync::SpinLock;
use hk_scsi_abi::{HkScsiCmd, HkScsiCompletion, HkScsiDev, HkScsiDevInfo, HkScsiSgOps};

use crate::bus::sdev_from_hk_device;
use crate::host::ScsiHostDev;
use crate::state::{ScsiDeviceState, device_state_legal};
use crate::{ioctl, reports_reset};

pub(crate) struct ScsiTarget {
    pub(crate) dev: DeviceRef,
}

pub(crate) struct SgHandle {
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
    pub(crate) host: Arc<ScsiHostDev>,
    pub channel: u32,
    pub id: u32,
    pub lun: u64,
    pub dev_type: u8,
    pub inq_periph_qual: u8,
    pub scsi_level: u8,
    pub removable: bool,
    pub inquiry: [u8; 36],
    pub(crate) state: SpinLock<ScsiDeviceState>,
    pub(crate) queue_depth: AtomicU32,
    pub(crate) device_busy: AtomicU32,
    pub(crate) device_blocked: AtomicU32,
    pub(crate) iorequest_cnt: AtomicU32,
    pub(crate) iodone_cnt: AtomicU32,
    pub(crate) ioerr_cnt: AtomicU32,
    pub(crate) iotmo_cnt: AtomicU32,
    pub(crate) timeout_secs: AtomicU32,
    /// The host's `resets` when this device last reported one: it
    /// differs while a report is due (Linux expecting_cc_ua). Two
    /// commands may race for one report, as in Linux
    pub(crate) resets_seen: AtomicU32,
    pub(crate) evt_media_change: AtomicU8,
    pub(crate) gendev: SpinLock<Option<DeviceRef>>,
    pub(crate) sdev_dev: SpinLock<Option<DeviceRef>>,
    pub(crate) sg: SpinLock<Option<SgHandle>>,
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

    pub(crate) fn attach_sg_with(self: &Arc<Self>, ops: &HkScsiSgOps) {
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

    pub(crate) fn detach_sg(&self) {
        let old = self.sg.lock().take();
        if let Some(h) = old {
            h.detach();
        }
    }
}

pub(crate) fn teardown_sdev(sdev: &Arc<ScsiDevice>) {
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

pub(crate) fn scsi_remove_device(sdev: &Arc<ScsiDevice>) {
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
pub unsafe extern "C" fn hk_scsi_dev_info(sdev: *const HkScsiDev, out: *mut HkScsiDevInfo) -> bool {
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
