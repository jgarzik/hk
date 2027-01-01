//! SCSI hosts and the C ABI of their transports (Linux `drivers/scsi/hosts.c`)

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use hk_mod::dev::{DeviceBuilder, DeviceRef};
use hk_mod::drv_abi::HkDevice;
use hk_mod::err::{EINVAL, ENODEV, ModResult};
use hk_mod::sync::{ModuleOwner, SleepMutex, SpinLock};
use hk_mod::try_arc;
use hk_scsi_abi::{HkScsiCompletion, HkScsiHost, HkScsiHostOps, ModeSense};

use crate::bus::ScsiBusData;
use crate::cmd::ScsiCmd;
use crate::device::{ScsiDevice, ScsiTarget, teardown_sdev};
use crate::scan::scsi_scan_host_selected;
use crate::state::{ScsiHostState, host_state_legal};
use crate::sysfs::shost_attrs;
use crate::{Index, SCAN_WILD_CARD, globals};

pub(crate) struct HostTransport {
    ops: HkScsiHostOps,
    ctx_owned: core::sync::atomic::AtomicBool,
    detached: core::sync::atomic::AtomicBool,
    active_calls: AtomicU32,
}

// SAFETY: transport module warrants `ops.ctx` is Send + Sync.
unsafe impl Send for HostTransport {}
// SAFETY: transport module warrants `ops.ctx` is Send + Sync.
unsafe impl Sync for HostTransport {}

pub(crate) struct HostOpsGuard<'a>(&'a HostTransport);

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

    pub(crate) fn execute(
        &self,
        target: u8,
        lun: u8,
        cmd: &ScsiCmd<'_>,
    ) -> ModResult<HkScsiCompletion> {
        self.active_calls.fetch_add(1, Ordering::SeqCst);
        if self.detached.load(Ordering::SeqCst) {
            self.active_calls.fetch_sub(1, Ordering::AcqRel);
            return Err(ENODEV);
        }
        let _guard = HostOpsGuard(self);
        let mut comp = HkScsiCompletion::default();
        // SAFETY: `cmd` and `comp` are valid while `_guard` is held.
        let rc = unsafe { (self.ops.execute)(self.ops.ctx, target, lun, cmd.raw(), &raw mut comp) };
        if rc == 0 { Ok(comp) } else { Err(rc) }
    }

    /// Synchronously detach transport callbacks and invoke `drop_ctx` before the
    /// transport module (e.g., `usb_storage.ko`) unloads, so orphaned
    /// `Arc<ScsiDevice>` / `Arc<ScsiHostDev>` refs never jump into unmapped `.text`.
    pub(crate) fn detach(&self) {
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

pub(crate) struct HostScanState {
    pub(crate) removed: bool,
    pub(crate) targets: BTreeMap<(u32, u32), Arc<ScsiTarget>>,
    pub(crate) devices: BTreeMap<(u32, u32, u64), Arc<ScsiDevice>>,
}

pub(crate) struct ScsiHostDev {
    pub(crate) host_idx: Index,
    pub(crate) transport: HostTransport,
    pub(crate) proc_name: String,
    /// The transport's module: an open device of the host pins it, and
    /// through it this one (Linux scsi_device_get)
    pub(crate) owner: ModuleOwner,
    pub(crate) can_queue: i32,
    pub(crate) cmd_per_lun: i16,
    pub(crate) sg_tablesize: u16,
    pub(crate) unique_id: u32,
    /// How its disks are asked for their mode pages
    pub(crate) mode_sense: ModeSense,
    pub(crate) max_channel: u32,
    pub(crate) max_id: u32,
    pub(crate) max_lun: u64,
    pub(crate) state: SpinLock<ScsiHostState>,
    pub(crate) host_busy: AtomicU32,
    /// Bus resets after a failed command: a lone event count, which
    /// each device compares with its `resets_seen`
    pub(crate) resets: AtomicU32,
    pub(crate) scan: SleepMutex<HostScanState>,
    pub(crate) shost_gendev: SpinLock<Option<DeviceRef>>,
    pub(crate) shost_dev: SpinLock<Option<DeviceRef>>,
}

impl ScsiHostDev {
    pub fn host_no(&self) -> u32 {
        self.host_idx.id()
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
    let Some(host_idx) = globals().and_then(|g| Index::alloc(&g.host_index, u32::MAX).ok()) else {
        set_err(ENODEV);
        return core::ptr::null_mut();
    };
    let unique_id = host_idx.id();
    let max_id = u32::from(ops_val.num_targets).max(1);
    let max_channel = ops_val.max_channel;
    let max_lun = ops_val.max_lun.max(1);
    let can_queue = ops_val.can_queue.max(1);
    let cmd_per_lun = ops_val.cmd_per_lun.max(1);
    let sg_tablesize = ops_val.sg_tablesize;

    let build = move || -> ModResult<Arc<ScsiHostDev>> {
        // SAFETY: the caller contract on `ops`.
        let owner = unsafe { ModuleOwner::clone_raw(ops_val.owner) }?;
        try_arc(ScsiHostDev {
            host_idx,
            transport,
            proc_name: pname,
            owner,
            can_queue,
            cmd_per_lun,
            sg_tablesize,
            unique_id,
            mode_sense: ops_val.mode_sense,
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
pub unsafe extern "C" fn hk_scsi_host_add(host: *mut HkScsiHost, parent: *const HkDevice) -> i32 {
    let Some(g) = globals() else {
        return ENODEV;
    };
    if host.is_null() {
        return EINVAL;
    }
    // SAFETY: borrow `Arc<ScsiHostDev>` without altering refcount.
    let shost = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(host.cast::<ScsiHostDev>()) });
    let name = format!("host{}", shost.host_no());

    // SAFETY: `parent` is null or a live `*const HkDevice` per caller contract.
    let parent_ref = unsafe { DeviceRef::from_borrowed_raw(parent) };
    let mut builder = DeviceBuilder::new(&name).bus(&g.bus).devtype("scsi_host");
    if let Some(ref p) = parent_ref {
        builder = builder.parent(p);
    }
    let builder = match builder.data(ScsiBusData::Host(Arc::clone(&shost))) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let gendev = match builder.create() {
        Ok(d) => d,
        Err(e) => return e,
    };
    *shost.shost_gendev.lock() = Some(gendev.clone());

    let cbuilder = match DeviceBuilder::new(&name)
        .parent(&gendev)
        .class(&g.host_class)
        .data(ScsiBusData::Host(Arc::clone(&shost)))
    {
        Ok(b) => b,
        Err(e) => {
            let old = shost.shost_gendev.lock().take();
            drop(old);
            gendev.del();
            return e;
        }
    };
    let cls_dev = match cbuilder.create_with_attrs(shost_attrs) {
        Ok(d) => d,
        Err(e) => {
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

/// Return the assigned host number (`hostN`) for `host`.
///
/// # Safety
/// `host` must be a valid pointer from `hk_scsi_host_alloc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_scsi_host_no(host: *const HkScsiHost) -> u32 {
    if host.is_null() {
        return 0;
    }
    // SAFETY: borrow `ScsiHostDev` without altering refcount.
    let shost = unsafe { &*host.cast::<ScsiHostDev>() };
    shost.host_no()
}
hk_mod::export_symbol!(hk_scsi_host_no);

/// Return a borrowed pointer to the host's generic sysfs device (`shost_gendev`).
///
/// # Safety
/// `host` must be a valid pointer from `hk_scsi_host_alloc` after `hk_scsi_host_add`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_scsi_host_dev(host: *const HkScsiHost) -> *const HkDevice {
    if host.is_null() {
        return core::ptr::null();
    }
    // SAFETY: borrow `ScsiHostDev` without altering refcount.
    let shost = unsafe { &*host.cast::<ScsiHostDev>() };
    shost
        .shost_gendev
        .lock()
        .as_ref()
        .map_or(core::ptr::null(), DeviceRef::as_ptr)
}
hk_mod::export_symbol!(hk_scsi_host_dev);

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
    let shost = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(host.cast::<ScsiHostDev>()) });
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
    let shost = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(host.cast::<ScsiHostDev>()) });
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

hk_scsi_abi::scsi_syms!(@verify_exports(self));
