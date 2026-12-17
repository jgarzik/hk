//! SCSI Midlayer (Linux `drivers/scsi/hosts.c`, `scsi_scan.c`, `scsi_sysfs.c`)
//!
//! Provides the SCSI device topology and bus/class infrastructure:
//! - `/sys/bus/scsi` (`SCSI_BUS`) with `hostN` (`DEVTYPE=scsi_host`),
//!   `targetH:C:I` (`DEVTYPE=scsi_target`), and `H:C:I:L` (`DEVTYPE=scsi_device`,
//!   `MODALIAS=scsi:t-0xXX`).
//! - `/sys/class/scsi_host/hostN` (`SCSI_HOST_CLASS`)
//! - `/sys/class/scsi_device/H:C:I:L` (`SCSI_DEVICE_CLASS`)
//! - `/sys/class/scsi_disk/H:C:I:L` (`SCSI_DISK_CLASS`, populated by `sd`)
//! - `/sys/class/scsi_generic/sgN` (`SCSI_GENERIC_CLASS`, populated by `sg`)
//!
//! ## Locking (doc/LOCKING.md 3.10, Block Device Subsystem)
//!
//! - `ScsiHostDev.scan` (sleeping `sync::Mutex`, Linux `shost->scan_mutex`):
//!   serializes scanning, device addition/removal, and host removal.
//!   Order: parent `Device.lock` -> `ScsiHostDev.scan` -> child `Device.lock`
//!   -> `Disk.open_mutex` -> transport lock (e.g. `UsbMscDevice.state`).
//! - `ScsiHostDev.state` and `ScsiDevice.state`: `sync::spin::Mutex` leaves,
//!   never held across I/O or sleeping locks.
//! - `ScsiDevice.sg`: `sync::spin::Mutex` leaf holding the attached `sg`
//!   handle; always taken and dropped outside the lock on removal.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

use spin::Once;

use crate::base::{BusType, Class, DevNode, Device, DeviceInfo, Driver, device_create};
use crate::fs::KernelError;
use crate::fs::kernfs::{self, Attr, BinAttr, SysBuf};
use crate::sync::Mutex;
use crate::sync::spin::Mutex as SpinMutex;
use crate::util::ida::Ida;
use crate::util::kalloc::try_arc;

use super::scsi::{
    Cdb, InquiryData, ScsiCommand, ScsiCompletion, ScsiError, ScsiHost, ScsiResult,
    parse_report_luns, sam_status, sense_key,
};

// ============================================================================
// Driver matching IDs, Bus, and Classes
// ============================================================================

/// SCSI driver matching table (stored in `Driver.ids`).
pub enum ScsiDriverIds {
    /// Match only devices whose peripheral device type is in this slice (e.g.
    /// `&[device_type::DISK]` for `sd`).
    Types(&'static [u8]),
    /// Match any connected SCSI device.
    Any,
}

/// `/sys/bus/scsi` (Linux `scsi_bus_type`)
pub static SCSI_BUS: BusType = BusType::new("scsi", scsi_bus_match, Some(scsi_bus_uevent));

/// `/sys/class/scsi_host` (Linux `shost_class`)
pub static SCSI_HOST_CLASS: Class = Class::new("scsi_host", None);

/// `/sys/class/scsi_device` (Linux `sdev_class`)
pub static SCSI_DEVICE_CLASS: Class = Class::new("scsi_device", None);

/// `/sys/class/scsi_disk` (Linux `sd_disk_class`)
pub static SCSI_DISK_CLASS: Class = Class::new("scsi_disk", None);

/// `/sys/class/scsi_generic` (Linux `sg_sysfs_class`)
pub static SCSI_GENERIC_CLASS: Class = Class::new("scsi_generic", Some(sg_devnode));

fn sg_devnode(dev: &Device) -> Option<DevNode> {
    Some(DevNode {
        name: String::from(dev.name().as_ref()),
        mode: 0o660,
    })
}

fn scsi_bus_match(dev: &Device, drv: &'static Driver) -> bool {
    if dev.devtype != Some("scsi_device") {
        return false;
    }
    let Some(sdev) = dev.data::<ScsiDevice>() else {
        return false;
    };
    // Linux scsi_bus_match: only connected peripheral qualifiers bind drivers
    if sdev.inq_periph_qual != 0 {
        return false;
    }
    let Some(ids) = drv.ids.downcast_ref::<ScsiDriverIds>() else {
        return false;
    };
    match ids {
        ScsiDriverIds::Types(ts) => ts.contains(&sdev.dev_type),
        ScsiDriverIds::Any => true,
    }
}

fn scsi_bus_uevent(dev: &Device, env: &mut Vec<Vec<u8>>) {
    if dev.devtype != Some("scsi_device") {
        return;
    }
    let Some(sdev) = dev.data::<ScsiDevice>() else {
        return;
    };
    env.push(format!("MODALIAS=scsi:t-0x{:02x}", sdev.dev_type).into_bytes());
}

/// Initialize the SCSI bus and classes (Linux `init_scsi`).
pub fn scsi_init() {
    SCSI_BUS.register();
    SCSI_HOST_CLASS.register();
    SCSI_DEVICE_CLASS.register();
    SCSI_DISK_CLASS.register();
    SCSI_GENERIC_CLASS.register();
}

// ============================================================================
// Class-interface hook for `sg` (scsi_generic)
// ============================================================================

/// Attachment handle owned by a [`ScsiDevice`] (e.g. `/dev/sgN` instance).
pub trait SgAttachment: Send + Sync {
    fn remove(&self);
}

/// Factory hook registered by `block::sg::sg_init()` (Linux `class_interface`
/// `sg_interface` on `sdev_class`).
pub trait SgFactory: Send + Sync {
    fn attach(&self, sdev: &Arc<ScsiDevice>) -> Result<Arc<dyn SgAttachment>, KernelError>;
}

static SG_FACTORY: Once<&'static dyn SgFactory> = Once::new();

/// Register the `scsi_generic` attachment factory (called once during init).
pub fn register_sg_factory(factory: &'static dyn SgFactory) {
    SG_FACTORY.call_once(|| factory);
}

// ============================================================================
// State machines (Linux enum scsi_host_state, enum scsi_device_state)
// ============================================================================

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

/// Legal transitions for `ScsiHostState` (Linux `scsi_host_set_state`).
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
    /// Device has been created but not yet running
    Created = 0,
    /// Device is fully operational
    Running = 1,
    /// Device is being removed, no new commands accepted
    Cancel = 2,
    /// Device has been deleted, cleanup in progress
    Del = 3,
    /// Device is quiesced (I/O paused for error recovery)
    Quiesce = 4,
    /// Device is offline, all I/O fails
    Offline = 5,
    /// Transport layer reports device offline
    TransportOffline = 6,
    /// Device is blocked for I/O
    Block = 7,
}

impl ScsiDeviceState {
    /// Check if device accepts new I/O commands
    pub fn accepts_io(self) -> bool {
        matches!(self, ScsiDeviceState::Running)
    }

    /// Check if device is being removed
    pub fn is_removing(self) -> bool {
        matches!(self, ScsiDeviceState::Cancel | ScsiDeviceState::Del)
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

/// A state change Linux `scsi_device_set_state` allows (a change to the same
/// state is always fine).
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

// ============================================================================
// ScsiHostDev (Linux struct Scsi_Host)
// ============================================================================

/// Host number allocator (Linux `host_index_ida`).
static HOST_INDEX: Ida = Ida::new();

struct HostIndex(u32);

impl HostIndex {
    fn alloc() -> Self {
        Self(HOST_INDEX.alloc())
    }
}

impl Drop for HostIndex {
    fn drop(&mut self) {
        HOST_INDEX.free(self.0);
    }
}

/// Host scan/child state protected by `ScsiHostDev.scan` (sleeping mutex).
struct HostScanState {
    removed: bool,
    targets: BTreeMap<(u32, u32), Arc<ScsiTarget>>,
    devices: BTreeMap<(u32, u32, u64), Arc<ScsiDevice>>,
}

/// A registered SCSI Host Adapter (Linux `struct Scsi_Host`).
pub struct ScsiHostDev {
    host_idx: HostIndex,
    transport: Arc<dyn ScsiHost>,
    proc_name: &'static str,
    can_queue: i32,
    cmd_per_lun: i16,
    sg_tablesize: u16,
    unique_id: u32,
    max_channel: u32,
    max_id: u32,
    max_lun: u64,
    state: SpinMutex<ScsiHostState>,
    host_busy: AtomicU32,
    scan: Mutex<HostScanState>,
    shost_gendev: SpinMutex<Option<Arc<Device>>>,
    shost_dev: SpinMutex<Option<Arc<Device>>>,
}

impl ScsiHostDev {
    pub fn host_no(&self) -> u32 {
        self.host_idx.0
    }

    pub fn transport(&self) -> &Arc<dyn ScsiHost> {
        &self.transport
    }

    pub fn proc_name(&self) -> &'static str {
        self.proc_name
    }

    pub fn can_queue(&self) -> i32 {
        self.can_queue
    }

    pub fn cmd_per_lun(&self) -> i16 {
        self.cmd_per_lun
    }

    pub fn sg_tablesize(&self) -> u16 {
        self.sg_tablesize
    }

    pub fn unique_id(&self) -> u32 {
        self.unique_id
    }

    pub fn state(&self) -> ScsiHostState {
        *self.state.lock()
    }

    pub fn set_state(&self, new: ScsiHostState) -> Result<(), KernelError> {
        let mut st = self.state.lock();
        if !host_state_legal(*st, new) {
            return Err(KernelError::InvalidArgument);
        }
        *st = new;
        Ok(())
    }

    pub fn host_busy(&self) -> u32 {
        self.host_busy.load(Ordering::Acquire)
    }

    pub fn gendev(&self) -> Option<Arc<Device>> {
        self.shost_gendev.lock().clone()
    }

    /// Snapshot of currently attached SCSI devices on this host.
    pub fn devices(&self) -> Vec<Arc<ScsiDevice>> {
        self.scan.lock().devices.values().cloned().collect()
    }
}

/// Allocate a `ScsiHostDev` wrapping a transport `ScsiHost` (Linux
/// `scsi_host_alloc`).
pub fn scsi_host_alloc(
    transport: Arc<dyn ScsiHost>,
    proc_name: &'static str,
) -> Result<Arc<ScsiHostDev>, KernelError> {
    let host_idx = HostIndex::alloc();
    let max_id = u32::from(transport.num_targets()).max(1);
    let max_channel = transport.max_channel();
    let max_lun = transport.max_lun().max(1);
    let can_queue = transport.can_queue().max(1);
    let cmd_per_lun = transport.cmd_per_lun().max(1);
    let sg_tablesize = transport.sg_tablesize();
    let unique_id = host_idx.0;
    try_arc(ScsiHostDev {
        host_idx,
        transport,
        proc_name,
        can_queue,
        cmd_per_lun,
        sg_tablesize,
        unique_id,
        max_channel,
        max_id,
        max_lun,
        state: SpinMutex::new(ScsiHostState::Created),
        host_busy: AtomicU32::new(0),
        scan: Mutex::new(HostScanState {
            removed: false,
            targets: BTreeMap::new(),
            devices: BTreeMap::new(),
        }),
        shost_gendev: SpinMutex::new(None),
        shost_dev: SpinMutex::new(None),
    })
}

/// Register the host in sysfs (`/sys/devices/.../hostN` and
/// `/sys/class/scsi_host/hostN`) and transition it to `Running` (Linux
/// `scsi_add_host`).
pub fn scsi_add_host(
    shost: &Arc<ScsiHostDev>,
    parent: Option<&Arc<Device>>,
) -> Result<(), KernelError> {
    let name = format!("host{}", shost.host_no());
    let gendev = device_create(DeviceInfo {
        name: name.clone(),
        parent,
        bus: Some(&SCSI_BUS),
        devtype: Some("scsi_host"),
        data: Some(shost.clone()),
        ..Default::default()
    })?;
    *shost.shost_gendev.lock() = Some(gendev.clone());

    let cls_dev = match device_create(DeviceInfo {
        name,
        parent: Some(&gendev),
        class: Some(&SCSI_HOST_CLASS),
        data: Some(shost.clone()),
        attrs: Some(shost_attrs),
        ..Default::default()
    }) {
        Ok(d) => d,
        Err(e) => {
            shost.shost_gendev.lock().take();
            gendev.del();
            return Err(e);
        }
    };
    *shost.shost_dev.lock() = Some(cls_dev);
    let _ = shost.set_state(ScsiHostState::Running);
    Ok(())
}

/// Remove all targets/devices on `shost` and unregister its sysfs devices
/// (Linux `scsi_remove_host`).
pub fn scsi_remove_host(shost: &Arc<ScsiHostDev>) {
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
}

// ============================================================================
// ScsiTarget (Linux struct scsi_target)
// ============================================================================

/// A SCSI target device (`targetH:C:I` under `hostH`).
pub struct ScsiTarget {
    pub channel: u32,
    pub id: u32,
    dev: Arc<Device>,
}

impl ScsiTarget {
    pub fn dev(&self) -> &Arc<Device> {
        &self.dev
    }
}

// ============================================================================
// ScsiDevice (Linux struct scsi_device)
// ============================================================================

/// A logical unit on a SCSI target (`H:C:I:L` under `targetH:C:I`).
pub struct ScsiDevice {
    host: Arc<ScsiHostDev>,
    pub channel: u32,
    pub id: u32,
    pub lun: u64,
    pub dev_type: u8,
    pub inq_periph_qual: u8,
    pub scsi_level: u8,
    pub inquiry: [u8; 36],
    state: SpinMutex<ScsiDeviceState>,
    queue_depth: AtomicU32,
    device_busy: AtomicU32,
    device_blocked: AtomicU32,
    iorequest_cnt: AtomicU32,
    iodone_cnt: AtomicU32,
    ioerr_cnt: AtomicU32,
    iotmo_cnt: AtomicU32,
    timeout_secs: AtomicU32,
    evt_media_change: AtomicU8,
    gendev: SpinMutex<Option<Arc<Device>>>,
    sdev_dev: SpinMutex<Option<Arc<Device>>>,
    sg: SpinMutex<Option<Arc<dyn SgAttachment>>>,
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

    pub fn gendev(&self) -> Option<Arc<Device>> {
        self.gendev.lock().clone()
    }

    pub fn state(&self) -> ScsiDeviceState {
        *self.state.lock()
    }

    pub fn set_state(&self, new: ScsiDeviceState) -> Result<(), KernelError> {
        let mut st = self.state.lock();
        if !device_state_legal(*st, new) {
            return Err(KernelError::InvalidArgument);
        }
        *st = new;
        Ok(())
    }

    /// Begin removal (`SDEV_CANCEL`, else `SDEV_DEL`); returns false if already
    /// removing.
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

    pub fn vendor_raw(&self) -> &[u8] {
        c_prefix(&self.inquiry[8..16])
    }

    pub fn model_raw(&self) -> &[u8] {
        c_prefix(&self.inquiry[16..32])
    }

    pub fn rev_raw(&self) -> &[u8] {
        c_prefix(&self.inquiry[32..36])
    }

    /// Execute a SCSI command on this device, enforcing device state and
    /// accounting (`iorequest_cnt`, `iodone_cnt`, `ioerr_cnt`, `iotmo_cnt`,
    /// `device_busy`, `host_busy`).
    pub fn execute_cmd(&self, cmd: &ScsiCommand) -> ScsiResult<ScsiCompletion> {
        if !self.accepts_io() {
            return Err(ScsiError::NoDevice);
        }
        self.execute_unchecked(cmd)
    }

    /// Execute a SCSI command returning bytes transferred on `GOOD` status.
    pub fn execute(&self, cmd: &ScsiCommand) -> ScsiResult<usize> {
        let comp = self.execute_cmd(cmd)?;
        if comp.is_good() {
            Ok(comp.transferred)
        } else if comp.sam_status == sam_status::CHECK_CONDITION {
            let (sense_key, asc, ascq) = comp.sense.parse_hdr();
            Err(ScsiError::CheckCondition {
                sense_key,
                asc,
                ascq,
            })
        } else {
            Err(ScsiError::IoError)
        }
    }

    fn execute_unchecked(&self, cmd: &ScsiCommand) -> ScsiResult<ScsiCompletion> {
        self.iorequest_cnt.fetch_add(1, Ordering::Relaxed);
        self.device_busy.fetch_add(1, Ordering::AcqRel);
        self.host.host_busy.fetch_add(1, Ordering::AcqRel);

        let res = self
            .host
            .transport
            .execute_cmd(self.id as u8, self.lun as u8, cmd);

        self.host.host_busy.fetch_sub(1, Ordering::AcqRel);
        self.device_busy.fetch_sub(1, Ordering::AcqRel);
        self.iodone_cnt.fetch_add(1, Ordering::Relaxed);

        match &res {
            Ok(comp) if !comp.is_good() => {
                self.ioerr_cnt.fetch_add(1, Ordering::Relaxed);
            }
            Err(ScsiError::Timeout) => {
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

    fn set_sg(&self, sg: Arc<dyn SgAttachment>) {
        let old = self.sg.lock().replace(sg);
        drop(old);
    }

    fn take_sg(&self) -> Option<Arc<dyn SgAttachment>> {
        self.sg.lock().take()
    }
}

/// Remove a single `ScsiDevice` from its host (Linux `scsi_remove_device`).
pub fn scsi_remove_device(sdev: &Arc<ScsiDevice>) {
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
    // Reap empty target (Linux scsi_target_reap)
    let target_key = (sdev.channel, sdev.id);
    let has_luns = scan
        .devices
        .keys()
        .any(|&(c, i, _)| c == sdev.channel && i == sdev.id);
    if !has_luns && let Some(target) = scan.targets.remove(&target_key) {
        target.dev.del();
    }
}

fn teardown_sdev(sdev: &Arc<ScsiDevice>) {
    if !sdev.cancel() {
        return;
    }
    if let Some(sg) = sdev.take_sg() {
        sg.remove();
    }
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

// ============================================================================
// Scanning (Linux drivers/scsi/scsi_scan.c)
// ============================================================================

/// Wildcard value for channel, target ID, or LUN in sysfs `scan` writes
/// (Linux `SCAN_WILD_CARD`).
pub const SCAN_WILD_CARD: u64 = u64::MAX;

/// Scan all channels, targets, and LUNs on `shost` (Linux `scsi_scan_host`).
pub fn scsi_scan_host(shost: &Arc<ScsiHostDev>) -> Result<(), KernelError> {
    scsi_scan_host_selected(shost, SCAN_WILD_CARD, SCAN_WILD_CARD, SCAN_WILD_CARD)
}

/// Scan selected `(channel, id, lun)` on `shost` (any may be
/// [`SCAN_WILD_CARD`], matching Linux `scsi_scan_host_selected`).
pub fn scsi_scan_host_selected(
    shost: &Arc<ScsiHostDev>,
    channel: u64,
    id: u64,
    lun: u64,
) -> Result<(), KernelError> {
    if channel != SCAN_WILD_CARD && channel > u64::from(shost.max_channel) {
        return Err(KernelError::InvalidArgument);
    }
    if id != SCAN_WILD_CARD && id >= u64::from(shost.max_id) {
        return Err(KernelError::InvalidArgument);
    }
    if lun != SCAN_WILD_CARD && lun >= shost.max_lun {
        return Err(KernelError::InvalidArgument);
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

/// Probe LUN 0, then issue `REPORT LUNS` (falling back to sequential LUN scan)
/// to discover all LUNs on `(channel, id)`.
#[inline(never)]
fn scan_target_all_luns(shost: &Arc<ScsiHostDev>, scan: &mut HostScanState, channel: u32, id: u32) {
    let Some(inq0) = probe_inquiry(&shost.transport, id as u8, 0) else {
        return;
    };
    let pq = inq0.peripheral_qualifier();
    // PQ == 3 && TYPE == 0x1F means no target/LU present at all
    if pq == 3 && inq0.device_type() == 0x1F {
        return;
    }
    if pq == 0 {
        let _ = add_lun_with_inquiry(shost, scan, channel, id, 0, &inq0);
    }
    if shost.max_lun <= 1 {
        return;
    }

    // Try REPORT LUNS on LUN 0 for SCSI-3+ or multi-LUN hosts (Linux
    // scsi_report_lun_scan).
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

    // Sequential fallback for older devices / devices without REPORT LUNS
    let max_seq = shost.max_lun.min(8);
    for l in 1..max_seq {
        match probe_and_add_lun(shost, scan, channel, id, l) {
            Ok(true) => {}
            _ => break,
        }
    }
}

/// Probe a single LUN via `INQUIRY` and register it if present and not already
/// present. Returns `Ok(true)` if the LUN is present.
#[inline(never)]
fn probe_and_add_lun(
    shost: &Arc<ScsiHostDev>,
    scan: &mut HostScanState,
    channel: u32,
    id: u32,
    lun: u64,
) -> Result<bool, KernelError> {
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

/// Register the `ScsiTarget` (if needed), `ScsiDevice`, `scsi_device` class
/// link, and optional `sg` attachment for a discovered LUN.
#[inline(never)]
fn add_lun_with_inquiry(
    shost: &Arc<ScsiHostDev>,
    scan: &mut HostScanState,
    channel: u32,
    id: u32,
    lun: u64,
    inq: &InquiryData,
) -> Result<(), KernelError> {
    if scan.devices.contains_key(&(channel, id, lun)) {
        return Ok(());
    }
    let host_gendev = shost.gendev().ok_or(KernelError::NoDevice)?;
    let (target, created_target) = match scan.targets.get(&(channel, id)) {
        Some(t) => (t.clone(), false),
        None => {
            let tname = format!("target{}:{}:{}", shost.host_no(), channel, id);
            let tdev = device_create(DeviceInfo {
                name: tname,
                parent: Some(&host_gendev),
                bus: Some(&SCSI_BUS),
                devtype: Some("scsi_target"),
                ..Default::default()
            })?;
            let t = match try_arc(ScsiTarget {
                channel,
                id,
                dev: tdev.clone(),
            }) {
                Ok(t) => t,
                Err(e) => {
                    tdev.del();
                    return Err(e);
                }
            };
            scan.targets.insert((channel, id), t.clone());
            (t, true)
        }
    };

    let sdev = match try_arc(ScsiDevice {
        host: shost.clone(),
        channel,
        id,
        lun,
        dev_type: inq.device_type(),
        inq_periph_qual: inq.peripheral_qualifier(),
        scsi_level: inq.scsi_level(),
        inquiry: inq.as_bytes(),
        state: SpinMutex::new(ScsiDeviceState::Running),
        queue_depth: AtomicU32::new(shost.cmd_per_lun.max(1) as u32),
        device_busy: AtomicU32::new(0),
        device_blocked: AtomicU32::new(0),
        iorequest_cnt: AtomicU32::new(0),
        iodone_cnt: AtomicU32::new(0),
        ioerr_cnt: AtomicU32::new(0),
        iotmo_cnt: AtomicU32::new(0),
        timeout_secs: AtomicU32::new(30),
        evt_media_change: AtomicU8::new(0),
        gendev: SpinMutex::new(None),
        sdev_dev: SpinMutex::new(None),
        sg: SpinMutex::new(None),
    }) {
        Ok(s) => s,
        Err(e) => {
            if created_target && let Some(t) = scan.targets.remove(&(channel, id)) {
                t.dev.del();
            }
            return Err(e);
        }
    };

    let dname = sdev.name();
    let gendev = match device_create(DeviceInfo {
        name: dname.clone(),
        parent: Some(target.dev()),
        bus: Some(&SCSI_BUS),
        devtype: Some("scsi_device"),
        data: Some(sdev.clone()),
        attrs: Some(sdev_attrs),
        ..Default::default()
    }) {
        Ok(d) => d,
        Err(e) => {
            if created_target && let Some(t) = scan.targets.remove(&(channel, id)) {
                t.dev.del();
            }
            return Err(e);
        }
    };
    *sdev.gendev.lock() = Some(gendev.clone());

    let cls_dev = match device_create(DeviceInfo {
        name: dname,
        parent: Some(&gendev),
        class: Some(&SCSI_DEVICE_CLASS),
        data: Some(sdev.clone()),
        ..Default::default()
    }) {
        Ok(d) => d,
        Err(e) => {
            sdev.gendev.lock().take();
            gendev.del();
            if created_target && let Some(t) = scan.targets.remove(&(channel, id)) {
                t.dev.del();
            }
            return Err(e);
        }
    };
    *sdev.sdev_dev.lock() = Some(cls_dev);

    // Attach scsi_generic (/dev/sgN) if registered
    if let Some(factory) = SG_FACTORY.get()
        && let Ok(sg) = factory.attach(&sdev)
    {
        sdev.set_sg(sg);
    }

    scan.devices.insert((channel, id, lun), sdev);
    Ok(())
}

/// Issue `INQUIRY(36)` retrying `UNIT ATTENTION` / `NOT READY` up to 3 times.
#[inline(never)]
fn probe_inquiry(transport: &Arc<dyn ScsiHost>, target: u8, lun: u8) -> Option<InquiryData> {
    let mut data = crate::util::kalloc::try_box(InquiryData::default()).ok()?;
    for attempt in 0..3 {
        let cmd = ScsiCommand::read(Cdb::inquiry(36), (&raw mut *data).cast::<u8>(), 36, 5000);
        match transport.execute_cmd(target, lun, &cmd) {
            Ok(comp) if comp.is_good() && comp.transferred >= 36 => return Some(*data),
            Ok(comp) if comp.sam_status == sam_status::CHECK_CONDITION => {
                let (sk, _, _) = comp.sense.parse_hdr();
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

/// Issue `REPORT LUNS` on LUN 0 retrying `UNIT ATTENTION` up to 3 times.
#[inline(never)]
fn probe_report_luns(transport: &Arc<dyn ScsiHost>, target: u8) -> Option<Vec<u64>> {
    const BUF_LEN: usize = 8 + 64 * 8;
    let mut buf = crate::util::kalloc::try_box([0u8; BUF_LEN]).ok()?;
    for attempt in 0..3 {
        let cmd = ScsiCommand::read(
            Cdb::report_luns(BUF_LEN as u32),
            buf.as_mut_ptr(),
            BUF_LEN,
            5000,
        );
        match transport.execute_cmd(target, 0, &cmd) {
            Ok(comp) if comp.is_good() => {
                return parse_report_luns(&buf[..comp.transferred.min(BUF_LEN)]);
            }
            Ok(comp) if comp.sam_status == sam_status::CHECK_CONDITION => {
                let (sk, _, _) = comp.sense.parse_hdr();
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

// ============================================================================
// Sysfs Attributes: ScsiHostDev (/sys/class/scsi_host/hostN)
// ============================================================================

fn parse_scan_field(tok: &str) -> Result<u64, KernelError> {
    if tok == "-" {
        Ok(SCAN_WILD_CARD)
    } else {
        tok.parse::<u64>().map_err(|_| KernelError::InvalidArgument)
    }
}

/// Parse Linux `/sys/class/scsi_host/hostN/scan` input `"<chan> <id> <lun>"`.
pub fn parse_scan_args(data: &[u8]) -> Result<(u64, u64, u64), KernelError> {
    let s = core::str::from_utf8(data).map_err(|_| KernelError::InvalidArgument)?;
    let mut parts = s.split_whitespace();
    let ch = parse_scan_field(parts.next().ok_or(KernelError::InvalidArgument)?)?;
    let id = parse_scan_field(parts.next().ok_or(KernelError::InvalidArgument)?)?;
    let lun = parse_scan_field(parts.next().ok_or(KernelError::InvalidArgument)?)?;
    if parts.next().is_some() {
        return Err(KernelError::InvalidArgument);
    }
    Ok((ch, id, lun))
}

struct ShostScanAttr(Weak<ScsiHostDev>);

impl Attr for ShostScanAttr {
    fn show(&self, _out: &mut SysBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let shost = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let (ch, id, lun) = parse_scan_args(data)?;
        scsi_scan_host_selected(&shost, ch, id, lun)?;
        Ok(data.len())
    }
}

struct ShostStateAttr(Weak<ScsiHostDev>);

impl Attr for ShostStateAttr {
    fn show(&self, out: &mut SysBuf) -> Result<(), KernelError> {
        let shost = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let _ = writeln!(out, "{}", shost.state().as_str());
        Ok(())
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let shost = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let s = core::str::from_utf8(data)
            .map_err(|_| KernelError::InvalidArgument)?
            .trim_end_matches('\n');
        let st = ScsiHostState::parse(s).ok_or(KernelError::InvalidArgument)?;
        shost.set_state(st)?;
        Ok(data.len())
    }
}

fn shost_attrs(dev: &Arc<Device>) -> Result<(), KernelError> {
    let shost = dev.data_arc::<ScsiHostDev>().ok_or(KernelError::NoDevice)?;
    let proc_name = shost.proc_name();
    let can_queue = shost.can_queue();
    let cmd_per_lun = shost.cmd_per_lun();
    let sg_tablesize = shost.sg_tablesize();
    let unique_id = shost.unique_id();

    dev.create_file(
        b"proc_name",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "{proc_name}");
        }),
    )?;
    dev.create_file(
        b"can_queue",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "{can_queue}");
        }),
    )?;
    dev.create_file(
        b"cmd_per_lun",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "{cmd_per_lun}");
        }),
    )?;
    dev.create_file(
        b"sg_tablesize",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "{sg_tablesize}");
        }),
    )?;
    dev.create_file(
        b"unique_id",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "{unique_id}");
        }),
    )?;
    let w = Arc::downgrade(&shost);
    dev.create_file(
        b"host_busy",
        0o444,
        kernfs::show(move |o| {
            if let Some(h) = w.upgrade() {
                let _ = writeln!(o, "{}", h.host_busy());
            }
        }),
    )?;
    dev.create_file(
        b"supported_mode",
        0o444,
        kernfs::show(|o| {
            let _ = writeln!(o, "Initiator");
        }),
    )?;
    dev.create_file(
        b"active_mode",
        0o444,
        kernfs::show(|o| {
            let _ = writeln!(o, "Initiator");
        }),
    )?;
    dev.create_file(
        b"state",
        0o644,
        try_arc(ShostStateAttr(Arc::downgrade(&shost)))?,
    )?;
    dev.create_file(
        b"scan",
        0o200,
        try_arc(ShostScanAttr(Arc::downgrade(&shost)))?,
    )?;
    Ok(())
}

// ============================================================================
// Sysfs Attributes: ScsiDevice (/sys/bus/scsi/devices/H:C:I:L)
// ============================================================================

fn c_prefix(slice: &[u8]) -> &[u8] {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    &slice[..end]
}

struct SdevStateAttr(Weak<ScsiDevice>);

impl Attr for SdevStateAttr {
    fn show(&self, out: &mut SysBuf) -> Result<(), KernelError> {
        let sdev = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let _ = writeln!(out, "{}", sdev.state().as_str());
        Ok(())
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let sdev = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let s = core::str::from_utf8(data)
            .map_err(|_| KernelError::InvalidArgument)?
            .trim_end_matches('\n');
        let Some(target @ (ScsiDeviceState::Running | ScsiDeviceState::Offline)) =
            ScsiDeviceState::parse(s)
        else {
            return Err(KernelError::InvalidArgument);
        };
        match sdev.state() {
            ScsiDeviceState::Running | ScsiDeviceState::Offline => {
                sdev.set_state(target)?;
                Ok(data.len())
            }
            _ => Err(KernelError::InvalidArgument),
        }
    }
}

struct SdevTimeoutAttr(Weak<ScsiDevice>);

impl Attr for SdevTimeoutAttr {
    fn show(&self, out: &mut SysBuf) -> Result<(), KernelError> {
        let sdev = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let _ = writeln!(out, "{}", sdev.timeout_secs());
        Ok(())
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let sdev = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let s = core::str::from_utf8(data)
            .map_err(|_| KernelError::InvalidArgument)?
            .trim();
        let secs = s.parse::<u32>().map_err(|_| KernelError::InvalidArgument)?;
        if secs == 0 {
            return Err(KernelError::InvalidArgument);
        }
        sdev.set_timeout_secs(secs);
        Ok(data.len())
    }
}

struct SdevRescanAttr(Weak<ScsiDevice>);

impl Attr for SdevRescanAttr {
    fn show(&self, _out: &mut SysBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let sdev = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        if !sdev.accepts_io() {
            return Err(KernelError::NoDevice);
        }
        // Re-verify the device responds to TEST UNIT READY / INQUIRY
        let _ = probe_inquiry(&sdev.host.transport, sdev.id as u8, sdev.lun as u8);
        Ok(data.len())
    }
}

struct SdevDeleteAttr(Weak<ScsiDevice>);

impl Attr for SdevDeleteAttr {
    fn show(&self, _out: &mut SysBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let sdev = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let del_kn = sdev.gendev().and_then(|d| d.kobj().find(b"delete"));
        let _brk = del_kn.as_ref().map(|k| k.break_active_protection());
        scsi_remove_device(&sdev);
        Ok(data.len())
    }
}

struct SdevInquiryBin(Weak<ScsiDevice>);

impl BinAttr for SdevInquiryBin {
    fn size(&self) -> u64 {
        36
    }

    fn read(&self, off: u64, buf: &mut [u8]) -> Result<usize, KernelError> {
        let sdev = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let start = off as usize;
        if start >= sdev.inquiry.len() {
            return Ok(0);
        }
        let n = (sdev.inquiry.len() - start).min(buf.len());
        buf[..n].copy_from_slice(&sdev.inquiry[start..start + n]);
        Ok(n)
    }
}

fn sdev_attrs(dev: &Arc<Device>) -> Result<(), KernelError> {
    let sdev = dev.data_arc::<ScsiDevice>().ok_or(KernelError::NoDevice)?;
    let dev_type = sdev.dev_type;
    let scsi_level = sdev.scsi_level;
    let vendor: Vec<u8> = sdev.vendor_raw().to_vec();
    let model: Vec<u8> = sdev.model_raw().to_vec();
    let rev: Vec<u8> = sdev.rev_raw().to_vec();

    dev.create_file(
        b"type",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "{dev_type}");
        }),
    )?;
    dev.create_file(
        b"scsi_level",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "{scsi_level}");
        }),
    )?;
    dev.create_file(
        b"vendor",
        0o444,
        kernfs::show(move |o| {
            o.bytes(&vendor);
            o.bytes(b"\n");
        }),
    )?;
    dev.create_file(
        b"model",
        0o444,
        kernfs::show(move |o| {
            o.bytes(&model);
            o.bytes(b"\n");
        }),
    )?;
    dev.create_file(
        b"rev",
        0o444,
        kernfs::show(move |o| {
            o.bytes(&rev);
            o.bytes(b"\n");
        }),
    )?;
    dev.create_file(
        b"modalias",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "scsi:t-0x{dev_type:02x}");
        }),
    )?;
    dev.create_file(
        b"iocounterbits",
        0o444,
        kernfs::show(|o| {
            let _ = writeln!(o, "32");
        }),
    )?;

    let w = Arc::downgrade(&sdev);
    dev.create_file(
        b"queue_depth",
        0o444,
        kernfs::show(move |o| {
            if let Some(s) = w.upgrade() {
                let _ = writeln!(o, "{}", s.queue_depth());
            }
        }),
    )?;
    let w = Arc::downgrade(&sdev);
    dev.create_file(
        b"device_busy",
        0o444,
        kernfs::show(move |o| {
            if let Some(s) = w.upgrade() {
                let _ = writeln!(o, "{}", s.device_busy.load(Ordering::Acquire));
            }
        }),
    )?;
    let w = Arc::downgrade(&sdev);
    dev.create_file(
        b"device_blocked",
        0o444,
        kernfs::show(move |o| {
            if let Some(s) = w.upgrade() {
                let _ = writeln!(o, "{}", s.device_blocked.load(Ordering::Acquire));
            }
        }),
    )?;
    let w = Arc::downgrade(&sdev);
    dev.create_file(
        b"iorequest_cnt",
        0o444,
        kernfs::show(move |o| {
            if let Some(s) = w.upgrade() {
                let _ = writeln!(o, "0x{:x}", s.iorequest_cnt.load(Ordering::Relaxed));
            }
        }),
    )?;
    let w = Arc::downgrade(&sdev);
    dev.create_file(
        b"iodone_cnt",
        0o444,
        kernfs::show(move |o| {
            if let Some(s) = w.upgrade() {
                let _ = writeln!(o, "0x{:x}", s.iodone_cnt.load(Ordering::Relaxed));
            }
        }),
    )?;
    let w = Arc::downgrade(&sdev);
    dev.create_file(
        b"ioerr_cnt",
        0o444,
        kernfs::show(move |o| {
            if let Some(s) = w.upgrade() {
                let _ = writeln!(o, "0x{:x}", s.ioerr_cnt.load(Ordering::Relaxed));
            }
        }),
    )?;
    let w = Arc::downgrade(&sdev);
    dev.create_file(
        b"iotmo_cnt",
        0o444,
        kernfs::show(move |o| {
            if let Some(s) = w.upgrade() {
                let _ = writeln!(o, "0x{:x}", s.iotmo_cnt.load(Ordering::Relaxed));
            }
        }),
    )?;
    let w = Arc::downgrade(&sdev);
    dev.create_file(
        b"evt_media_change",
        0o444,
        kernfs::show(move |o| {
            if let Some(s) = w.upgrade() {
                let _ = writeln!(o, "{}", s.evt_media_change.load(Ordering::Relaxed));
            }
        }),
    )?;
    dev.create_file(
        b"state",
        0o644,
        try_arc(SdevStateAttr(Arc::downgrade(&sdev)))?,
    )?;
    dev.create_file(
        b"timeout",
        0o644,
        try_arc(SdevTimeoutAttr(Arc::downgrade(&sdev)))?,
    )?;
    dev.create_file(
        b"rescan",
        0o200,
        try_arc(SdevRescanAttr(Arc::downgrade(&sdev)))?,
    )?;
    dev.create_file(
        b"delete",
        0o200,
        try_arc(SdevDeleteAttr(Arc::downgrade(&sdev)))?,
    )?;
    dev.kobj().create_bin(
        b"inquiry",
        0o444,
        try_arc(SdevInquiryBin(Arc::downgrade(&sdev)))?,
    )?;
    Ok(())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::scsi::{ScsiSense, parse_report_luns, scsilun_to_int};

    #[test]
    fn scsi_host_state_transitions() {
        use ScsiHostState::*;
        assert!(host_state_legal(Created, Running));
        assert!(host_state_legal(Running, Recovery));
        assert!(host_state_legal(Recovery, Running));
        assert!(host_state_legal(Running, Cancel));
        assert!(host_state_legal(Cancel, Del));
        assert!(!host_state_legal(Running, Del));
        assert!(!host_state_legal(Del, Running));
        assert!(!host_state_legal(Running, Created));
    }

    #[test]
    fn scsi_lun_and_report_luns_parsing() {
        // Single-level LUN 0, 1, 5
        assert_eq!(scsilun_to_int(&[0, 0, 0, 0, 0, 0, 0, 0]), 0);
        assert_eq!(scsilun_to_int(&[0, 1, 0, 0, 0, 0, 0, 0]), 1);
        assert_eq!(scsilun_to_int(&[0, 5, 0, 0, 0, 0, 0, 0]), 5);
        // Linux doc example: d2 04 0b 03 00 00 00 00 -> 0x0b03d204
        assert_eq!(
            scsilun_to_int(&[0xd2, 0x04, 0x0b, 0x03, 0, 0, 0, 0]),
            0x0b03d204
        );

        // REPORT LUNS buffer with 2 LUNs: 0 and 2
        let mut buf = [0u8; 24];
        buf[0..4].copy_from_slice(&16u32.to_be_bytes());
        buf[8..16].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        buf[16..24].copy_from_slice(&[0, 2, 0, 0, 0, 0, 0, 0]);
        let luns = parse_report_luns(&buf).unwrap();
        assert_eq!(luns, alloc::vec![0, 2]);
        assert!(parse_report_luns(&[0u8; 4]).is_none());
    }

    #[test]
    fn scsi_sense_parsing() {
        let fixed = ScsiSense::fixed(sense_key::ILLEGAL_REQUEST, 0x24, 0x00);
        assert_eq!(fixed.parse_hdr(), (sense_key::ILLEGAL_REQUEST, 0x24, 0x00));

        // Descriptor format (0x72)
        let mut desc = ScsiSense::default();
        desc.buf[0] = 0x72;
        desc.buf[1] = sense_key::UNIT_ATTENTION;
        desc.buf[2] = 0x29;
        desc.buf[3] = 0x00;
        desc.len = 8;
        assert_eq!(desc.parse_hdr(), (sense_key::UNIT_ATTENTION, 0x29, 0x00));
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

    #[test]
    fn scsi_inquiry_level_and_cdb() {
        let mut inq = InquiryData::default();
        inq.version = 5; // SPC-3
        assert_eq!(inq.scsi_level(), 6);
        inq.version = 2; // SCSI-2
        assert_eq!(inq.scsi_level(), 3);
        inq.version = 0;
        assert_eq!(inq.scsi_level(), 0);

        let rl = Cdb::report_luns(520);
        assert_eq!(rl.len, 12);
        assert_eq!(rl.bytes[0], 0xA0);
        assert_eq!(&rl.bytes[6..10], &520u32.to_be_bytes());

        let rs = Cdb::request_sense(18);
        assert_eq!(rs.len, 6);
        assert_eq!(rs.bytes[0], 0x03);
        assert_eq!(rs.bytes[4], 18);
    }
}
