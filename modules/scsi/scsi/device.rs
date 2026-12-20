//! SCSI devices: their commands and removal (Linux `drivers/scsi/scsi.c`,
//! `scsi_lib.c`)

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

use hk_mod::dev::DeviceRef;
use hk_mod::err::{EINVAL, EIO, ENODEV, ETIMEDOUT, ModResult};
use hk_mod::sync::{ModulePin, SpinLock};
use hk_scsi_abi::HkScsiCompletion;

use crate::cmd::ScsiCmd;
use crate::host::ScsiHostDev;
use crate::reports_reset;
use crate::sg::ko::{self as sg, SgAttachment};
use crate::state::{CmdClass, ScsiDeviceState, device_state_legal};

pub(crate) struct ScsiTarget {
    pub(crate) dev: DeviceRef,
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
    pub(crate) sg: SpinLock<Option<SgAttachment>>,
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

    /// Keep the device usable: its transport's module stays loaded, and
    /// through it this one. ENODEV if it is being removed (Linux
    /// scsi_device_get)
    pub fn get(&self) -> ModResult<ModulePin> {
        if matches!(self.state(), ScsiDeviceState::Cancel | ScsiDeviceState::Del) {
            return Err(ENODEV);
        }
        self.host.owner.try_get().ok_or(ENODEV)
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
        self.state().accepts(CmdClass::Normal)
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

    pub fn execute_cmd(&self, cmd: &ScsiCmd<'_>, class: CmdClass) -> ModResult<HkScsiCompletion> {
        if !self.state().accepts(class) {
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
            Ok(comp) => comp.reset_ua = self.take_reset_ua(cmd.opcode(), comp),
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

    /// Make `/dev/sgN`; without it the device works all the same
    pub(crate) fn attach_sg(self: &Arc<Self>) {
        if let Ok(a) = sg::attach(self) {
            *self.sg.lock() = Some(a);
        }
    }

    fn detach_sg(&self) {
        let old = self.sg.lock().take();
        if let Some(a) = old {
            a.detach();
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
