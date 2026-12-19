//! Finding a host's targets and LUNs (Linux `drivers/scsi/scsi_scan.c`)

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

use hk_mod::dev::{DeviceRef, device_args_named, device_create_raw};
use hk_mod::err::{EINVAL, ENODEV, ModResult};
use hk_mod::sync::SpinLock;
use hk_mod::{try_arc, try_box};
use hk_scsi_abi::{
    Cdb, HkScsiCmd, InquiryData, parse_report_luns, parse_sense_hdr, sam_status, sense_key,
};

use crate::bus::{ScsiBusData, drop_bus_data};
use crate::device::{ScsiDevice, ScsiTarget};
use crate::host::{HostScanState, HostTransport, ScsiHostDev};
use crate::state::{ScsiDeviceState, ScsiHostState};
use crate::sysfs::sdev_attrs_cb;
use crate::{SCAN_WILD_CARD, ScsiModGlobals, globals};

#[inline(never)]
pub(crate) fn probe_inquiry(transport: &HostTransport, target: u8, lun: u8) -> Option<InquiryData> {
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
pub(crate) fn probe_report_luns(transport: &HostTransport, target: u8) -> Option<Vec<u64>> {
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

pub(crate) fn scsi_scan_host_selected(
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
pub(crate) fn scan_target_all_luns(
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
pub(crate) fn probe_and_add_lun(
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
pub(crate) fn ensure_scsi_target(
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
pub(crate) fn alloc_sdev(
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
pub(crate) fn register_sdev_bus(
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
pub(crate) fn register_sdev_class(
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
pub(crate) fn add_lun_with_inquiry(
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
    let (target, created_target) = ensure_scsi_target(g, shost, &host_gendev, scan, channel, id)?;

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
