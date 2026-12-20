//! The attributes of hosts and devices (Linux `drivers/scsi/scsi_sysfs.c`)

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::Write;
use core::sync::atomic::Ordering;

use hk_mod::dev::{DeviceRef, dev_create_bin_ro, dev_create_file_rw, dev_create_file_show};
use hk_mod::drv_abi::HkDevice;
use hk_mod::err::{EINVAL, EIO, ENODEV, ModResult};

use crate::bus::{sdev_from_hk_device, shost_from_hk_device};
use crate::device::scsi_remove_device;
use crate::parse_scan_args;
use crate::scan::{probe_inquiry, scsi_scan_host_selected};
use crate::state::{ScsiDeviceState, ScsiHostState};

fn c_prefix(slice: &[u8]) -> &[u8] {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    &slice[..end]
}

/// # Safety
/// Invoked by `hk_device_create` for `/sys/class/scsi_host/hostN`.
pub(crate) unsafe extern "C" fn shost_attrs_cb(_ctx: *mut c_void, dev: *const HkDevice) -> i32 {
    match shost_attrs(dev) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

pub(crate) fn shost_attrs(dev: *const HkDevice) -> ModResult<()> {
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
pub(crate) unsafe extern "C" fn sdev_attrs_cb(_ctx: *mut c_void, dev: *const HkDevice) -> i32 {
    match sdev_attrs(dev) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

pub(crate) fn sdev_attrs(dev: *const HkDevice) -> ModResult<()> {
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
        // The device itself, not the slot in `sdev`, which a removal
        // empties first. Goes with the attribute
        let own = DeviceRef::from_borrowed_raw(dev).ok_or(ENODEV)?;
        dev_create_file_rw(
            dev,
            "delete",
            0o200,
            |_| Err(EIO),
            move |data| {
                let s = w_del.upgrade().ok_or(ENODEV)?;
                // Another store, or the host's removal, may wait for this
                // one with the host's `scan` held: not a step without it
                let _pin = s.get()?;
                let _brk = own.break_active_protection("delete").ok_or(ENODEV)?;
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
