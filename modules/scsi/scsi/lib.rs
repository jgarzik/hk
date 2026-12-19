//! Loadable SCSI subsystem (`scsi.ko`, Linux `drivers/scsi/`): the
//! midlayer with the disk (`sd.rs`) and generic (`sg.rs`) drivers, which
//! are modules of their own in Linux (`scsi_mod`, `sd_mod`, `sg`).
//!
//! The midlayer owns `/sys/bus/scsi` (`SCSI_BUS`), `/sys/class/scsi_host`,
//! `/sys/class/scsi_device`, `/sys/class/scsi_disk` and
//! `/sys/class/scsi_generic`, and exports `hk_scsi_*` to the transports
//! (`usb_storage.ko`, `ata.ko`).

#![cfg_attr(not(test), no_std)]

#[cfg(not(test))]
extern crate alloc;

#[cfg(not(test))]
mod bus;
#[cfg(not(test))]
mod device;
#[cfg(not(test))]
mod host;
pub mod ioctl;
#[cfg(not(test))]
mod scan;
mod sd;
mod sg;
pub mod state;
#[cfg(not(test))]
mod sysfs;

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
pub(crate) use runtime::{ScsiModGlobals, globals};

#[cfg(not(test))]
mod runtime {
    use alloc::boxed::Box;
    use alloc::sync::Weak;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicPtr, Ordering};

    use hk_mod::dev::{Bus, Class};
    use hk_mod::drv_abi::{HkBusOps, HkClassOps};
    use hk_mod::err::ModResult;
    use hk_mod::sync::{Ida, SleepMutex};
    use hk_mod::try_box;
    use hk_scsi_abi::HkScsiSgOps;

    use crate::bus::{scsi_bus_match, scsi_bus_uevent, sg_devnode};
    use crate::host::ScsiHostDev;
    use crate::{sd, sg};

    pub(crate) struct ScsiModGlobals {
        pub(crate) bus: Bus,
        pub(crate) host_class: Class,
        pub(crate) device_class: Class,
        pub(crate) disk_class: Class,
        pub(crate) generic_class: Class,
        pub(crate) host_index: Ida,
        pub(crate) sg_ops: SleepMutex<Option<HkScsiSgOps>>,
        pub(crate) live_hosts: SleepMutex<Vec<Weak<ScsiHostDev>>>,
    }

    pub(crate) static GLOBALS: AtomicPtr<ScsiModGlobals> = AtomicPtr::new(core::ptr::null_mut());

    pub(crate) fn globals() -> Option<&'static ScsiModGlobals> {
        let p = GLOBALS.load(Ordering::Acquire);
        if p.is_null() {
            None
        } else {
            // SAFETY: `GLOBALS` lives from `mod_init` until `mod_exit` (after all dependents unload).
            Some(unsafe { &*p })
        }
    }

    fn mid_init() -> ModResult<()> {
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
        GLOBALS.store(Box::into_raw(init()?), Ordering::Release);
        Ok(())
    }

    fn mid_exit() {
        let p = GLOBALS.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` was created in `mid_init`; the drivers are gone and
            // the transports' modules, which use this one, are unloaded.
            unsafe { drop(Box::from_raw(p)) };
        }
    }

    /// The midlayer, then its drivers; what is up goes in reverse order if
    /// one fails
    fn init() -> ModResult<()> {
        mid_init()?;
        sd::ko::init().inspect_err(|_| mid_exit())?;
        sg::ko::init().inspect_err(|_| {
            sd::ko::exit();
            mid_exit();
        })
    }

    extern "C" fn scsi_init() -> i32 {
        match init() {
            Ok(()) => {
                hk_mod::printkln!("SCSI subsystem initialized");
                0
            }
            Err(e) => {
                hk_mod::printkln!("SCSI subsystem failed to initialize, error = {}", -e);
                e
            }
        }
    }

    extern "C" fn scsi_exit() {
        sg::ko::exit();
        sd::ko::exit();
        mid_exit();
        hk_mod::printkln!("scsi: unloaded");
    }

    hk_mod::define_module! {
        name: "scsi",
        license: "MIT",
        description: "SCSI subsystem: midlayer, disk (sd) and generic (sg) drivers",
        alias: "scsi:t-0x00*",
        alias: "scsi:t-0x07*",
        alias: "scsi:t-0x0e*",
        alias: "char-major-21-*",
        init: scsi_init,
        exit: Some(scsi_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
