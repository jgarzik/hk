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
mod cmd;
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
pub(crate) use runtime::{Globals, Index, globals};

#[cfg(not(test))]
mod runtime {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicPtr, Ordering};

    use hk_mod::dev::{Bus, Class, Driver};
    use hk_mod::drv_abi::HkBusOps;
    use hk_mod::err::{ENOSPC, ModResult};
    use hk_mod::sync::{Ida, ModuleOwner};
    use hk_mod::{try_arc, try_box};

    use crate::bus::{scsi_bus_match, scsi_bus_uevent};
    use crate::sd::ko as sd;
    use crate::sg::ko::Sg;

    /// What the module registers. The fields drop in this order at exit:
    /// the drivers first, the bus last
    pub(crate) struct Globals {
        pub(crate) sg: Sg,
        _sd: Driver,
        pub(crate) host_index: Arc<Ida>,
        pub(crate) device_class: Class,
        pub(crate) host_class: Class,
        pub(crate) bus: Bus,
        /// Pins the module while a device of it is open
        pub(crate) owner: ModuleOwner,
    }

    impl Globals {
        /// The midlayer, then its drivers; if one fails, what is up goes
        /// in reverse order
        fn new() -> ModResult<Self> {
            let bus_ops = HkBusOps {
                ctx: core::ptr::null_mut(),
                matches: scsi_bus_match,
                uevent: Some(scsi_bus_uevent),
                drv_attrs: None,
                drop_ctx: None,
            };
            // SAFETY: the callbacks live for the module's lifetime.
            let bus = unsafe { Bus::register_raw("scsi", bus_ops) }?;
            // SAFETY: default class with no callbacks.
            let host_class = unsafe { Class::register_raw("scsi_host", None) }?;
            // SAFETY: default class with no callbacks.
            let device_class = unsafe { Class::register_raw("scsi_device", None) }?;
            let host_index = try_arc(Ida::try_new()?)?;
            // SAFETY: the driver drops before the bus, here and in `Self`.
            let sd = unsafe { sd::register(&bus) }?;
            Ok(Self {
                sg: Sg::new()?,
                _sd: sd,
                host_index,
                device_class,
                host_class,
                bus,
                owner: ModuleOwner::capture(),
            })
        }
    }

    static GLOBALS: AtomicPtr<Globals> = AtomicPtr::new(core::ptr::null_mut());

    /// None: not initialized yet. All that calls here is a transport's
    /// module or a device of one, so it is gone before the exit
    pub(crate) fn globals() -> Option<&'static Globals> {
        // SAFETY: null or from `scsi_init`; freed by `scsi_exit`, when
        // nothing calls here (above).
        unsafe { GLOBALS.load(Ordering::Acquire).as_ref() }
    }

    /// A number in use: a host's, a disk's, an `sg` device's
    pub(crate) struct Index {
        ida: Arc<Ida>,
        id: u32,
    }

    impl Index {
        /// The lowest free number, below `max`
        pub(crate) fn alloc(ida: &Arc<Ida>, max: u32) -> ModResult<Self> {
            let index = Self {
                id: ida.alloc(),
                ida: ida.clone(),
            };
            if index.id < max {
                Ok(index)
            } else {
                Err(ENOSPC)
            }
        }

        pub(crate) fn id(&self) -> u32 {
            self.id
        }
    }

    impl Drop for Index {
        fn drop(&mut self) {
            self.ida.free(self.id);
        }
    }

    extern "C" fn scsi_init() -> i32 {
        match Globals::new().and_then(try_box) {
            Ok(g) => {
                GLOBALS.store(Box::into_raw(g), Ordering::Release);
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
        let g = GLOBALS.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !g.is_null() {
            // SAFETY: from `scsi_init`; the transports' modules, which use
            // this one, are unloaded, so nothing else has it.
            unsafe { drop(Box::from_raw(g)) };
        }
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
