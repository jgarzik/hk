//! Which commands a user may send through an open device (Linux
//! `scsi_cmd_allowed`, `drivers/scsi/scsi_ioctl.c`)

use hk_mod::drv_abi::Access;

/// The operation codes that `class` knows (Linux
/// `include/scsi/scsi_proto.h`, `include/uapi/linux/cdrom.h`)
mod op {
    pub const TEST_UNIT_READY: u8 = 0x00;
    pub const REQUEST_SENSE: u8 = 0x03;
    pub const GPCMD_FORMAT_UNIT: u8 = 0x04;
    pub const READ_6: u8 = 0x08;
    pub const WRITE_6: u8 = 0x0a;
    pub const WRITE_SAME_32: u8 = 0x0d;
    pub const INQUIRY: u8 = 0x12;
    pub const MODE_SELECT: u8 = 0x15;
    pub const ERASE: u8 = 0x19;
    pub const MODE_SENSE: u8 = 0x1a;
    pub const START_STOP: u8 = 0x1b;
    pub const RECEIVE_DIAGNOSTIC: u8 = 0x1c;
    pub const GPCMD_PREVENT_ALLOW_MEDIUM_REMOVAL: u8 = 0x1e;
    pub const GPCMD_READ_FORMAT_CAPACITIES: u8 = 0x23;
    pub const READ_CAPACITY: u8 = 0x25;
    pub const READ_10: u8 = 0x28;
    pub const WRITE_10: u8 = 0x2a;
    pub const GPCMD_SEEK: u8 = 0x2b;
    pub const WRITE_VERIFY: u8 = 0x2e;
    pub const GPCMD_VERIFY_10: u8 = 0x2f;
    pub const GPCMD_FLUSH_CACHE: u8 = 0x35;
    pub const READ_DEFECT_DATA: u8 = 0x37;
    pub const READ_BUFFER: u8 = 0x3c;
    pub const READ_LONG: u8 = 0x3e;
    pub const WRITE_LONG: u8 = 0x3f;
    pub const WRITE_SAME: u8 = 0x41;
    pub const GPCMD_READ_SUBCHANNEL: u8 = 0x42;
    pub const GPCMD_READ_TOC_PMA_ATIP: u8 = 0x43;
    pub const GPCMD_READ_HEADER: u8 = 0x44;
    pub const GPCMD_PLAY_AUDIO_10: u8 = 0x45;
    pub const GPCMD_GET_CONFIGURATION: u8 = 0x46;
    pub const GPCMD_PLAY_AUDIO_MSF: u8 = 0x47;
    pub const GPCMD_PLAY_AUDIO_TI: u8 = 0x48;
    pub const GPCMD_GET_EVENT_STATUS_NOTIFICATION: u8 = 0x4a;
    pub const GPCMD_PAUSE_RESUME: u8 = 0x4b;
    pub const LOG_SELECT: u8 = 0x4c;
    pub const LOG_SENSE: u8 = 0x4d;
    pub const GPCMD_STOP_PLAY_SCAN: u8 = 0x4e;
    pub const GPCMD_READ_DISC_INFO: u8 = 0x51;
    pub const GPCMD_READ_TRACK_RZONE_INFO: u8 = 0x52;
    pub const GPCMD_RESERVE_RZONE_TRACK: u8 = 0x53;
    pub const GPCMD_SEND_OPC: u8 = 0x54;
    pub const GPCMD_MODE_SELECT_10: u8 = 0x55;
    pub const GPCMD_REPAIR_RZONE_TRACK: u8 = 0x58;
    pub const MODE_SENSE_10: u8 = 0x5a;
    pub const GPCMD_CLOSE_TRACK: u8 = 0x5b;
    pub const GPCMD_READ_BUFFER_CAPACITY: u8 = 0x5c;
    pub const GPCMD_SEND_CUE_SHEET: u8 = 0x5d;
    pub const READ_16: u8 = 0x88;
    pub const WRITE_16: u8 = 0x8a;
    pub const VERIFY_16: u8 = 0x8f;
    pub const WRITE_SAME_16: u8 = 0x93;
    pub const ZBC_OUT: u8 = 0x94;
    pub const ZBC_IN: u8 = 0x95;
    pub const SERVICE_ACTION_IN_16: u8 = 0x9e;
    pub const REPORT_LUNS: u8 = 0xa0;
    pub const GPCMD_BLANK: u8 = 0xa1;
    pub const GPCMD_SEND_EVENT: u8 = 0xa2;
    /// Also GPCMD_SEND_KEY, a write command
    pub const MAINTENANCE_IN: u8 = 0xa3;
    pub const GPCMD_REPORT_KEY: u8 = 0xa4;
    pub const GPCMD_LOAD_UNLOAD: u8 = 0xa6;
    pub const GPCMD_SET_READ_AHEAD: u8 = 0xa7;
    pub const READ_12: u8 = 0xa8;
    pub const WRITE_12: u8 = 0xaa;
    pub const GPCMD_GET_PERFORMANCE: u8 = 0xac;
    pub const GPCMD_READ_DVD_STRUCTURE: u8 = 0xad;
    pub const WRITE_VERIFY_12: u8 = 0xae;
    pub const GPCMD_SET_STREAMING: u8 = 0xb6;
    pub const GPCMD_READ_CD_MSF: u8 = 0xb9;
    pub const GPCMD_SCAN: u8 = 0xba;
    pub const GPCMD_SET_SPEED: u8 = 0xbb;
    pub const GPCMD_PLAY_CD: u8 = 0xbc;
    pub const GPCMD_READ_CD: u8 = 0xbe;
    pub const GPCMD_SEND_DVD_STRUCTURE: u8 = 0xbf;
    pub const WRITE_LONG_2: u8 = 0xea;

    pub const SAI_REMOVE_ELEMENT_AND_TRUNCATE: u8 = 0x18;
    pub const SAI_RESTORE_ELEMENTS_AND_REBUILD: u8 = 0x19;
    pub const SAI_REMOVE_ELEMENT_AND_MODIFY_ZONES: u8 = 0x1a;
}

/// Who may send a command
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// Whoever could open the device
    Read,
    /// Whoever could open it for writing
    Write,
    /// CAP_SYS_RAWIO only: it may format the medium, update the firmware,
    /// or it is not known
    Privileged,
}

fn class(cdb: &[u8; 16]) -> Class {
    use op::*;
    match cdb[0] {
        TEST_UNIT_READY
        | REQUEST_SENSE
        | READ_6
        | READ_10
        | READ_12
        | READ_16
        | READ_BUFFER
        | READ_DEFECT_DATA
        | READ_CAPACITY
        | READ_LONG
        | INQUIRY
        | MODE_SENSE
        | MODE_SENSE_10
        | LOG_SENSE
        | START_STOP
        | GPCMD_VERIFY_10
        | VERIFY_16
        | REPORT_LUNS
        | RECEIVE_DIAGNOSTIC
        | MAINTENANCE_IN
        | GPCMD_READ_BUFFER_CAPACITY => Class::Read,
        // Audio CDs
        GPCMD_PLAY_CD | GPCMD_PLAY_AUDIO_10 | GPCMD_PLAY_AUDIO_MSF | GPCMD_PLAY_AUDIO_TI
        | GPCMD_PAUSE_RESUME => Class::Read,
        // Reading CDs and DVDs
        GPCMD_READ_CD
        | GPCMD_READ_CD_MSF
        | GPCMD_READ_DISC_INFO
        | GPCMD_READ_DVD_STRUCTURE
        | GPCMD_READ_HEADER
        | GPCMD_READ_TRACK_RZONE_INFO
        | GPCMD_READ_SUBCHANNEL
        | GPCMD_READ_TOC_PMA_ATIP
        | GPCMD_REPORT_KEY
        | GPCMD_SCAN
        | GPCMD_GET_CONFIGURATION
        | GPCMD_READ_FORMAT_CAPACITIES
        | GPCMD_GET_EVENT_STATUS_NOTIFICATION
        | GPCMD_GET_PERFORMANCE
        | GPCMD_SEEK
        | GPCMD_STOP_PLAY_SCAN => Class::Read,
        // Zoned devices
        ZBC_IN => Class::Read,
        // One opcode for queries and for the depopulation commands, which
        // change the capacity and may destroy data
        SERVICE_ACTION_IN_16 => match cdb[1] & 0x1f {
            SAI_REMOVE_ELEMENT_AND_TRUNCATE
            | SAI_RESTORE_ELEMENTS_AND_REBUILD
            | SAI_REMOVE_ELEMENT_AND_MODIFY_ZONES => Class::Write,
            _ => Class::Read,
        },
        WRITE_6 | WRITE_10 | WRITE_VERIFY | WRITE_12 | WRITE_VERIFY_12 | WRITE_16 | WRITE_LONG
        | WRITE_LONG_2 | WRITE_SAME | WRITE_SAME_16 | WRITE_SAME_32 | ERASE
        | GPCMD_MODE_SELECT_10 | MODE_SELECT | LOG_SELECT => Class::Write,
        GPCMD_BLANK
        | GPCMD_CLOSE_TRACK
        | GPCMD_FLUSH_CACHE
        | GPCMD_FORMAT_UNIT
        | GPCMD_REPAIR_RZONE_TRACK
        | GPCMD_RESERVE_RZONE_TRACK
        | GPCMD_SEND_DVD_STRUCTURE
        | GPCMD_SEND_EVENT
        | GPCMD_SEND_OPC
        | GPCMD_SEND_CUE_SHEET
        | GPCMD_SET_SPEED
        | GPCMD_PREVENT_ALLOW_MEDIUM_REMOVAL
        | GPCMD_LOAD_UNLOAD
        | GPCMD_SET_STREAMING
        | GPCMD_SET_READ_AHEAD => Class::Write,
        ZBC_OUT => Class::Write,
        _ => Class::Privileged,
    }
}

/// A user without CAP_SYS_RAWIO may send `cdb` through a file with `access`
fn unprivileged_ok(cdb: &[u8; 16], access: Access) -> bool {
    match class(cdb) {
        Class::Read => true,
        Class::Write => access == Access::Write,
        Class::Privileged => false,
    }
}

/// The caller may send `cdb` through a file with `access`
#[cfg(not(test))]
pub(crate) fn allowed(cdb: &[u8; 16], access: Access) -> bool {
    hk_mod::sync::capable(hk_mod::abi::CAP_SYS_RAWIO) || unprivileged_ok(cdb, access)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cdb(op: u8, service_action: u8) -> [u8; 16] {
        let mut c = [0; 16];
        c[0] = op;
        c[1] = service_action;
        c
    }

    fn ok(op: u8, service_action: u8) -> (bool, bool) {
        let c = cdb(op, service_action);
        (
            unprivileged_ok(&c, Access::Read),
            unprivileged_ok(&c, Access::Write),
        )
    }

    /// All 256 operation codes: these and no others (Linux
    /// scsi_cmd_allowed)
    #[test]
    fn every_opcode() {
        const READ: &[u8] = &[
            0x00, 0x03, 0x08, 0x12, 0x1a, 0x1b, 0x1c, 0x23, 0x25, 0x28, 0x2b, 0x2f, 0x37, 0x3c,
            0x3e, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x4a, 0x4b, 0x4d, 0x4e, 0x51, 0x52,
            0x5a, 0x5c, 0x88, 0x8f, 0x95, 0x9e, 0xa0, 0xa3, 0xa4, 0xa8, 0xac, 0xad, 0xb9, 0xba,
            0xbc, 0xbe,
        ];
        const WRITE: &[u8] = &[
            0x04, 0x0a, 0x0d, 0x15, 0x19, 0x1e, 0x2a, 0x2e, 0x35, 0x3f, 0x41, 0x4c, 0x53, 0x54,
            0x55, 0x58, 0x5b, 0x5d, 0x8a, 0x93, 0x94, 0xa1, 0xa2, 0xa6, 0xa7, 0xaa, 0xae, 0xb6,
            0xbb, 0xbf, 0xea,
        ];
        for op in 0..=0xff {
            let want = (
                READ.contains(&op),
                READ.contains(&op) || WRITE.contains(&op),
            );
            assert_eq!(ok(op, 0), want, "{op:#x}");
        }
    }

    /// Nobody flashes firmware (WRITE BUFFER) or sends any ATA command
    /// (ATA PASS-THROUGH) without the capability
    #[test]
    fn privileged_at_any_access() {
        for op in [0x3b, 0x85, 0x5e, 0x1d, 0xff] {
            assert_eq!(ok(op, 0), (false, false), "{op:#x}");
        }
    }

    #[test]
    fn service_actions_that_write() {
        assert_eq!(ok(0x9e, 0x10), (true, true), "READ CAPACITY (16)");
        for sai in 0x18..=0x1a {
            assert_eq!(ok(0x9e, sai), (false, true));
            assert_eq!(ok(0x9e, sai | 0xe0), (false, true), "reserved bits");
        }
        assert_eq!(ok(0x9e, 0x1b), (true, true));
    }
}
