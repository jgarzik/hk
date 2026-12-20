//! SAT-2 / SAT-3 SCSI-to-ATA Translation helpers (T10 SAT-2 / Linux
//! `drivers/ata/libata-scsi.c`).
//!
//! Pure, allocation-free protocol translation usable both in `ata.ko` and
//! in host unit tests.

use hk_scsi_abi::{
    SCSI_DIR_FROM_DEV, SCSI_DIR_NONE, SCSI_DIR_TO_DEV, SCSI_SENSE_BUFFERSIZE, build_fixed_sense,
    device_type, opcode, sense_key,
};

use crate::identify::{ATA_SECT_SIZE, AtaIdentify};
use hk_ata_abi::fis::{
    AtaProtocol, AtaTaskfile, cmd as ata_cmd, dev_bits, error as ata_err, status as ata_sts,
    tf_flags,
};

/// Additional SCSI opcodes handled by SAT beyond `hk_scsi_abi::opcode`.
pub mod sat_opcode {
    pub const READ_6: u8 = 0x08;
    pub const WRITE_6: u8 = 0x0A;
    pub const MODE_SENSE_6: u8 = 0x1A;
    pub const START_STOP_UNIT: u8 = 0x1B;
    pub const VERIFY_10: u8 = 0x2F;
    pub const MODE_SENSE_10: u8 = 0x5A;
    pub const ATA_PASS_THROUGH_16: u8 = 0x85;
    pub const VERIFY_16: u8 = 0x8F;
    pub const SYNCHRONIZE_CACHE_16: u8 = 0x91;
    pub const ATA_PASS_THROUGH_12: u8 = 0xA1;
}

/// Result of translating one SCSI CDB for an ATA direct-access device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SatTranslation {
    /// Command fully satisfied in software (e.g. `INQUIRY`, `READ CAPACITY`,
    /// `TEST UNIT READY`, `MODE SENSE`, `REQUEST SENSE`, `REPORT LUNS`, zero-length R/W).
    Simulated { transferred: usize },
    /// Command translated to an ATA taskfile to execute on the HBA.
    ExecuteAta {
        tf: AtaTaskfile,
        data_dir: u8,
        transfer_bytes: usize,
        ck_cond: bool,
        is_passthru: bool,
    },
    /// Command rejected before hitting hardware (returns `CHECK CONDITION`).
    SenseError { sense_key: u8, asc: u8, ascq: u8 },
}

/// Translate an ATA `(status, error)` pair into `(sense_key, asc, ascq)`
/// matching Linux `ata_to_sense_error` (`drivers/ata/libata-scsi.c`).
pub fn ata_to_sense_error(drv_stat: u8, mut drv_err: u8) -> (u8, u8, u8) {
    if (drv_stat & ata_sts::BSY) != 0 {
        drv_err = 0;
    }

    if drv_err != 0 {
        const TABLE: &[(u8, u8, u8, u8)] = &[
            (0xD1, sense_key::ABORTED_COMMAND, 0x00, 0x00),
            (0xD0, sense_key::ABORTED_COMMAND, 0x00, 0x00),
            (0x61, sense_key::HARDWARE_ERROR, 0x00, 0x00),
            (0x84, sense_key::ABORTED_COMMAND, 0x47, 0x00), // ICRC|ABRT -> parity
            (0x37, sense_key::NOT_READY, 0x04, 0x00),
            (0x09, sense_key::NOT_READY, 0x04, 0x00),
            (ata_err::AMNF, sense_key::MEDIUM_ERROR, 0x13, 0x00),
            (ata_err::TRK0NF, sense_key::HARDWARE_ERROR, 0x00, 0x00),
            (ata_err::MCR, sense_key::NOT_READY, 0x04, 0x00),
            (ata_err::IDNF, sense_key::ILLEGAL_REQUEST, 0x21, 0x00), // LBA out of range
            (ata_err::MC, sense_key::UNIT_ATTENTION, 0x28, 0x00),
            (ata_err::UNC, sense_key::MEDIUM_ERROR, 0x11, 0x04),
            (ata_err::ICRC, sense_key::MEDIUM_ERROR, 0x11, 0x04),
        ];
        for &(mask, sk, asc, ascq) in TABLE {
            if (drv_err & mask) == mask {
                return (sk, asc, ascq);
            }
        }
    }

    if (drv_stat & ata_sts::BSY) != 0 {
        return (sense_key::ABORTED_COMMAND, 0x00, 0x00);
    }
    if (drv_stat & ata_sts::DF) != 0 {
        return (sense_key::HARDWARE_ERROR, 0x44, 0x00); // internal target failure
    }
    if (drv_stat & ata_sts::CORR) != 0 {
        return (sense_key::RECOVERED_ERROR, 0x00, 0x00);
    }
    if (drv_err & ata_err::ABRT) != 0 || (drv_stat & ata_sts::ERR) != 0 {
        return (sense_key::ABORTED_COMMAND, 0x00, 0x00);
    }
    (sense_key::NO_SENSE, 0x00, 0x00)
}

/// Build SAT-2 descriptor-format sense (`0x72`) containing an ATA Status Return
/// descriptor (`0x09`, 14 bytes) for `ATA PASS-THROUGH` (`CK_COND=1` or error).
pub fn build_ata_passthru_sense(
    result_tf: &AtaTaskfile,
    lba48: bool,
    failed: bool,
) -> ([u8; SCSI_SENSE_BUFFERSIZE], u32) {
    let mut buf = [0u8; SCSI_SENSE_BUFFERSIZE];
    let (sk, asc, ascq) = if failed {
        ata_to_sense_error(result_tf.command, result_tf.feature)
    } else {
        // SAT-2: CK_COND on successful command -> RECOVERED ERROR / ATA PASS THROUGH INFO AVAILABLE
        (sense_key::RECOVERED_ERROR, 0x00, 0x1D)
    };
    buf[0] = 0x72; // Current errors, descriptor format
    buf[1] = sk & 0x0F;
    buf[2] = asc;
    buf[3] = ascq;
    buf[7] = 14; // Additional sense length = 14 bytes (ATA Status Return descriptor)

    // Descriptor at bytes 8..22 (SAT-2 Table 107)
    buf[8] = 0x09; // Descriptor code: ATA Return Descriptor
    buf[9] = 0x0C; // Additional descriptor length (12 bytes)
    buf[10] = if lba48 { 0x01 } else { 0x00 }; // EXTEND bit
    buf[11] = result_tf.feature; // Error
    buf[12] = if lba48 { result_tf.hob_nsect } else { 0 };
    buf[13] = result_tf.nsect;
    buf[14] = if lba48 { result_tf.hob_lbal } else { 0 };
    buf[15] = result_tf.lbal;
    buf[16] = if lba48 { result_tf.hob_lbam } else { 0 };
    buf[17] = result_tf.lbam;
    buf[18] = if lba48 { result_tf.hob_lbah } else { 0 };
    buf[19] = result_tf.lbah;
    buf[20] = result_tf.device;
    buf[21] = result_tf.command; // Status
    (buf, 22)
}

/// Build fixed-format sense from `(sense_key, asc, ascq)`.
pub fn build_sat_fixed_sense(sk: u8, asc: u8, ascq: u8) -> ([u8; SCSI_SENSE_BUFFERSIZE], u32) {
    build_fixed_sense(sk, asc, ascq)
}

/// Translate one SCSI CDB into either a simulated response (written directly
/// into `data_in`) or an ATA taskfile command.
///
/// `data_in` is ONLY populated when `data_dir == SCSI_DIR_FROM_DEV` (empty
/// slice for `SCSI_DIR_TO_DEV` / `SCSI_DIR_NONE`), while `data_len` carries
/// the caller's total buffer length so writes never require aliasing `&mut [u8]`.
pub fn sat_translate(
    id: &AtaIdentify,
    raw_id: &[u16; 256],
    cdb: &[u8],
    data_dir: u8,
    data_in: &mut [u8],
    data_len: usize,
) -> SatTranslation {
    let Some(&op) = cdb.first() else {
        return SatTranslation::SenseError {
            sense_key: sense_key::ILLEGAL_REQUEST,
            asc: 0x20,
            ascq: 0x00,
        };
    };

    match op {
        opcode::TEST_UNIT_READY => SatTranslation::Simulated { transferred: 0 },
        opcode::REQUEST_SENSE => {
            if data_dir == SCSI_DIR_TO_DEV {
                return invalid_cdb();
            }
            sat_request_sense(cdb, data_in)
        }
        opcode::INQUIRY => {
            if data_dir == SCSI_DIR_TO_DEV {
                return invalid_cdb();
            }
            sat_inquiry(id, raw_id, cdb, data_in)
        }
        opcode::REPORT_LUNS => {
            if data_dir == SCSI_DIR_TO_DEV {
                return invalid_cdb();
            }
            sat_report_luns(cdb, data_in)
        }
        opcode::READ_CAPACITY_10 => {
            if data_dir == SCSI_DIR_TO_DEV {
                return invalid_cdb();
            }
            sat_read_capacity_10(id, data_in)
        }
        opcode::SERVICE_ACTION_IN_16 => {
            if data_dir == SCSI_DIR_TO_DEV {
                return invalid_cdb();
            }
            sat_service_action_in_16(id, cdb, data_in)
        }
        sat_opcode::MODE_SENSE_6 => {
            if data_dir == SCSI_DIR_TO_DEV {
                return invalid_cdb();
            }
            sat_mode_sense(id, cdb, data_in, true)
        }
        sat_opcode::MODE_SENSE_10 => {
            if data_dir == SCSI_DIR_TO_DEV {
                return invalid_cdb();
            }
            sat_mode_sense(id, cdb, data_in, false)
        }
        sat_opcode::START_STOP_UNIT => sat_start_stop(cdb),
        sat_opcode::READ_6 | opcode::READ_10 | opcode::READ_16 => {
            sat_rw(id, cdb, false, data_dir, data_len)
        }
        sat_opcode::WRITE_6 | opcode::WRITE_10 | opcode::WRITE_16 => {
            sat_rw(id, cdb, true, data_dir, data_len)
        }
        opcode::SYNCHRONIZE_CACHE_10 | sat_opcode::SYNCHRONIZE_CACHE_16 => sat_flush(id),
        sat_opcode::VERIFY_10 | sat_opcode::VERIFY_16 => sat_verify(id, cdb),
        sat_opcode::ATA_PASS_THROUGH_12 | sat_opcode::ATA_PASS_THROUGH_16 => {
            sat_ata_passthru(id, cdb, data_dir, data_len)
        }
        _ => SatTranslation::SenseError {
            sense_key: sense_key::ILLEGAL_REQUEST,
            asc: 0x20, // Invalid command operation code
            ascq: 0x00,
        },
    }
}

fn copy_response(src: &[u8], dst: &mut [u8], alloc_len: usize) -> usize {
    let n = src.len().min(dst.len()).min(alloc_len);
    dst[..n].copy_from_slice(&src[..n]);
    n
}

fn sat_request_sense(cdb: &[u8], data: &mut [u8]) -> SatTranslation {
    let alloc_len = usize::from(cdb.get(4).copied().unwrap_or(0));
    let (sense, len) = build_fixed_sense(sense_key::NO_SENSE, 0, 0);
    let transferred = copy_response(&sense[..len as usize], data, alloc_len);
    SatTranslation::Simulated { transferred }
}

fn sat_report_luns(cdb: &[u8], data: &mut [u8]) -> SatTranslation {
    if cdb.len() < 10 {
        return invalid_cdb();
    }
    let alloc_len = u32::from_be_bytes([cdb[6], cdb[7], cdb[8], cdb[9]]) as usize;
    let mut rbuf = [0u8; 16];
    rbuf[3] = 8; // 1 LUN (LUN 0) = 8 bytes
    let transferred = copy_response(&rbuf, data, alloc_len);
    SatTranslation::Simulated { transferred }
}

#[inline(never)]
fn sat_inquiry(
    id: &AtaIdentify,
    raw_id: &[u16; 256],
    cdb: &[u8],
    data: &mut [u8],
) -> SatTranslation {
    if cdb.len() < 6 {
        return invalid_cdb();
    }
    let evpd = (cdb[1] & 0x01) != 0;
    let cmddt = (cdb[1] & 0x02) != 0;
    let page_code = cdb[2];
    let alloc_len = usize::from(u16::from_be_bytes([cdb[3], cdb[4]]));

    if cmddt {
        return invalid_cdb();
    }

    if !evpd {
        if page_code != 0 {
            return invalid_cdb();
        }
        let mut rbuf = [0u8; 96];
        rbuf[0] = device_type::DISK;
        rbuf[1] = if id.removable { 0x80 } else { 0x00 };
        rbuf[2] = 0x05; // SPC-3
        rbuf[3] = 0x02; // Response data format 2
        rbuf[4] = 95 - 4; // Additional length
        rbuf[7] = 0x02; // CmdQue
        rbuf[8..16].copy_from_slice(b"ATA     ");
        rbuf[16..32].copy_from_slice(&id.model[..16]);
        rbuf[32..36].copy_from_slice(&id.sat_fw_rev());
        // Version descriptors: SAM-3, SBC-2, SPC-3
        rbuf[58..64].copy_from_slice(&[0x00, 0x60, 0x03, 0x20, 0x03, 0x00]);
        let transferred = copy_response(&rbuf, data, alloc_len);
        return SatTranslation::Simulated { transferred };
    }

    match page_code {
        // Supported VPD pages
        0x00 => {
            const PAGES: &[u8] = &[0x00, 0x80, 0x83, 0x89, 0xB0, 0xB1];
            let mut rbuf = [0u8; 4 + 6];
            rbuf[0] = device_type::DISK;
            rbuf[1] = 0x00;
            rbuf[3] = PAGES.len() as u8;
            rbuf[4..4 + PAGES.len()].copy_from_slice(PAGES);
            let transferred = copy_response(&rbuf, data, alloc_len);
            SatTranslation::Simulated { transferred }
        }
        // Unit Serial Number
        0x80 => {
            let mut rbuf = [0u8; 24];
            rbuf[0] = device_type::DISK;
            rbuf[1] = 0x80;
            rbuf[3] = 20;
            rbuf[4..24].copy_from_slice(&id.serial);
            let transferred = copy_response(&rbuf, data, alloc_len);
            SatTranslation::Simulated { transferred }
        }
        // Device Identification (T10 vendor-id based + optional NAA WWN)
        0x83 => {
            let mut rbuf = [0u8; 128];
            rbuf[0] = device_type::DISK;
            rbuf[1] = 0x83;
            let mut pos = 4usize;

            // Descriptor 1: T10 Vendor ID based ("ATA     " + 40-byte model + 20-byte serial = 68 B)
            rbuf[pos] = 0x02; // ASCII
            rbuf[pos + 1] = 0x01; // T10 vendor ID based
            rbuf[pos + 3] = 68;
            pos += 4;
            rbuf[pos..pos + 8].copy_from_slice(b"ATA     ");
            rbuf[pos + 8..pos + 48].copy_from_slice(&id.model);
            rbuf[pos + 48..pos + 68].copy_from_slice(&id.serial);
            pos += 68;

            // Descriptor 2: NAA (if WWN is valid)
            if id.has_wwn {
                rbuf[pos] = 0x01; // Binary
                rbuf[pos + 1] = 0x03; // NAA
                rbuf[pos + 3] = 8;
                pos += 4;
                rbuf[pos..pos + 8].copy_from_slice(&id.wwn);
                pos += 8;
            }

            let plen = (pos - 4) as u16;
            rbuf[2..4].copy_from_slice(&plen.to_be_bytes());
            let transferred = copy_response(&rbuf[..pos], data, alloc_len);
            SatTranslation::Simulated { transferred }
        }
        // ATA Information VPD page (572 bytes per SAT-2 12.4.2) — written
        // directly into `data` to avoid a 572-byte stack buffer on kernel stacks.
        0x89 => {
            let n = 572usize.min(data.len()).min(alloc_len);
            data[..n].fill(0);
            let mut hdr = [0u8; 60];
            hdr[0] = device_type::DISK;
            hdr[1] = 0x89;
            hdr[2..4].copy_from_slice(&(568u16).to_be_bytes());
            hdr[8..16].copy_from_slice(b"hk      ");
            hdr[16..32].copy_from_slice(b"libata          ");
            hdr[32..36].copy_from_slice(b"0.3 ");
            // SAT-2 Table 84: 20-byte ATA Device Signature (D2H Register FIS at bytes 36..56)
            hdr[36] = hk_ata_abi::fis::fis_type::REG_D2H;
            hdr[37] = 0x80;
            hdr[38] = ata_sts::DRDY;
            hdr[40] = 0x01; // LBA low = 1
            hdr[48] = 0x01; // Sector count = 1
            hdr[56] = ata_cmd::IDENTIFY;
            let hcopy = n.min(hdr.len());
            data[..hcopy].copy_from_slice(&hdr[..hcopy]);
            if n > 60 {
                for (i, &w) in raw_id.iter().enumerate() {
                    let off = 60 + i * 2;
                    if off >= n {
                        break;
                    }
                    let le = w.to_le_bytes();
                    data[off] = le[0];
                    if off + 1 < n {
                        data[off + 1] = le[1];
                    }
                }
            }
            SatTranslation::Simulated { transferred: n }
        }
        // Block Limits VPD page
        0xB0 => {
            let mut rbuf = [0u8; 64];
            rbuf[0] = device_type::DISK;
            rbuf[1] = 0xB0;
            rbuf[3] = 0x3C; // 60 bytes
            let max_xfer: u32 = if id.has_lba48 { 65535 } else { 256 };
            rbuf[8..12].copy_from_slice(&max_xfer.to_be_bytes());
            let transferred = copy_response(&rbuf, data, alloc_len);
            SatTranslation::Simulated { transferred }
        }
        // Block Device Characteristics VPD page
        0xB1 => {
            let mut rbuf = [0u8; 64];
            rbuf[0] = device_type::DISK;
            rbuf[1] = 0xB1;
            rbuf[3] = 0x3C;
            rbuf[4..6].copy_from_slice(&id.rotation_rate.to_be_bytes());
            let transferred = copy_response(&rbuf, data, alloc_len);
            SatTranslation::Simulated { transferred }
        }
        _ => invalid_cdb(),
    }
}

fn sat_read_capacity_10(id: &AtaIdentify, data: &mut [u8]) -> SatTranslation {
    let last_lba = id.n_sectors.saturating_sub(1);
    let last32 = if last_lba >= u64::from(u32::MAX) {
        u32::MAX
    } else {
        last_lba as u32
    };
    let mut rbuf = [0u8; 8];
    rbuf[0..4].copy_from_slice(&last32.to_be_bytes());
    rbuf[4..8].copy_from_slice(&id.logical_sector_size.to_be_bytes());
    let transferred = copy_response(&rbuf, data, rbuf.len());
    SatTranslation::Simulated { transferred }
}

fn sat_service_action_in_16(id: &AtaIdentify, cdb: &[u8], data: &mut [u8]) -> SatTranslation {
    if cdb.len() < 14 || (cdb[1] & 0x1F) != opcode::SAI_READ_CAPACITY_16 {
        return invalid_cdb();
    }
    let alloc_len = u32::from_be_bytes([cdb[10], cdb[11], cdb[12], cdb[13]]) as usize;
    let last_lba = id.n_sectors.saturating_sub(1);
    let mut rbuf = [0u8; 32];
    rbuf[0..8].copy_from_slice(&last_lba.to_be_bytes());
    rbuf[8..12].copy_from_slice(&id.logical_sector_size.to_be_bytes());
    rbuf[13] = id.log2_per_phys;
    rbuf[14] = ((id.lowest_aligned >> 8) & 0x3F) as u8;
    rbuf[15] = (id.lowest_aligned & 0xFF) as u8;
    let transferred = copy_response(&rbuf, data, alloc_len);
    SatTranslation::Simulated { transferred }
}

#[inline(never)]
fn sat_mode_sense(id: &AtaIdentify, cdb: &[u8], data: &mut [u8], six_byte: bool) -> SatTranslation {
    let min_len = if six_byte { 6 } else { 10 };
    if cdb.len() < min_len {
        return invalid_cdb();
    }
    let dbd = (cdb[1] & 0x08) != 0;
    let pc = (cdb[2] >> 6) & 0x03;
    let page = cdb[2] & 0x3F;
    let subpage = cdb[3];
    if subpage != 0 && subpage != 0xFF {
        return invalid_cdb();
    }
    if pc == 3 {
        // Saved values not supported (SAT-2)
        return SatTranslation::SenseError {
            sense_key: sense_key::ILLEGAL_REQUEST,
            asc: 0x39,
            ascq: 0x00,
        };
    }
    let changeable = pc == 1;
    let alloc_len = if six_byte {
        usize::from(cdb[4])
    } else {
        usize::from(u16::from_be_bytes([cdb[7], cdb[8]]))
    };

    let mut rbuf = [0u8; 128];
    let hdr_len = if six_byte { 4usize } else { 8usize };
    let mut pos = hdr_len;

    if !dbd {
        // 8-byte short LBA block descriptor
        let nblocks = id.n_sectors.min(u64::from(u32::MAX)) as u32;
        rbuf[pos..pos + 4].copy_from_slice(&nblocks.to_be_bytes());
        let ss = id.logical_sector_size;
        rbuf[pos + 5] = ((ss >> 16) & 0xFF) as u8;
        rbuf[pos + 6] = ((ss >> 8) & 0xFF) as u8;
        rbuf[pos + 7] = (ss & 0xFF) as u8;
        if six_byte {
            rbuf[3] = 8;
        } else {
            rbuf[7] = 8;
        }
        pos += 8;
    }

    let push_rw_rec = |buf: &mut [u8], p: &mut usize| {
        const RW_REC: [u8; 12] = [0x01, 0x0A, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        buf[*p..*p + 12].copy_from_slice(&RW_REC);
        if changeable {
            buf[*p + 2] = 0;
        }
        *p += 12;
    };
    let push_caching = |buf: &mut [u8], p: &mut usize| {
        let mut pg = [0u8; 20];
        pg[0] = 0x08;
        pg[1] = 18;
        if changeable {
            pg[2] = 0x04; // WCE changeable
        } else if id.wcache_enabled {
            pg[2] = 0x04; // WCE enabled
        }
        buf[*p..*p + 20].copy_from_slice(&pg);
        *p += 20;
    };
    let push_control = |buf: &mut [u8], p: &mut usize| {
        const CTRL: [u8; 12] = [0x0A, 0x0A, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        buf[*p..*p + 12].copy_from_slice(&CTRL);
        if changeable {
            buf[*p + 2] = 0;
        }
        *p += 12;
    };

    match page {
        0x01 => push_rw_rec(&mut rbuf, &mut pos),
        0x08 => push_caching(&mut rbuf, &mut pos),
        0x0A => push_control(&mut rbuf, &mut pos),
        0x3F => {
            push_rw_rec(&mut rbuf, &mut pos);
            push_caching(&mut rbuf, &mut pos);
            push_control(&mut rbuf, &mut pos);
        }
        _ => return invalid_cdb(),
    }

    // DPOFUA stays clear even if the disk has FUA writes: many handle them
    // badly (Linux: libata.fua is 0 by default)
    if six_byte {
        rbuf[0] = (pos - 1) as u8;
    } else {
        rbuf[0..2].copy_from_slice(&((pos - 2) as u16).to_be_bytes());
    }

    let transferred = copy_response(&rbuf[..pos], data, alloc_len);
    SatTranslation::Simulated { transferred }
}

fn sat_start_stop(cdb: &[u8]) -> SatTranslation {
    if cdb.len() < 6 {
        return invalid_cdb();
    }
    let start = (cdb[4] & 0x01) != 0;
    let power_cond = (cdb[4] >> 4) & 0x0F;
    if power_cond != 0 || start {
        return SatTranslation::Simulated { transferred: 0 };
    }
    // START=0 -> standby immediate
    let tf = AtaTaskfile::new_cmd(ata_cmd::STANDBY_IMMEDIATE, AtaProtocol::NoData);
    SatTranslation::ExecuteAta {
        tf,
        data_dir: SCSI_DIR_NONE,
        transfer_bytes: 0,
        ck_cond: false,
        is_passthru: false,
    }
}

/// ACS-3 / Linux `lba_28_ok`: LBA28 commands must stay strictly below the
/// `0x0FFF_FFFF` LBA48 sentinel and transfer at most 256 sectors.
const fn lba28_ok(lba: u64, n_blocks: u32) -> bool {
    n_blocks <= 256
        && match lba.checked_add(n_blocks as u64) {
            Some(end) => end < ((1u64 << 28) - 1),
            None => false,
        }
}

#[inline(never)]
fn sat_rw(
    id: &AtaIdentify,
    cdb: &[u8],
    write: bool,
    data_dir: u8,
    buf_len: usize,
) -> SatTranslation {
    let (lba, n_blocks, fua) = match cdb[0] {
        sat_opcode::READ_6 | sat_opcode::WRITE_6 => {
            if cdb.len() < 6 {
                return invalid_cdb();
            }
            let lba =
                (u64::from(cdb[1] & 0x1F) << 16) | (u64::from(cdb[2]) << 8) | u64::from(cdb[3]);
            let cnt = if cdb[4] == 0 {
                256u32
            } else {
                u32::from(cdb[4])
            };
            (lba, cnt, false)
        }
        opcode::READ_10 | opcode::WRITE_10 => {
            if cdb.len() < 10 {
                return invalid_cdb();
            }
            let lba = u64::from(u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]));
            let cnt = u32::from(u16::from_be_bytes([cdb[7], cdb[8]]));
            let fua = (cdb[1] & 0x08) != 0;
            (lba, cnt, fua)
        }
        opcode::READ_16 | opcode::WRITE_16 => {
            if cdb.len() < 16 {
                return invalid_cdb();
            }
            let lba = u64::from_be_bytes([
                cdb[2], cdb[3], cdb[4], cdb[5], cdb[6], cdb[7], cdb[8], cdb[9],
            ]);
            let cnt = u32::from_be_bytes([cdb[10], cdb[11], cdb[12], cdb[13]]);
            let fua = (cdb[1] & 0x08) != 0;
            (lba, cnt, fua)
        }
        _ => return invalid_cdb(),
    };

    // Range check against device capacity (SBC-3 / SAT-2)
    if n_blocks == 0 {
        if lba >= id.n_sectors {
            return lba_out_of_range();
        }
        return SatTranslation::Simulated { transferred: 0 };
    }
    let expected_dir = if write {
        SCSI_DIR_TO_DEV
    } else {
        SCSI_DIR_FROM_DEV
    };
    if data_dir != expected_dir {
        return invalid_cdb();
    }
    if lba
        .checked_add(u64::from(n_blocks))
        .is_none_or(|e| e > id.n_sectors)
    {
        return lba_out_of_range();
    }

    let max_blocks = if id.has_lba48 { 65535u32 } else { 256u32 };
    if n_blocks > max_blocks {
        return invalid_cdb();
    }

    let transfer_bytes = match (n_blocks as usize).checked_mul(id.logical_sector_size as usize) {
        Some(n) if n <= buf_len => n,
        _ => return invalid_cdb(),
    };

    let use_lba48 = if !lba28_ok(lba, n_blocks) {
        if !id.has_lba48 || !lba48_ok(lba, n_blocks) {
            return lba_out_of_range();
        }
        true
    } else {
        id.has_lba48 && write && fua && id.has_fua
    };

    let (ata_op, proto) = if write {
        let op = if use_lba48 {
            if fua && id.has_fua {
                ata_cmd::WRITE_DMA_FUA_EXT
            } else {
                ata_cmd::WRITE_DMA_EXT
            }
        } else {
            ata_cmd::WRITE_DMA
        };
        (op, AtaProtocol::DmaOut)
    } else {
        let op = if use_lba48 {
            ata_cmd::READ_DMA_EXT
        } else {
            ata_cmd::READ_DMA
        };
        (op, AtaProtocol::DmaIn)
    };

    let mut tf = AtaTaskfile::new_cmd(ata_op, proto);
    if write {
        tf.flags |= tf_flags::WRITE;
    }
    if use_lba48 {
        tf.set_lba48(lba, n_blocks as u16);
    } else {
        tf.set_lba28(lba as u32, n_blocks as u16);
    }

    SatTranslation::ExecuteAta {
        tf,
        data_dir: expected_dir,
        transfer_bytes,
        ck_cond: false,
        is_passthru: false,
    }
}

fn sat_flush(id: &AtaIdentify) -> SatTranslation {
    let op = if id.has_flush_ext {
        ata_cmd::FLUSH_CACHE_EXT
    } else if id.has_flush {
        ata_cmd::FLUSH_CACHE
    } else {
        return SatTranslation::Simulated { transferred: 0 };
    };
    let tf = AtaTaskfile::new_cmd(op, AtaProtocol::NoData);
    SatTranslation::ExecuteAta {
        tf,
        data_dir: SCSI_DIR_NONE,
        transfer_bytes: 0,
        ck_cond: false,
        is_passthru: false,
    }
}

fn sat_verify(id: &AtaIdentify, cdb: &[u8]) -> SatTranslation {
    let (lba, n_blocks) = if cdb[0] == sat_opcode::VERIFY_10 {
        if cdb.len() < 10 {
            return invalid_cdb();
        }
        (
            u64::from(u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]])),
            u32::from(u16::from_be_bytes([cdb[7], cdb[8]])),
        )
    } else {
        if cdb.len() < 16 {
            return invalid_cdb();
        }
        (
            u64::from_be_bytes([
                cdb[2], cdb[3], cdb[4], cdb[5], cdb[6], cdb[7], cdb[8], cdb[9],
            ]),
            u32::from_be_bytes([cdb[10], cdb[11], cdb[12], cdb[13]]),
        )
    };
    if n_blocks == 0 {
        return if lba < id.n_sectors {
            SatTranslation::Simulated { transferred: 0 }
        } else {
            lba_out_of_range()
        };
    }
    if lba
        .checked_add(u64::from(n_blocks))
        .is_none_or(|e| e > id.n_sectors)
    {
        return lba_out_of_range();
    }
    let use_lba48 = if !lba28_ok(lba, n_blocks) {
        if !id.has_lba48 || !lba48_ok(lba, n_blocks) {
            return lba_out_of_range();
        }
        true
    } else {
        false
    };
    if use_lba48 && n_blocks > 65535 {
        return invalid_cdb();
    }
    let mut tf = AtaTaskfile::new_cmd(
        if use_lba48 {
            ata_cmd::VERIFY_EXT
        } else {
            ata_cmd::VERIFY
        },
        AtaProtocol::NoData,
    );
    if use_lba48 {
        tf.set_lba48(lba, n_blocks as u16);
    } else {
        tf.set_lba28(lba as u32, n_blocks as u16);
    }
    SatTranslation::ExecuteAta {
        tf,
        data_dir: SCSI_DIR_NONE,
        transfer_bytes: 0,
        ck_cond: false,
        is_passthru: false,
    }
}

/// Translate SAT-2 `ATA PASS-THROUGH (12)` (`0xA1`) and `ATA PASS-THROUGH (16)` (`0x85`).
#[inline(never)]
fn sat_ata_passthru(id: &AtaIdentify, cdb: &[u8], data_dir: u8, buf_len: usize) -> SatTranslation {
    let is_16 = cdb[0] == sat_opcode::ATA_PASS_THROUGH_16;
    let min_len = if is_16 { 16 } else { 12 };
    if cdb.len() < min_len {
        return invalid_cdb();
    }

    let proto_code = (cdb[1] >> 1) & 0x0F;
    let extend = is_16 && (cdb[1] & 0x01) != 0;
    let t_length = cdb[2] & 0x03;
    let byt_blok = (cdb[2] & 0x04) != 0;
    let t_dir_in = (cdb[2] & 0x08) != 0;
    let ck_cond = (cdb[2] & 0x20) != 0;

    // Map SAT-2 protocol field (Table 105) and enforce protocol/direction consistency.
    let proto = match proto_code {
        3 => {
            if t_length != 0 {
                return invalid_cdb();
            }
            AtaProtocol::NoData
        }
        4 => {
            if t_length == 0 || !t_dir_in {
                return invalid_cdb();
            }
            AtaProtocol::PioIn
        }
        5 => {
            if t_length == 0 || t_dir_in {
                return invalid_cdb();
            }
            AtaProtocol::PioOut
        }
        6 => {
            if t_length == 0 {
                AtaProtocol::NoData
            } else if t_dir_in {
                AtaProtocol::DmaIn
            } else {
                AtaProtocol::DmaOut
            }
        }
        10 => {
            if t_length == 0 || !t_dir_in {
                return invalid_cdb();
            }
            AtaProtocol::DmaIn
        }
        11 => {
            if t_length == 0 || t_dir_in {
                return invalid_cdb();
            }
            AtaProtocol::DmaOut
        }
        _ => return invalid_cdb(),
    };

    let expected_dir = if t_length == 0 {
        SCSI_DIR_NONE
    } else if t_dir_in {
        SCSI_DIR_FROM_DEV
    } else {
        SCSI_DIR_TO_DEV
    };
    if data_dir != expected_dir {
        return invalid_cdb();
    }

    let mut tf = AtaTaskfile {
        protocol: proto as u8,
        flags: tf_flags::LBA,
        ..AtaTaskfile::default()
    };
    if is_16 {
        if extend {
            tf.hob_feature = cdb[3];
            tf.hob_nsect = cdb[5];
            tf.hob_lbal = cdb[7];
            tf.hob_lbam = cdb[9];
            tf.hob_lbah = cdb[11];
            tf.flags |= tf_flags::LBA48;
        }
        tf.feature = cdb[4];
        tf.nsect = cdb[6];
        tf.lbal = cdb[8];
        tf.lbam = cdb[10];
        tf.lbah = cdb[12];
        tf.device = cdb[13] & !dev_bits::DEV1;
        tf.command = cdb[14];
    } else {
        tf.feature = cdb[3];
        tf.nsect = cdb[4];
        tf.lbal = cdb[5];
        tf.lbam = cdb[6];
        tf.lbah = cdb[7];
        tf.device = cdb[8] & !dev_bits::DEV1;
        tf.command = cdb[9];
    }

    if expected_dir == SCSI_DIR_TO_DEV {
        tf.flags |= tf_flags::WRITE;
    }

    let block_sz = match tf.command {
        ata_cmd::READ_DMA
        | ata_cmd::READ_DMA_EXT
        | ata_cmd::WRITE_DMA
        | ata_cmd::WRITE_DMA_EXT
        | ata_cmd::WRITE_DMA_FUA_EXT
        | ata_cmd::PIO_READ
        | ata_cmd::PIO_READ_EXT
        | ata_cmd::PIO_WRITE
        | ata_cmd::PIO_WRITE_EXT => id.logical_sector_size as usize,
        _ => ATA_SECT_SIZE as usize,
    };

    let transfer_bytes = match t_length {
        0 => 0,
        1 => {
            let units = if extend {
                usize::from(u16::from_le_bytes([tf.feature, tf.hob_feature]))
            } else {
                usize::from(tf.feature)
            };
            if units == 0 {
                return invalid_cdb();
            }
            let Some(bytes) = (if byt_blok {
                units.checked_mul(block_sz)
            } else {
                Some(units)
            }) else {
                return invalid_cdb();
            };
            bytes
        }
        2 => {
            let raw_units = if extend {
                usize::from(u16::from_le_bytes([tf.nsect, tf.hob_nsect]))
            } else {
                usize::from(tf.nsect)
            };
            // LBA28 encodes 256 sectors as nsect == 0 when BYT_BLOK == 1.
            let units = if raw_units == 0 && !extend && byt_blok && buf_len >= 256 * block_sz {
                256
            } else {
                raw_units
            };
            if units == 0 {
                return invalid_cdb();
            }
            let Some(bytes) = (if byt_blok {
                units.checked_mul(block_sz)
            } else {
                Some(units)
            }) else {
                return invalid_cdb();
            };
            bytes
        }
        _ => buf_len, // T_LENGTH == 3: length in TPSIU / caller buffer length
    };

    if (t_length != 0 && transfer_bytes == 0) || transfer_bytes > buf_len {
        return invalid_cdb();
    }

    SatTranslation::ExecuteAta {
        tf,
        data_dir: expected_dir,
        transfer_bytes,
        ck_cond,
        is_passthru: true,
    }
}

/// True if `[lba, lba + n_blocks)` fits within the 48-bit LBA48 range
/// (`0 .. 2^48`; Linux `lba_48_ok`).
const fn lba48_ok(lba: u64, n_blocks: u32) -> bool {
    match lba.checked_add(n_blocks as u64) {
        Some(end) => end <= (1u64 << 48),
        None => false,
    }
}

const fn invalid_cdb() -> SatTranslation {
    SatTranslation::SenseError {
        sense_key: sense_key::ILLEGAL_REQUEST,
        asc: 0x24, // Invalid field in CDB
        ascq: 0x00,
    }
}

const fn lba_out_of_range() -> SatTranslation {
    SatTranslation::SenseError {
        sense_key: sense_key::ILLEGAL_REQUEST,
        asc: 0x21, // Logical block address out of range
        ascq: 0x00,
    }
}
