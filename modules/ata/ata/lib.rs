//! Loadable ATA/SATA midlayer and SCSI translation (`ata.ko`, Linux
//! `libata`: `drivers/ata/libata-core.c`, `libata-scsi.c`).
//!
//! Each ATA host of an HBA driver is a SCSI host of `scsi.ko`
//! (`hk_scsi_host_*`), whose disk (`/dev/sd*`) and generic (`/dev/sg*`)
//! drivers so serve ATA devices too.

#![cfg_attr(not(test), no_std)]

#[cfg(not(test))]
mod host;
pub mod identify;
pub mod sat;
#[cfg(test)]
mod tests;

use crate::sat::{ata_to_sense_error, build_ata_passthru_sense, build_sat_fixed_sense};
use hk_ata_abi::fis::{AtaProtocol, AtaTaskfile, cmd as ata_cmd, status as ata_sts, tf_flags};
use hk_ata_abi::{HkAtaCmdResult, ata_err_flags};
use hk_scsi_abi::{
    HkScsiCompletion, SCSI_DIR_FROM_DEV, SCSI_DIR_NONE, SCSI_DIR_TO_DEV, host_status, sam_status,
};

/// Convert an HBA [`HkAtaCmdResult`] into a SCSI [`HkScsiCompletion`]
/// (SAT-2/SAT-3 status & sense translation, Linux `ata_scsi_qc_complete`).
pub fn translate_ata_result(
    res: &HkAtaCmdResult,
    expected_bytes: usize,
    ck_cond: bool,
    is_passthru: bool,
    lba48: bool,
) -> HkScsiCompletion {
    if (res.err_flags & ata_err_flags::LINK_DOWN) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_NO_CONNECT,
            ..HkScsiCompletion::default()
        };
    }
    if (res.err_flags & ata_err_flags::TIMEOUT) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_TIME_OUT,
            ..HkScsiCompletion::default()
        };
    }
    if (res.err_flags & (ata_err_flags::HBUS | ata_err_flags::IF_ERR)) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_ERROR,
            ..HkScsiCompletion::default()
        };
    }

    let dev_err = (res.err_flags & ata_err_flags::DEV) != 0
        || (res.result_tf.command & (ata_sts::ERR | ata_sts::DF)) != 0;
    let transferred = res.transferred.min(expected_bytes);

    if dev_err {
        let (sense, sense_len) = if is_passthru {
            build_ata_passthru_sense(&res.result_tf, lba48, true)
        } else {
            let (sk, asc, ascq) = ata_to_sense_error(res.result_tf.command, res.result_tf.feature);
            build_sat_fixed_sense(sk, asc, ascq)
        };
        return HkScsiCompletion {
            transferred,
            sam_status: sam_status::CHECK_CONDITION,
            reset_ua: false,
            host_status: host_status::DID_OK,
            sense_len,
            sense,
        };
    }

    if is_passthru && ck_cond {
        let (sense, sense_len) = build_ata_passthru_sense(&res.result_tf, lba48, false);
        return HkScsiCompletion {
            transferred,
            sam_status: sam_status::CHECK_CONDITION,
            reset_ua: false,
            host_status: host_status::DID_OK,
            sense_len,
            sense,
        };
    }

    HkScsiCompletion {
        transferred,
        sam_status: sam_status::GOOD,
        reset_ua: false,
        host_status: host_status::DID_OK,
        sense_len: 0,
        sense: [0; hk_scsi_abi::SCSI_SENSE_BUFFERSIZE],
    }
}

/// Convert an HBA [`HkAtaCmdResult`] into a SCSI [`HkScsiCompletion`] for an
/// ATAPI `PACKET` command, decoding the ATAPI sense key from the upper nibble
/// of the ATA error register (`result_tf.feature >> 4`).
pub fn translate_atapi_result(res: &HkAtaCmdResult, expected_bytes: usize) -> HkScsiCompletion {
    if (res.err_flags & ata_err_flags::LINK_DOWN) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_NO_CONNECT,
            ..HkScsiCompletion::default()
        };
    }
    if (res.err_flags & ata_err_flags::TIMEOUT) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_TIME_OUT,
            ..HkScsiCompletion::default()
        };
    }
    if (res.err_flags & (ata_err_flags::HBUS | ata_err_flags::IF_ERR)) != 0 {
        return HkScsiCompletion {
            host_status: host_status::DID_ERROR,
            ..HkScsiCompletion::default()
        };
    }

    let dev_err = (res.err_flags & ata_err_flags::DEV) != 0
        || (res.result_tf.command & (ata_sts::ERR | ata_sts::DF)) != 0;
    let transferred = res.transferred.min(expected_bytes);

    if dev_err {
        let sk_raw = (res.result_tf.feature >> 4) & 0x0F;
        let sk = if sk_raw != 0 {
            sk_raw
        } else {
            hk_scsi_abi::sense_key::ABORTED_COMMAND
        };
        let (sense, sense_len) = build_sat_fixed_sense(sk, 0x00, 0x00);
        return HkScsiCompletion {
            transferred,
            sam_status: sam_status::CHECK_CONDITION,
            reset_ua: false,
            host_status: host_status::DID_OK,
            sense_len,
            sense,
        };
    }

    HkScsiCompletion {
        transferred,
        sam_status: sam_status::GOOD,
        reset_ua: false,
        host_status: host_status::DID_OK,
        sense_len: 0,
        sense: [0; hk_scsi_abi::SCSI_SENSE_BUFFERSIZE],
    }
}

/// Build an `ATA_CMD_PACKET` (0xA0) taskfile for an ATAPI SCSI command.
///
/// Matches Linux `ata_scsi_pass_thru` / `atapi_xlat`: caps byte-count limit
/// at 63 KiB, rounds odd byte lengths up to even (AHCI Data FIS 4-byte
/// alignment), and only sets `ATAPI_DMADIR` (bit 2) when IDENTIFY PACKET
/// DEVICE word 62 bit 15 (`atapi_dmadir`) is set.
pub fn build_atapi_packet_tf(direction: u8, byte_len: usize, atapi_dmadir: bool) -> AtaTaskfile {
    let proto = match direction {
        SCSI_DIR_FROM_DEV if byte_len > 0 => AtaProtocol::AtapiDmaIn,
        SCSI_DIR_TO_DEV if byte_len > 0 => AtaProtocol::AtapiDmaOut,
        _ => AtaProtocol::AtapiNoData,
    };
    let mut tf = AtaTaskfile::new_cmd(ata_cmd::PACKET, proto);
    if direction == SCSI_DIR_TO_DEV {
        tf.flags |= tf_flags::WRITE;
    }
    if byte_len > 0 && direction != SCSI_DIR_NONE {
        // ATAPI_PKT_DMA (bit 0) | optional ATAPI_DMADIR (bit 2, 1 = to host)
        tf.feature = 0x01
            | if atapi_dmadir && direction == SCSI_DIR_FROM_DEV {
                0x04
            } else {
                0
            };
        let bcl = ((byte_len.min(63 * 1024) + 1) & !1) as u16;
        tf.lbam = (bcl & 0xFF) as u8;
        tf.lbah = (bcl >> 8) as u8;
    }
    tf
}

#[cfg(not(test))]
mod ko {
    use hk_mod::err::ModResult;

    struct AtaMod;

    impl Drop for AtaMod {
        fn drop(&mut self) {
            hk_mod::printkln!("ata: unloaded");
        }
    }

    fn ata_init() -> ModResult<AtaMod> {
        hk_mod::printkln!("ata: ATA/SATA midlayer & SAT translator initialized");
        Ok(AtaMod)
    }

    hk_mod::define_module! {
        name: "ata",
        license: "MIT",
        description: "ATA/SATA midlayer and SCSI-to-ATA Translation (SAT) layer",
        state: AtaMod,
        init: ata_init,
    }
}

#[cfg(test)]
mod result_tests {
    use super::*;
    use hk_ata_abi::fis::{error as ata_err, status as ata_sts};
    use hk_scsi_abi::{parse_sense_hdr, sense_key};

    #[test]
    fn ata_result_translation() {
        let mut ok = HkAtaCmdResult::default();
        ok.result_tf.command = ata_sts::DRDY | ata_sts::DSC;
        ok.transferred = 512;
        let c = translate_ata_result(&ok, 512, false, false, false);
        assert!(c.is_good());
        assert_eq!(c.transferred, 512);

        // CK_COND on passthrough -> CHECK_CONDITION + descriptor sense 0x72 / 0x09
        let c = translate_ata_result(&ok, 512, true, true, false);
        assert_eq!(c.sam_status, sam_status::CHECK_CONDITION);
        assert_eq!(c.sense[0], 0x72);
        assert_eq!(c.sense[8], 0x09);
        assert_eq!(
            parse_sense_hdr(&c.sense, c.sense_len as usize),
            (sense_key::RECOVERED_ERROR, 0x00, 0x1D)
        );

        // Device error (UNC) -> MEDIUM_ERROR
        let mut derr = HkAtaCmdResult::default();
        derr.err_flags = ata_err_flags::DEV;
        derr.result_tf.command = ata_sts::DRDY | ata_sts::ERR;
        derr.result_tf.feature = ata_err::UNC;
        let c = translate_ata_result(&derr, 512, false, false, false);
        assert_eq!(c.sam_status, sam_status::CHECK_CONDITION);
        assert_eq!(
            parse_sense_hdr(&c.sense, c.sense_len as usize),
            (sense_key::MEDIUM_ERROR, 0x11, 0x04)
        );

        // Timeout -> DID_TIME_OUT
        let mut tmo = HkAtaCmdResult::default();
        tmo.err_flags = ata_err_flags::TIMEOUT;
        let c = translate_ata_result(&tmo, 512, false, false, false);
        assert_eq!(c.host_status, host_status::DID_TIME_OUT);

        // Zero-byte command (e.g. FLUSH CACHE) must report 0 transferred bytes
        let c = translate_ata_result(&ok, 0, false, false, false);
        assert!(c.is_good());
        assert_eq!(c.transferred, 0);

        // ATAPI packet taskfile (DMADIR gating & odd byte-count rounding) & sense decoding
        let tf = build_atapi_packet_tf(SCSI_DIR_FROM_DEV, 2048, true);
        assert_eq!(tf.command, ata_cmd::PACKET);
        assert_eq!(tf.feature, 0x05);
        assert_eq!(u16::from_le_bytes([tf.lbam, tf.lbah]), 2048);

        let tf_nodir = build_atapi_packet_tf(SCSI_DIR_FROM_DEV, 13, false);
        assert_eq!(tf_nodir.feature, 0x01); // DMADIR clear when word 62 bit 15 is 0
        assert_eq!(u16::from_le_bytes([tf_nodir.lbam, tf_nodir.lbah]), 14); // rounded to even

        let mut atapi_err = HkAtaCmdResult::default();
        atapi_err.err_flags = ata_err_flags::DEV;
        atapi_err.result_tf.command = ata_sts::DRDY | ata_sts::ERR;
        atapi_err.result_tf.feature = sense_key::UNIT_ATTENTION << 4;
        let c = translate_atapi_result(&atapi_err, 2048);
        assert_eq!(c.sam_status, sam_status::CHECK_CONDITION);
        assert_eq!(
            parse_sense_hdr(&c.sense, c.sense_len as usize),
            (sense_key::UNIT_ATTENTION, 0x00, 0x00)
        );
    }
}
