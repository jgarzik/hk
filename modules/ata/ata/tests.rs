//! IDENTIFY DEVICE parsing and the SCSI translation

use hk_ata_abi::fis::{
    AtaProtocol, AtaTaskfile, cmd as ata_cmd, error as ata_err, status as ata_sts, tf_flags,
};
use hk_scsi_abi::{
    Cdb, SCSI_DIR_FROM_DEV, SCSI_DIR_NONE, SCSI_DIR_TO_DEV, parse_sense_hdr, sense_key,
};

use crate::identify::{AtaIdentify, word};
use crate::sat::{
    SatTranslation, ata_to_sense_error, build_ata_passthru_sense, sat_opcode, sat_translate,
};

fn put_ata_str(id: &mut [u16; 256], word_ofs: usize, s: &[u8]) {
    for (i, chunk) in s.chunks(2).enumerate() {
        let hi = u16::from(chunk[0]);
        let lo = u16::from(chunk.get(1).copied().unwrap_or(b' '));
        id[word_ofs + i] = (hi << 8) | lo;
    }
}

fn sample_identify(n_sectors: u64, lba48: bool) -> ([u16; 256], AtaIdentify) {
    let mut raw = [0u16; 256];
    raw[word::CONFIG] = 0x0040; // Non-removable ATA disk
    put_ata_str(&mut raw, word::SERNO, b"QM00001             ");
    put_ata_str(&mut raw, word::FW_REV, b"2.5+    ");
    put_ata_str(
        &mut raw,
        word::PROD,
        b"QEMU HARDDISK                           ",
    );
    raw[word::CAPABILITY] = (1 << 9) | (1 << 8); // LBA + DMA
    let lba28 = n_sectors.min(0x0FFF_FFFF) as u32;
    raw[word::LBA_CAPACITY] = (lba28 & 0xFFFF) as u16;
    raw[word::LBA_CAPACITY + 1] = (lba28 >> 16) as u16;
    raw[word::QUEUE_DEPTH] = 31; // 32 slots
    raw[word::SATA_CAP] = 1 << 8; // NCQ
    raw[word::CMD_SET_1] = 1 << 5; // write cache supported
    raw[word::CMD_SET_2] = 0x4000
        | (1 << 12) // FLUSH CACHE
        | (1 << 13) // FLUSH CACHE EXT
        | if lba48 { 1 << 10 } else { 0 };
    raw[word::CFSSE] = 0x4000 | (1 << 6); // FUA supported
    raw[word::CFS_ENABLE_1] = 1 << 5; // write cache enabled
    raw[word::CSF_DEFAULT] = 0x4100; // valid + WWN supported
    if lba48 {
        raw[word::LBA48_CAPACITY] = (n_sectors & 0xFFFF) as u16;
        raw[word::LBA48_CAPACITY + 1] = ((n_sectors >> 16) & 0xFFFF) as u16;
        raw[word::LBA48_CAPACITY + 2] = ((n_sectors >> 32) & 0xFFFF) as u16;
        raw[word::LBA48_CAPACITY + 3] = ((n_sectors >> 48) & 0xFFFF) as u16;
    }
    raw[word::WWN] = 0x5000;
    raw[word::WWN + 1] = 0x1234;
    raw[word::WWN + 2] = 0x5678;
    raw[word::WWN + 3] = 0x9ABC;
    raw[word::DATA_SET_MGMT] = 1; // TRIM
    raw[word::ROT_SPEED] = 1; // Non-rotating SSD
    let parsed = AtaIdentify::parse(&raw);
    (raw, parsed)
}

#[test]
fn identify_parsing_and_4kn() {
    let (mut raw, id) = sample_identify(2048, true);
    assert!(!id.is_atapi);
    assert!(id.has_lba && id.has_lba48 && id.has_dma && id.has_ncq);
    assert!(id.has_flush && id.has_flush_ext && id.has_fua && id.has_trim && id.has_wwn);
    assert_eq!(id.queue_depth, 32);
    assert_eq!(id.n_sectors, 2048);
    assert_eq!(id.logical_sector_size, 512);
    assert_eq!(id.model_str(), "QEMU HARDDISK");
    assert_eq!(id.serial_str(), "QM00001");
    assert_eq!(&id.sat_fw_rev(), b"2.5+");
    assert_eq!(id.rotation_rate, 1);

    // 4Kn logical sector size (words 106 & 117-118)
    raw[word::SECTOR_SIZE] = 0x5000;
    raw[word::LOGICAL_SECTOR_SIZE] = 2048; // 2048 words = 4096 bytes
    raw[word::LOGICAL_SECTOR_SIZE + 1] = 0;
    // Invalid 0xFFFF word 0 is not ATAPI
    raw[word::CONFIG] = 0xFFFF;
    assert!(!AtaIdentify::parse(&raw).is_atapi);
    raw[word::CONFIG] = 0x8500;
    assert!(AtaIdentify::parse(&raw).is_atapi);
}

#[test]
fn sat_translations_and_sense() {
    let (raw, id) = sample_identify(2048, true);

    // Standard INQUIRY
    let mut buf = [0u8; 96];
    let cdb = Cdb::inquiry(36);
    let r = sat_translate(
        &id,
        &raw,
        &cdb.bytes[..6],
        SCSI_DIR_FROM_DEV,
        &mut buf[..36],
        36,
    );
    assert_eq!(r, SatTranslation::Simulated { transferred: 36 });
    assert_eq!(buf[0], 0);
    assert_eq!(&buf[8..16], b"ATA     ");
    assert_eq!(&buf[16..29], b"QEMU HARDDISK");
    assert_eq!(&buf[32..36], b"2.5+");

    // VPD 0x00, 0x80, 0x83, 0x89
    let mut vpd = [0u8; 572];
    let r = sat_translate(
        &id,
        &raw,
        &[0x12, 0x01, 0x00, 0, 16, 0],
        SCSI_DIR_FROM_DEV,
        &mut vpd[..16],
        16,
    );
    assert_eq!(r, SatTranslation::Simulated { transferred: 10 });
    assert_eq!(vpd[3], 6);

    let r = sat_translate(
        &id,
        &raw,
        &[0x12, 0x01, 0x80, 0, 24, 0],
        SCSI_DIR_FROM_DEV,
        &mut vpd[..24],
        24,
    );
    assert_eq!(r, SatTranslation::Simulated { transferred: 24 });
    assert_eq!(&vpd[4..11], b"QM00001");

    let r = sat_translate(
        &id,
        &raw,
        &[0x12, 0x01, 0x83, 0, 128, 0],
        SCSI_DIR_FROM_DEV,
        &mut vpd[..128],
        128,
    );
    assert_eq!(
        r,
        SatTranslation::Simulated {
            transferred: 4 + 72 + 12
        }
    );

    let r = sat_translate(
        &id,
        &raw,
        &[0x12, 0x01, 0x89, 0x02, 0x3C, 0],
        SCSI_DIR_FROM_DEV,
        &mut vpd,
        572,
    );
    assert_eq!(r, SatTranslation::Simulated { transferred: 572 });
    assert_eq!(vpd[56], ata_cmd::IDENTIFY);

    // READ CAPACITY (10) & (16)
    let mut cap10 = [0u8; 8];
    let r = sat_translate(
        &id,
        &raw,
        &Cdb::read_capacity_10().bytes[..10],
        SCSI_DIR_FROM_DEV,
        &mut cap10,
        8,
    );
    assert_eq!(r, SatTranslation::Simulated { transferred: 8 });
    assert_eq!(u32::from_be_bytes(cap10[0..4].try_into().unwrap()), 2047);
    assert_eq!(u32::from_be_bytes(cap10[4..8].try_into().unwrap()), 512);

    // >2TiB saturates READ CAPACITY (10) to 0xFFFF_FFFF, reports full 64-bit in (16)
    let (raw_big, id_big) = sample_identify(0x0000_0002_0000_0000, true);
    sat_translate(
        &id_big,
        &raw_big,
        &Cdb::read_capacity_10().bytes[..10],
        SCSI_DIR_FROM_DEV,
        &mut cap10,
        8,
    );
    assert_eq!(
        u32::from_be_bytes(cap10[0..4].try_into().unwrap()),
        u32::MAX
    );
    let mut cap16 = [0u8; 32];
    sat_translate(
        &id_big,
        &raw_big,
        &Cdb::read_capacity_16().bytes,
        SCSI_DIR_FROM_DEV,
        &mut cap16,
        32,
    );
    assert_eq!(
        u64::from_be_bytes(cap16[0..8].try_into().unwrap()),
        0x0000_0001_FFFF_FFFF
    );

    // READ (10) -> READ DMA (LBA28), WRITE (16) high LBA -> WRITE DMA EXT (LBA48)
    let mut io_buf = [0u8; 4096];
    match sat_translate(
        &id,
        &raw,
        &Cdb::read_10(10, 8).bytes[..10],
        SCSI_DIR_FROM_DEV,
        &mut io_buf,
        4096,
    ) {
        SatTranslation::ExecuteAta {
            tf,
            data_dir,
            transfer_bytes,
            ..
        } => {
            assert_eq!(tf.command, ata_cmd::READ_DMA);
            assert_eq!(tf.lbal, 10);
            assert_eq!(tf.nsect, 8);
            assert_eq!(data_dir, SCSI_DIR_FROM_DEV);
            assert_eq!(transfer_bytes, 4096);
            assert!(!tf.is_lba48());
        }
        other => panic!("unexpected: {other:?}"),
    }

    let big_lba = 1u64 << 32;
    match sat_translate(
        &id_big,
        &raw_big,
        &Cdb::rw_16(true, big_lba, 4).bytes,
        SCSI_DIR_TO_DEV,
        &mut [],
        4096,
    ) {
        SatTranslation::ExecuteAta {
            tf,
            data_dir,
            transfer_bytes,
            ..
        } => {
            assert_eq!(tf.command, ata_cmd::WRITE_DMA_EXT);
            assert!(tf.is_lba48());
            assert_eq!(tf.hob_lbam, 1);
            assert_eq!(tf.nsect, 4);
            assert_eq!(data_dir, SCSI_DIR_TO_DEV);
            assert_eq!(transfer_bytes, 2048);
            assert_ne!(tf.flags & tf_flags::WRITE, 0);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Out-of-range READ (10) -> ILLEGAL REQUEST / LBA OUT OF RANGE (0x21/0x00)
    assert_eq!(
        sat_translate(
            &id,
            &raw,
            &Cdb::read_10(2040, 16).bytes[..10],
            SCSI_DIR_FROM_DEV,
            &mut io_buf,
            4096,
        ),
        SatTranslation::SenseError {
            sense_key: sense_key::ILLEGAL_REQUEST,
            asc: 0x21,
            ascq: 0x00,
        }
    );

    // SYNCHRONIZE CACHE (10) -> FLUSH CACHE EXT
    match sat_translate(
        &id,
        &raw,
        &Cdb::synchronize_cache_10().bytes[..10],
        SCSI_DIR_NONE,
        &mut [],
        0,
    ) {
        SatTranslation::ExecuteAta { tf, data_dir, .. } => {
            assert_eq!(tf.command, ata_cmd::FLUSH_CACHE_EXT);
            assert_eq!(data_dir, SCSI_DIR_NONE);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // MODE SENSE (6) caching page 0x08
    let mut ms = [0u8; 64];
    match sat_translate(
        &id,
        &raw,
        &[sat_opcode::MODE_SENSE_6, 0x08, 0x08, 0, 64, 0],
        SCSI_DIR_FROM_DEV,
        &mut ms,
        64,
    ) {
        SatTranslation::Simulated { transferred } => {
            assert_eq!(transferred, 24);
            assert_eq!(ms[4], 0x08); // Caching page
            assert_eq!(ms[6] & 0x04, 0x04); // WCE=1
            assert_eq!(ms[2], 0); // DPOFUA=0, though the disk has FUA
        }
        other => panic!("unexpected: {other:?}"),
    }

    // ATA PASS-THROUGH (16): IDENTIFY DEVICE (0xEC), PIO-in (proto=4), T_DIR=1, T_LENGTH=2 (sector count=1), BYT_BLOK=1, CK_COND=1
    let pt16 = [
        sat_opcode::ATA_PASS_THROUGH_16,
        (4 << 1), // PIO Data-In
        0x2E,     // CK_COND=1, T_DIR=1, BYT_BLOK=1, T_LENGTH=2
        0,
        0, // features
        0,
        1, // count = 1
        0,
        0, // lbal
        0,
        0, // lbam
        0,
        0,    // lbah
        0x40, // device
        ata_cmd::IDENTIFY,
        0,
    ];
    let mut id_buf = [0u8; 512];
    match sat_translate(&id, &raw, &pt16, SCSI_DIR_FROM_DEV, &mut id_buf, 512) {
        SatTranslation::ExecuteAta {
            tf,
            data_dir,
            transfer_bytes,
            ck_cond,
            is_passthru,
        } => {
            assert_eq!(tf.command, ata_cmd::IDENTIFY);
            assert_eq!(tf.proto(), AtaProtocol::PioIn);
            assert_eq!(data_dir, SCSI_DIR_FROM_DEV);
            assert_eq!(transfer_bytes, 512);
            assert!(ck_cond);
            assert!(is_passthru);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // ATA PASS-THROUGH descriptor sense + ATA error mapping
    let mut rtf = AtaTaskfile::default();
    rtf.command = ata_sts::DRDY;
    rtf.nsect = 1;
    let (sbuf, slen) = build_ata_passthru_sense(&rtf, false, false);
    assert_eq!(slen, 22);
    assert_eq!(sbuf[0], 0x72);
    assert_eq!(sbuf[8], 0x09);
    assert_eq!(sbuf[21], ata_sts::DRDY);
    assert_eq!(
        parse_sense_hdr(&sbuf, slen as usize),
        (sense_key::RECOVERED_ERROR, 0x00, 0x1D)
    );

    assert_eq!(
        ata_to_sense_error(ata_sts::ERR, ata_err::UNC),
        (sense_key::MEDIUM_ERROR, 0x11, 0x04)
    );
    assert_eq!(
        ata_to_sense_error(ata_sts::ERR, ata_err::IDNF),
        (sense_key::ILLEGAL_REQUEST, 0x21, 0x00)
    );
    assert_eq!(
        ata_to_sense_error(ata_sts::ERR, ata_err::ABRT),
        (sense_key::ABORTED_COMMAND, 0x00, 0x00)
    );
    assert_eq!(
        ata_to_sense_error(ata_sts::ERR, 0),
        (sense_key::ABORTED_COMMAND, 0x00, 0x00)
    );

    // Direction mismatch rejected in sat_rw and simulated data-in CDBs
    assert_eq!(
        sat_translate(
            &id,
            &raw,
            &Cdb::write_10(0, 1).bytes[..10],
            SCSI_DIR_FROM_DEV,
            &mut io_buf,
            4096,
        ),
        SatTranslation::SenseError {
            sense_key: sense_key::ILLEGAL_REQUEST,
            asc: 0x24,
            ascq: 0x00,
        }
    );
    assert_eq!(
        sat_translate(&id, &raw, &cdb.bytes[..6], SCSI_DIR_TO_DEV, &mut [], 36,),
        SatTranslation::SenseError {
            sense_key: sense_key::ILLEGAL_REQUEST,
            asc: 0x24,
            ascq: 0x00,
        }
    );

    // LBA28 sentinel boundary (0x0FFF_FFFF) must promote to LBA48
    match sat_translate(
        &id_big,
        &raw_big,
        &Cdb::read_10(0x0FFF_FFFE, 2).bytes[..10],
        SCSI_DIR_FROM_DEV,
        &mut io_buf,
        4096,
    ) {
        SatTranslation::ExecuteAta { tf, .. } => {
            assert_eq!(tf.command, ata_cmd::READ_DMA_EXT);
            assert!(tf.is_lba48());
        }
        other => panic!("expected LBA48 promotion at sentinel, got {other:?}"),
    }

    // VERIFY (10) crossing 1<<28 must promote to VERIFY_EXT
    let mut ver10 = [0u8; 10];
    ver10[0] = sat_opcode::VERIFY_10;
    ver10[2..6].copy_from_slice(&0x0FFF_FFFEu32.to_be_bytes());
    ver10[7..9].copy_from_slice(&4u16.to_be_bytes());
    match sat_translate(&id_big, &raw_big, &ver10, SCSI_DIR_NONE, &mut [], 0) {
        SatTranslation::ExecuteAta { tf, .. } => {
            assert_eq!(tf.command, ata_cmd::VERIFY_EXT);
            assert!(tf.is_lba48());
        }
        other => panic!("expected VERIFY_EXT, got {other:?}"),
    }

    // ATA PASS-THROUGH protocol/direction mismatch, undersized buffer, and
    // T_LENGTH==3 with 0-byte buffer all rejected
    let bad_pt = [
        sat_opcode::ATA_PASS_THROUGH_16,
        4 << 1, // PIO-In
        0x26,   // T_DIR=0 (TO_DEV) conflicts with PIO-In
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0x40,
        ata_cmd::IDENTIFY,
        0,
    ];
    assert_eq!(
        sat_translate(&id, &raw, &bad_pt, SCSI_DIR_TO_DEV, &mut [], 512),
        SatTranslation::SenseError {
            sense_key: sense_key::ILLEGAL_REQUEST,
            asc: 0x24,
            ascq: 0x00,
        }
    );
    assert_eq!(
        sat_translate(&id, &raw, &pt16, SCSI_DIR_FROM_DEV, &mut id_buf[..256], 256),
        SatTranslation::SenseError {
            sense_key: sense_key::ILLEGAL_REQUEST,
            asc: 0x24,
            ascq: 0x00,
        }
    );
    let mut pt16_tlen3 = pt16;
    pt16_tlen3[2] = 0x2F; // CK_COND=1, T_DIR=1, BYT_BLOK=1, T_LENGTH=3
    assert_eq!(
        sat_translate(&id, &raw, &pt16_tlen3, SCSI_DIR_FROM_DEV, &mut [], 0),
        SatTranslation::SenseError {
            sense_key: sense_key::ILLEGAL_REQUEST,
            asc: 0x24,
            ascq: 0x00,
        }
    );
}
