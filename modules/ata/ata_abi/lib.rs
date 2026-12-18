//! Shared ATA/SATA FIS, AHCI register/DMA layouts, IDENTIFY parser, SAT-2/3
//! translation helpers, and `#[repr(C)]` `libata.ko` <-> `libahci.ko` <-> `ahci.ko`
//! C-ABI declarations.
//!
//! Pure library crate (not a `.ko` itself). Every `.ko` importing `hk_ata_*` or
//! `hk_ahci_*` resolves them via `__ksymtab` with build-time DWARF CRCs
//! (`tools/genmodcrc.py`) and standard `depmod(8)` module dependencies.

#![cfg_attr(not(test), no_std)]

pub mod ahci;
pub mod fis;
pub mod identify;
pub mod sat;

use core::ffi::c_void;

use hk_mod::drv_abi::HkDevice;

pub use fis::{AtaDevClass, AtaProtocol, AtaTaskfile, PioSetup, RegD2H, RegH2D, SetDevBits};

// ============================================================================
// Inter-module `#[repr(C)]` C-ABI (`libata.ko` <-> `libahci.ko` <-> `ahci.ko`)
// ============================================================================

/// Opaque ATA host handle owned by `libata.ko`.
#[repr(C)]
pub struct HkAtaHost {
    _opaque: [u8; 0],
}

/// Opaque AHCI controller handle owned by `libahci.ko`.
#[repr(C)]
pub struct HkAhciCtrl {
    _opaque: [u8; 0],
}

/// Error flags returned in `HkAtaCmdResult::err_flags`.
pub mod ata_err_flags {
    pub const OK: u32 = 0;
    pub const DEV: u32 = 1 << 0;
    pub const TIMEOUT: u32 = 1 << 1;
    pub const HBUS: u32 = 1 << 2;
    pub const IF_ERR: u32 = 1 << 3;
    pub const LINK_DOWN: u32 = 1 << 4;
}

/// Command request passed from `libata.ko` to an HBA driver (`libahci.ko`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkAtaCmd {
    pub tf: AtaTaskfile,
    pub atapi_cdb: [u8; 16],
    pub data: *mut u8,
    pub data_len: usize,
    pub timeout_ms: u32,
    pub _pad: u32,
}

impl Default for HkAtaCmd {
    fn default() -> Self {
        Self {
            tf: AtaTaskfile::default(),
            atapi_cdb: [0; 16],
            data: core::ptr::null_mut(),
            data_len: 0,
            timeout_ms: 5000,
            _pad: 0,
        }
    }
}

/// Command completion returned by an HBA driver (`libahci.ko`) to `libata.ko`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HkAtaCmdResult {
    pub result_tf: AtaTaskfile,
    pub transferred: usize,
    pub err_flags: u32,
    pub _pad: u32,
}

/// Port link status returned by `HkAtaHostOps::port_probe`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HkAtaPortProbe {
    pub link_online: bool,
    pub dev_class: u8,
    pub sata_spd: u8,
    pub _pad: u8,
    pub signature: u32,
}

/// `libata.ko` <-> HBA (`libahci.ko`) operations table.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkAtaHostOps {
    pub ctx: *mut c_void,
    /// Perform COMRESET / hardreset on `port` and return link status + device signature.
    pub port_reset:
        unsafe extern "C" fn(ctx: *mut c_void, port: u8, out: *mut HkAtaPortProbe) -> i32,
    /// Execute one synchronous ATA/ATAPI command on `port`.
    pub exec_cmd: unsafe extern "C" fn(
        ctx: *mut c_void,
        port: u8,
        cmd: *const HkAtaCmd,
        res_out: *mut HkAtaCmdResult,
    ) -> i32,
    /// Optional teardown hook invoked when `HkAtaHost` releases `ctx`.
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub port_mask: u32,
    pub n_ports: u8,
    pub _pad0: [u8; 3],
    pub can_queue: i32,
    pub sg_tablesize: u16,
    pub _pad1: u16,
}

// ============================================================================
// Symbols exported by `libata.ko` (`__ksymtab`)
// ============================================================================

unsafe extern "C" {
    pub fn hk_ata_host_register(
        name: *const u8,
        name_len: usize,
        parent: *const HkDevice,
        ops: *const HkAtaHostOps,
        err_out: *mut i32,
    ) -> *mut HkAtaHost;

    pub fn hk_ata_host_unregister(host: *mut HkAtaHost);
}

// ============================================================================
// Symbols exported by `libahci.ko` (`__ksymtab`)
// ============================================================================

unsafe extern "C" {
    /// Map ABAR MMIO, perform BOHC handoff, HBA reset, and per-port DMA setup.
    /// Does NOT enable interrupts or register with `libata` yet — caller installs
    /// its IRQ handler using [`hk_ahci_handle_irq`] and then calls [`hk_ahci_start_host`].
    pub fn hk_ahci_init_controller(
        parent: *const HkDevice,
        mmio_phys: u64,
        mmio_len: usize,
        hflags: u32,
        name: *const u8,
        name_len: usize,
        err_out: *mut i32,
    ) -> *mut HkAhciCtrl;

    /// Query the controller's saved/effective implemented port bitmap (`PI`).
    pub fn hk_ahci_port_map(ctrl: *const HkAhciCtrl) -> u32;

    /// Query the controller's cached `HOST_CAP` register.
    pub fn hk_ahci_cap(ctrl: *const HkAhciCtrl) -> u32;

    /// Interrupt handler invoked by `ahci.ko`'s PCI IRQ trampoline.
    /// Returns `true` if this controller had pending interrupt bits (`IRQ_HANDLED`).
    pub fn hk_ahci_handle_irq(ctrl: *const HkAhciCtrl) -> bool;

    /// Enable HBA & port interrupts and register the host with `libata.ko`
    /// (probing ports and scanning SCSI disks).
    pub fn hk_ahci_start_host(ctrl: *mut HkAhciCtrl) -> i32;

    /// Unregister from `libata.ko`, mask all HBA/port IRQs, and halt all port
    /// DMA & FIS-RX engines. Call BEFORE freeing the PCI IRQ registration.
    pub fn hk_ahci_quiesce_controller(ctrl: *mut HkAhciCtrl);

    /// Release the controller handle, freeing all coherent DMA memory and unmapping
    /// BAR5 MMIO. Call AFTER freeing the PCI IRQ registration.
    pub fn hk_ahci_free_controller(ctrl: *mut HkAhciCtrl);
}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, size_of};
    use hk_scsi_abi::{
        Cdb, SCSI_DIR_FROM_DEV, SCSI_DIR_NONE, SCSI_DIR_TO_DEV, parse_sense_hdr, sense_key,
    };

    use crate::ahci::{
        AHCI_CMD_HDR_SZ, AHCI_CMD_TBL_HDR_SZ, AHCI_PRDT_ENTRY_SZ, AHCI_RX_FIS_SZ, AhciCmdHdr,
        AhciCmdTblHdr, AhciPrdtEntry, AhciRxFis, cap, cmd_hdr_opts, effective_port_map,
        max_port_slots, validate_bar_size,
    };
    use crate::fis::{
        AtaDevClass, AtaProtocol, AtaTaskfile, PioSetup, RegD2H, RegH2D, SetDevBits,
        cmd as ata_cmd, error as ata_err, fis_type, sig, status as ata_sts, tf_flags,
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
    fn struct_sizes_and_alignment() {
        assert_eq!(size_of::<RegH2D>(), RegH2D::SIZE);
        assert_eq!(size_of::<RegD2H>(), RegD2H::SIZE);
        assert_eq!(size_of::<PioSetup>(), PioSetup::SIZE);
        assert_eq!(size_of::<SetDevBits>(), SetDevBits::SIZE);
        assert_eq!(size_of::<AhciCmdHdr>(), AHCI_CMD_HDR_SZ);
        assert_eq!(size_of::<AhciPrdtEntry>(), AHCI_PRDT_ENTRY_SZ);
        assert_eq!(size_of::<AhciCmdTblHdr>(), AHCI_CMD_TBL_HDR_SZ);
        assert_eq!(align_of::<AhciCmdTblHdr>(), 128);
        assert_eq!(size_of::<AhciRxFis>(), AHCI_RX_FIS_SZ);
        assert_eq!(align_of::<AhciRxFis>(), 256);
        assert_eq!(size_of::<AtaTaskfile>(), 20);
    }

    #[test]
    fn fis_roundtrip_and_signatures() {
        let mut tf = AtaTaskfile::new_cmd(ata_cmd::READ_DMA_EXT, AtaProtocol::DmaIn);
        tf.set_lba48(0x0000_1234_5678_9ABC, 0x0102);
        tf.feature = 0x11;
        tf.hob_feature = 0x22;
        tf.ctl = 0x08;
        let fis = tf.to_h2d_fis(3, true);
        let bytes = fis.to_bytes();
        assert_eq!(bytes[0], fis_type::REG_H2D);
        assert_eq!(bytes[1], 0x83);
        assert_eq!(bytes[2], ata_cmd::READ_DMA_EXT);
        assert_eq!(bytes[3], 0x11);
        assert_eq!(bytes[4], 0xBC);
        assert_eq!(bytes[5], 0x9A);
        assert_eq!(bytes[6], 0x78);
        assert_eq!(bytes[8], 0x56);
        assert_eq!(bytes[9], 0x34);
        assert_eq!(bytes[10], 0x12);
        assert_eq!(bytes[11], 0x22);
        assert_eq!(bytes[12], 0x02);
        assert_eq!(bytes[13], 0x01);
        assert_eq!(bytes[15], 0x08);

        let d2h_bytes = [
            fis_type::REG_D2H,
            0x40,
            ata_sts::DRDY | ata_sts::DSC,
            0x00,
            0x12,
            0x34,
            0x56,
            0x40,
            0x78,
            0x9A,
            0xBC,
            0,
            0x04,
            0x00,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let d2h = RegD2H::from_bytes(&d2h_bytes);
        let rtf = AtaTaskfile::from_d2h_fis(&d2h);
        assert_eq!(rtf.command, ata_sts::DRDY | ata_sts::DSC);
        assert_eq!((rtf.lbal, rtf.lbam, rtf.lbah), (0x12, 0x34, 0x56));
        assert_eq!(
            (rtf.hob_lbal, rtf.hob_lbam, rtf.hob_lbah),
            (0x78, 0x9A, 0xBC)
        );

        let pio_bytes = [
            fis_type::PIO_SETUP,
            0x60,
            ata_sts::DRQ,
            0x00,
            1,
            2,
            3,
            0x40,
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            ata_sts::DRDY,
            0x00,
            0x02,
            0,
            0,
        ];
        let pio = PioSetup::from_bytes(&pio_bytes);
        assert_eq!(pio.transfer_count(), 512);
        assert_eq!(AtaTaskfile::from_pio_setup_fis(&pio).command, ata_sts::DRDY);

        let sdb = SetDevBits::from_bytes(&[fis_type::DEV_BITS, 0x40, 0x50, 0, 0x05, 0, 0, 0]);
        assert_eq!(sdb.sactive(), 5);

        assert_eq!(AtaDevClass::from_signature(sig::ATA), AtaDevClass::Ata);
        assert_eq!(AtaDevClass::from_signature(sig::ATAPI), AtaDevClass::Atapi);
        assert_eq!(AtaDevClass::from_signature(sig::SEMB), AtaDevClass::Semb);
        assert_eq!(AtaDevClass::from_signature(sig::PM), AtaDevClass::Pm);
        assert_eq!(AtaDevClass::from_signature(0xFFFF_FFFF), AtaDevClass::None);
    }

    #[test]
    fn ahci_layouts_and_helpers() {
        let cap_val = 5 | (31 << 8) | cap::S64A; // 6 ports, 32 slots
        assert_eq!(cap::nr_ports(cap_val), 6);
        assert_eq!(cap::nr_cmd_slots(cap_val), 32);
        assert!(validate_bar_size(0x1000, cap_val, 0x3F));
        assert!(!validate_bar_size(0x300, cap_val, 0x3F));
        assert_eq!(effective_port_map(cap_val, 0x3F), 0x3F);
        assert_eq!(effective_port_map(cap_val, 0), 0x3F);
        assert_eq!(effective_port_map(cap_val, 0xFF), 0x3F);

        // Sparse PI on Intel PCH (e.g. 4 ports at indices 0, 1, 4, 5 -> CAP.NP=3, PI=0x33)
        let sparse_cap = 3 | (31 << 8);
        let sparse_pi = effective_port_map(sparse_cap, 0x33);
        assert_eq!(sparse_pi, 0x33);
        assert_eq!(max_port_slots(sparse_cap, sparse_pi), 6);
        assert!(!validate_bar_size(0x300, sparse_cap, sparse_pi));
        assert!(validate_bar_size(0x400, sparse_cap, sparse_pi));

        let opts = cmd_hdr_opts::build(5, cmd_hdr_opts::WRITE, 0, 4);
        let hdr = AhciCmdHdr::new(opts, 0x0000_0001_2345_6000);
        assert_eq!(u32::from_le(hdr.opts) & 0x1F, 5);
        assert_eq!((u32::from_le(hdr.opts) >> 16) & 0xFFFF, 4);
        assert_eq!(u32::from_le(hdr.ctba), 0x2345_6000);
        assert_eq!(u32::from_le(hdr.ctbau), 0x0000_0001);

        let prd = AhciPrdtEntry::new(0x0000_0002_0010_0000, 4096, true).unwrap();
        assert_eq!(prd.dma_addr(), 0x0000_0002_0010_0000);
        assert_eq!(prd.byte_len(), 4096);
        assert_ne!(
            u32::from_le(prd.dbc_i) & AhciPrdtEntry::IRQ_ON_COMPLETION,
            0
        );
        assert!(AhciPrdtEntry::new(0x1001, 512, false).is_none()); // unaligned
        assert!(AhciPrdtEntry::new(0x1000, 511, false).is_none()); // odd len
        assert!(AhciPrdtEntry::new(0x1000, 0, false).is_none()); // zero len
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
}
