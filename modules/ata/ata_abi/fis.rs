//! SATA Frame Information Structures (FIS), ATA commands, status/error bits,
//! taskfile conversion, and device signature classification (Linux
//! `include/linux/ata.h`, `drivers/ata/libata-sata.c`).

/// SATA FIS type identifiers (Serial ATA 3.x specification).
pub mod fis_type {
    pub const REG_H2D: u8 = 0x27;
    pub const REG_D2H: u8 = 0x34;
    pub const DMA_ACT: u8 = 0x39;
    pub const DMA_SETUP: u8 = 0x41;
    pub const DATA: u8 = 0x46;
    pub const BIST: u8 = 0x58;
    pub const PIO_SETUP: u8 = 0x5F;
    pub const DEV_BITS: u8 = 0xA1;
}

/// ATA command opcodes (ACS-3 / Linux `include/linux/ata.h`).
pub mod cmd {
    pub const NOP: u8 = 0x00;
    pub const DSM: u8 = 0x06;
    pub const DEV_RESET: u8 = 0x08;
    pub const PIO_READ: u8 = 0x20;
    pub const PIO_READ_EXT: u8 = 0x24;
    pub const READ_DMA_EXT: u8 = 0x25;
    pub const READ_NATIVE_MAX_EXT: u8 = 0x27;
    pub const READ_LOG_EXT: u8 = 0x2F;
    pub const PIO_WRITE: u8 = 0x30;
    pub const PIO_WRITE_EXT: u8 = 0x34;
    pub const WRITE_DMA_EXT: u8 = 0x35;
    pub const WRITE_DMA_FUA_EXT: u8 = 0x3D;
    pub const VERIFY: u8 = 0x40;
    pub const VERIFY_EXT: u8 = 0x42;
    pub const FPDMA_READ: u8 = 0x60;
    pub const FPDMA_WRITE: u8 = 0x61;
    pub const PACKET: u8 = 0xA0;
    pub const IDENTIFY_PACKET: u8 = 0xA1;
    pub const SMART: u8 = 0xB0;
    pub const READ_DMA: u8 = 0xC8;
    pub const WRITE_DMA: u8 = 0xCA;
    pub const STANDBY_IMMEDIATE: u8 = 0xE0;
    pub const IDLE_IMMEDIATE: u8 = 0xE1;
    pub const STANDBY: u8 = 0xE2;
    pub const IDLE: u8 = 0xE3;
    pub const CHECK_POWER_MODE: u8 = 0xE5;
    pub const SLEEP: u8 = 0xE6;
    pub const FLUSH_CACHE: u8 = 0xE7;
    pub const FLUSH_CACHE_EXT: u8 = 0xEA;
    pub const IDENTIFY: u8 = 0xEC;
    pub const SET_FEATURES: u8 = 0xEF;
}

/// ATA status register (`PxTFD.STS` / D2H FIS byte 2) bits.
pub mod status {
    pub const ERR: u8 = 1 << 0;
    pub const SENSE: u8 = 1 << 1;
    pub const CORR: u8 = 1 << 2;
    pub const DRQ: u8 = 1 << 3;
    pub const DSC: u8 = 1 << 4;
    pub const DF: u8 = 1 << 5;
    pub const DRDY: u8 = 1 << 6;
    pub const BSY: u8 = 1 << 7;
}

/// ATA error register (`PxTFD.ERR` / D2H FIS byte 3) bits.
pub mod error {
    pub const AMNF: u8 = 1 << 0;
    pub const TRK0NF: u8 = 1 << 1;
    pub const ABRT: u8 = 1 << 2;
    pub const MCR: u8 = 1 << 3;
    pub const IDNF: u8 = 1 << 4;
    pub const MC: u8 = 1 << 5;
    pub const UNC: u8 = 1 << 6;
    pub const ICRC: u8 = 1 << 7;
}

/// ATA device register and control register bits.
pub mod dev_bits {
    pub const DEV1: u8 = 1 << 4;
    pub const LBA: u8 = 1 << 6;
    pub const OBS: u8 = (1 << 7) | (1 << 5);
    pub const CTL_NIEN: u8 = 1 << 1;
    pub const CTL_SRST: u8 = 1 << 2;
    pub const CTL_HOB: u8 = 1 << 7;
}

/// SATA device signatures (`PxSIG`).
pub mod sig {
    pub const ATA: u32 = 0x0000_0101;
    pub const ATAPI: u32 = 0xEB14_0101;
    pub const SEMB: u32 = 0xC33C_0101;
    pub const PM: u32 = 0x9669_0101;
}

/// Classified ATA/SATA device type on a port.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AtaDevClass {
    #[default]
    None = 0,
    Ata = 1,
    Atapi = 2,
    Semb = 3,
    Pm = 4,
    Unknown = 5,
}

impl AtaDevClass {
    /// Classify a SATA port signature (`PxSIG`, Linux `ahci_dev_classify` / `ata_port_classify`).
    pub const fn from_signature(sig_val: u32) -> Self {
        let lbam = ((sig_val >> 16) & 0xff) as u8;
        let lbah = ((sig_val >> 24) & 0xff) as u8;
        let lbal = ((sig_val >> 8) & 0xff) as u8;
        let nsect = (sig_val & 0xff) as u8;

        match (lbam, lbah) {
            (0x00, 0x00) if lbal == 0x01 && nsect == 0x01 => Self::Ata,
            (0x14, 0xEB) => Self::Atapi,
            (0x3C, 0xC3) => Self::Semb,
            (0x69, 0x96) => Self::Pm,
            (0xFF, 0xFF) if lbal == 0xFF && nsect == 0xFF => Self::None,
            _ => Self::Unknown,
        }
    }

    pub const fn from_raw(v: u8) -> Self {
        match v {
            1 => Self::Ata,
            2 => Self::Atapi,
            3 => Self::Semb,
            4 => Self::Pm,
            5 => Self::Unknown,
            _ => Self::None,
        }
    }
}

/// ATA taskfile transfer protocol.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AtaProtocol {
    #[default]
    NoData = 0,
    PioIn = 1,
    PioOut = 2,
    DmaIn = 3,
    DmaOut = 4,
    AtapiNoData = 5,
    AtapiPioIn = 6,
    AtapiPioOut = 7,
    AtapiDmaIn = 8,
    AtapiDmaOut = 9,
}

impl AtaProtocol {
    pub const fn is_write(self) -> bool {
        matches!(
            self,
            Self::PioOut | Self::DmaOut | Self::AtapiPioOut | Self::AtapiDmaOut
        )
    }

    pub const fn is_read(self) -> bool {
        matches!(
            self,
            Self::PioIn | Self::DmaIn | Self::AtapiPioIn | Self::AtapiDmaIn
        )
    }

    pub const fn is_atapi(self) -> bool {
        matches!(
            self,
            Self::AtapiNoData
                | Self::AtapiPioIn
                | Self::AtapiPioOut
                | Self::AtapiDmaIn
                | Self::AtapiDmaOut
        )
    }

    pub const fn is_pio_in(self) -> bool {
        matches!(self, Self::PioIn | Self::AtapiPioIn)
    }

    pub const fn from_raw(v: u8) -> Self {
        match v {
            1 => Self::PioIn,
            2 => Self::PioOut,
            3 => Self::DmaIn,
            4 => Self::DmaOut,
            5 => Self::AtapiNoData,
            6 => Self::AtapiPioIn,
            7 => Self::AtapiPioOut,
            8 => Self::AtapiDmaIn,
            9 => Self::AtapiDmaOut,
            _ => Self::NoData,
        }
    }
}

/// Taskfile flags (`HkAtaTaskfile::flags`).
pub mod tf_flags {
    pub const LBA48: u16 = 1 << 0;
    pub const LBA: u16 = 1 << 1;
    pub const WRITE: u16 = 1 << 2;
    pub const POLLING: u16 = 1 << 3;
}

/// Register - Host to Device FIS (type `0x27`, 20 bytes / 5 dwords).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegH2D {
    pub fis_type: u8,
    /// Bits 3:0 = PM port, bit 7 = C (1 = command, 0 = control).
    pub pmport_c: u8,
    pub command: u8,
    pub feature_lo: u8,
    pub lba0: u8,
    pub lba1: u8,
    pub lba2: u8,
    pub device: u8,
    pub lba3: u8,
    pub lba4: u8,
    pub lba5: u8,
    pub feature_hi: u8,
    pub count_lo: u8,
    pub count_hi: u8,
    pub icc: u8,
    pub control: u8,
    pub auxiliary: [u8; 4],
}

impl RegH2D {
    pub const SIZE: usize = 20;
    pub const DWORDS: u32 = 5;

    pub const fn to_bytes(self) -> [u8; Self::SIZE] {
        [
            self.fis_type,
            self.pmport_c,
            self.command,
            self.feature_lo,
            self.lba0,
            self.lba1,
            self.lba2,
            self.device,
            self.lba3,
            self.lba4,
            self.lba5,
            self.feature_hi,
            self.count_lo,
            self.count_hi,
            self.icc,
            self.control,
            self.auxiliary[0],
            self.auxiliary[1],
            self.auxiliary[2],
            self.auxiliary[3],
        ]
    }
}

/// Register - Device to Host FIS (type `0x34`, 20 bytes / 5 dwords).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegD2H {
    pub fis_type: u8,
    /// Bits 3:0 = PM port, bit 6 = Interrupt bit.
    pub pmport_i: u8,
    pub status: u8,
    pub error: u8,
    pub lba0: u8,
    pub lba1: u8,
    pub lba2: u8,
    pub device: u8,
    pub lba3: u8,
    pub lba4: u8,
    pub lba5: u8,
    pub _rsv0: u8,
    pub count_lo: u8,
    pub count_hi: u8,
    pub _rsv1: [u8; 6],
}

impl RegD2H {
    pub const SIZE: usize = 20;

    pub const fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            fis_type: b[0],
            pmport_i: b[1],
            status: b[2],
            error: b[3],
            lba0: b[4],
            lba1: b[5],
            lba2: b[6],
            device: b[7],
            lba3: b[8],
            lba4: b[9],
            lba5: b[10],
            _rsv0: b[11],
            count_lo: b[12],
            count_hi: b[13],
            _rsv1: [b[14], b[15], b[16], b[17], b[18], b[19]],
        }
    }
}

/// PIO Setup - Device to Host FIS (type `0x5F`, 20 bytes / 5 dwords).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PioSetup {
    pub fis_type: u8,
    /// Bits 3:0 = PM port, bit 5 = D (direction: 1 = D2H), bit 6 = I.
    pub pmport_di: u8,
    pub status: u8,
    pub error: u8,
    pub lba0: u8,
    pub lba1: u8,
    pub lba2: u8,
    pub device: u8,
    pub lba3: u8,
    pub lba4: u8,
    pub lba5: u8,
    pub _rsv0: u8,
    pub count_lo: u8,
    pub count_hi: u8,
    pub _rsv1: u8,
    pub e_status: u8,
    pub tc_lo: u8,
    pub tc_hi: u8,
    pub _rsv2: [u8; 2],
}

impl PioSetup {
    pub const SIZE: usize = 20;

    pub const fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            fis_type: b[0],
            pmport_di: b[1],
            status: b[2],
            error: b[3],
            lba0: b[4],
            lba1: b[5],
            lba2: b[6],
            device: b[7],
            lba3: b[8],
            lba4: b[9],
            lba5: b[10],
            _rsv0: b[11],
            count_lo: b[12],
            count_hi: b[13],
            _rsv1: b[14],
            e_status: b[15],
            tc_lo: b[16],
            tc_hi: b[17],
            _rsv2: [b[18], b[19]],
        }
    }

    pub const fn transfer_count(self) -> u16 {
        u16::from_le_bytes([self.tc_lo, self.tc_hi])
    }
}

/// Set Device Bits - Device to Host FIS (type `0xA1`, 8 bytes / 2 dwords).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SetDevBits {
    pub fis_type: u8,
    /// Bits 3:0 = PM port, bit 6 = I, bit 7 = N (Notification).
    pub pmport_in: u8,
    pub status: u8,
    pub error: u8,
    pub protocol_specific: [u8; 4],
}

impl SetDevBits {
    pub const SIZE: usize = 8;

    pub const fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            fis_type: b[0],
            pmport_in: b[1],
            status: b[2],
            error: b[3],
            protocol_specific: [b[4], b[5], b[6], b[7]],
        }
    }

    pub const fn sactive(self) -> u32 {
        u32::from_le_bytes(self.protocol_specific)
    }
}

/// `#[repr(C)]` ATA taskfile shared across the `ata.ko` <-> HBA driver boundary.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AtaTaskfile {
    pub command: u8,
    pub feature: u8,
    pub hob_feature: u8,
    pub nsect: u8,
    pub hob_nsect: u8,
    pub lbal: u8,
    pub lbam: u8,
    pub lbah: u8,
    pub hob_lbal: u8,
    pub hob_lbam: u8,
    pub hob_lbah: u8,
    pub device: u8,
    pub ctl: u8,
    pub protocol: u8,
    pub flags: u16,
    pub auxiliary: u32,
}

impl AtaTaskfile {
    pub const fn new_cmd(command: u8, protocol: AtaProtocol) -> Self {
        Self {
            command,
            feature: 0,
            hob_feature: 0,
            nsect: 0,
            hob_nsect: 0,
            lbal: 0,
            lbam: 0,
            lbah: 0,
            hob_lbal: 0,
            hob_lbam: 0,
            hob_lbah: 0,
            device: dev_bits::LBA,
            ctl: 0,
            protocol: protocol as u8,
            flags: tf_flags::LBA,
            auxiliary: 0,
        }
    }

    pub const fn proto(self) -> AtaProtocol {
        AtaProtocol::from_raw(self.protocol)
    }

    pub const fn is_lba48(self) -> bool {
        (self.flags & tf_flags::LBA48) != 0
    }

    /// Encode this taskfile into a 20-byte Register H2D FIS (Linux `ata_tf_to_fis`).
    pub const fn to_h2d_fis(self, pmport: u8, is_cmd: bool) -> RegH2D {
        let mut pmport_c = pmport & 0x0f;
        if is_cmd {
            pmport_c |= 1 << 7;
        }
        RegH2D {
            fis_type: fis_type::REG_H2D,
            pmport_c,
            command: self.command,
            feature_lo: self.feature,
            lba0: self.lbal,
            lba1: self.lbam,
            lba2: self.lbah,
            device: self.device,
            lba3: self.hob_lbal,
            lba4: self.hob_lbam,
            lba5: self.hob_lbah,
            feature_hi: self.hob_feature,
            count_lo: self.nsect,
            count_hi: self.hob_nsect,
            icc: 0,
            control: self.ctl,
            auxiliary: self.auxiliary.to_le_bytes(),
        }
    }

    /// Decode a 20-byte D2H Register FIS into taskfile fields (Linux `ata_tf_from_fis`).
    pub const fn from_d2h_fis(fis: &RegD2H) -> Self {
        Self {
            command: fis.status,
            feature: fis.error,
            hob_feature: 0,
            nsect: fis.count_lo,
            hob_nsect: fis.count_hi,
            lbal: fis.lba0,
            lbam: fis.lba1,
            lbah: fis.lba2,
            hob_lbal: fis.lba3,
            hob_lbam: fis.lba4,
            hob_lbah: fis.lba5,
            device: fis.device,
            ctl: 0,
            protocol: 0,
            flags: 0,
            auxiliary: 0,
        }
    }

    /// Decode a 20-byte PIO Setup FIS (using `e_status` as final status, matching
    /// Linux `ahci_qc_fill_rtf` for PIO data-in).
    pub const fn from_pio_setup_fis(fis: &PioSetup) -> Self {
        Self {
            command: fis.e_status,
            feature: fis.error,
            hob_feature: 0,
            nsect: fis.count_lo,
            hob_nsect: fis.count_hi,
            lbal: fis.lba0,
            lbam: fis.lba1,
            lbah: fis.lba2,
            hob_lbal: fis.lba3,
            hob_lbam: fis.lba4,
            hob_lbah: fis.lba5,
            device: fis.device,
            ctl: 0,
            protocol: 0,
            flags: 0,
            auxiliary: 0,
        }
    }

    /// Populate LBA28 fields (`lbal`/`lbam`/`lbah`/low 4 bits of `device`) and 8-bit `nsect`.
    /// Note: ATA LBA28 encodes 256 sectors as `nsect = 0`.
    pub const fn set_lba28(&mut self, lba: u32, count: u16) {
        self.lbal = (lba & 0xff) as u8;
        self.lbam = ((lba >> 8) & 0xff) as u8;
        self.lbah = ((lba >> 16) & 0xff) as u8;
        self.device = dev_bits::LBA | (((lba >> 24) & 0x0f) as u8);
        self.nsect = (count & 0xff) as u8;
        self.hob_lbal = 0;
        self.hob_lbam = 0;
        self.hob_lbah = 0;
        self.hob_nsect = 0;
        self.flags = (self.flags | tf_flags::LBA) & !tf_flags::LBA48;
    }

    /// Populate LBA48 fields and 16-bit sector count.
    /// Note: ATA LBA48 encodes 65536 sectors as `count = 0`.
    pub const fn set_lba48(&mut self, lba: u64, count: u16) {
        self.lbal = (lba & 0xff) as u8;
        self.lbam = ((lba >> 8) & 0xff) as u8;
        self.lbah = ((lba >> 16) & 0xff) as u8;
        self.hob_lbal = ((lba >> 24) & 0xff) as u8;
        self.hob_lbam = ((lba >> 32) & 0xff) as u8;
        self.hob_lbah = ((lba >> 40) & 0xff) as u8;
        self.device = dev_bits::LBA;
        self.nsect = (count & 0xff) as u8;
        self.hob_nsect = ((count >> 8) & 0xff) as u8;
        self.flags |= tf_flags::LBA | tf_flags::LBA48;
    }
}
