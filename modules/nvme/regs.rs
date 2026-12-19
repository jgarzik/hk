//! NVMe 1.4/2.0 PCIe controller BAR0 register definitions and decoders.
//!
//! Reference: NVM Express Base Specification 2.0, Section 3.1;
//! Linux `include/linux/nvme.h`.

/// Controller Capabilities (64-bit, RO).
pub const REG_CAP: usize = 0x0000;
/// Version (32-bit, RO).
pub const REG_VS: usize = 0x0008;
/// Interrupt Mask Set (32-bit, RW1S; unused under MSI-X).
pub const REG_INTMS: usize = 0x000c;
/// Interrupt Mask Clear (32-bit, RW1C; unused under MSI-X).
pub const REG_INTMC: usize = 0x0010;
/// Controller Configuration (32-bit, RW).
pub const REG_CC: usize = 0x0014;
/// Controller Status (32-bit, RO/RW1C).
pub const REG_CSTS: usize = 0x001c;
/// NVM Subsystem Reset (32-bit, RW).
pub const REG_NSSR: usize = 0x0020;
/// Admin Queue Attributes (32-bit, RW).
pub const REG_AQA: usize = 0x0024;
/// Admin Submission Queue Base Address (64-bit, RW).
pub const REG_ASQ: usize = 0x0028;
/// Admin Completion Queue Base Address (64-bit, RW).
pub const REG_ACQ: usize = 0x0030;
/// Doorbell Base offset (SQ 0 Tail Doorbell).
pub const REG_DBS: usize = 0x1000;

/// Minimum BAR0 window covering Admin SQ/CQ doorbells (at stride 0).
pub const MIN_BAR0_SIZE: usize = REG_DBS + 0x10;

/// Special value written to `REG_NSSR` to trigger NVM Subsystem Reset (`"NVMe"`).
pub const NSSR_RESET_MAGIC: u32 = 0x4e56_4d65;

/// Decoded Controller Capabilities (`CAP`, 64-bit register at offset `0x00`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap(pub u64);

impl Cap {
    /// Maximum Queue Entries Supported (0-based raw field, bits 15:0).
    #[inline]
    pub const fn mqes_raw(self) -> u16 {
        (self.0 & 0xffff) as u16
    }

    /// Maximum Queue Entries Supported (1-based count, `2..=65536`).
    #[inline]
    pub const fn max_queue_entries(self) -> usize {
        (self.mqes_raw() as usize) + 1
    }

    /// Contiguous Queues Required (`CAP.CQR`, bit 16).
    #[inline]
    pub const fn contiguous_queues_required(self) -> bool {
        (self.0 & (1 << 16)) != 0
    }

    /// Ready Timeout (`CAP.TO`, bits 31:24) in 500 ms units.
    #[inline]
    pub const fn timeout_500ms(self) -> u8 {
        ((self.0 >> 24) & 0xff) as u8
    }

    /// Ready timeout in milliseconds (at least 500 ms per NVMe spec; `TO + 1`
    /// half-second units matching Linux `(NVME_CAP_TIMEOUT(cap) + 1) * 500`).
    #[inline]
    pub const fn timeout_ms(self) -> u64 {
        (self.timeout_500ms() as u64 + 1) * 500
    }

    /// Doorbell Stride (`CAP.DSTRD`, bits 35:32).
    #[inline]
    pub const fn dstrd(self) -> u8 {
        ((self.0 >> 32) & 0xf) as u8
    }

    /// Doorbell stride in bytes: `4 << CAP.DSTRD`.
    #[inline]
    pub const fn doorbell_stride(self) -> usize {
        4usize << self.dstrd()
    }

    /// NVM Subsystem Reset Supported (`CAP.NSSRC`, bit 36).
    #[inline]
    pub const fn nssrc(self) -> bool {
        (self.0 & (1 << 36)) != 0
    }

    /// Command Sets Supported (`CAP.CSS`, bits 44:37).
    #[inline]
    pub const fn css(self) -> u8 {
        ((self.0 >> 37) & 0xff) as u8
    }

    /// Whether the NVM Command Set is supported (`CAP.CSS` bit 0).
    #[inline]
    pub const fn supports_nvm_cmdset(self) -> bool {
        (self.css() & 1) != 0
    }

    /// Memory Page Size Minimum (`CAP.MPSMIN`, bits 51:48): `2^(12 + MPSMIN)`.
    #[inline]
    pub const fn mpsmin(self) -> u8 {
        ((self.0 >> 48) & 0xf) as u8
    }

    /// Memory Page Size Maximum (`CAP.MPSMAX`, bits 55:52): `2^(12 + MPSMAX)`.
    #[inline]
    pub const fn mpsmax(self) -> u8 {
        ((self.0 >> 52) & 0xf) as u8
    }

    /// Minimum supported host page size in bytes.
    #[inline]
    pub const fn min_page_size(self) -> usize {
        1usize << (12 + self.mpsmin())
    }

    /// Maximum supported host page size in bytes.
    #[inline]
    pub const fn max_page_size(self) -> usize {
        1usize << (12 + self.mpsmax())
    }

    /// Byte offset of Submission Queue `qid` Tail Doorbell from BAR0.
    #[inline]
    pub const fn sq_doorbell_off(self, qid: u16) -> usize {
        REG_DBS + (2 * (qid as usize)) * self.doorbell_stride()
    }

    /// Byte offset of Completion Queue `qid` Head Doorbell from BAR0.
    #[inline]
    pub const fn cq_doorbell_off(self, qid: u16) -> usize {
        REG_DBS + (2 * (qid as usize) + 1) * self.doorbell_stride()
    }

    /// Minimum BAR0 byte length required to reach doorbells for queues `0..=max_qid`.
    #[inline]
    pub const fn required_bar_size(self, max_qid: u16) -> usize {
        self.cq_doorbell_off(max_qid) + 4
    }
}

/// Decoded NVMe specification version register (`VS`, 32-bit at offset `0x08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32);

impl Version {
    pub const V1_1_0: Self = Self::new(1, 1, 0);
    pub const V1_4_0: Self = Self::new(1, 4, 0);
    pub const V2_0_0: Self = Self::new(2, 0, 0);

    #[inline]
    pub const fn new(major: u16, minor: u8, tertiary: u8) -> Self {
        Self(((major as u32) << 16) | ((minor as u32) << 8) | (tertiary as u32))
    }

    #[inline]
    pub const fn major(self) -> u16 {
        (self.0 >> 16) as u16
    }

    #[inline]
    pub const fn minor(self) -> u8 {
        ((self.0 >> 8) & 0xff) as u8
    }

    #[inline]
    pub const fn tertiary(self) -> u8 {
        (self.0 & 0xff) as u8
    }
}

/// Controller Configuration (`CC`, offset `0x14`) bit definitions.
pub mod cc {
    /// Enable controller (`CC.EN`, bit 0).
    pub const EN: u32 = 1 << 0;
    /// I/O Command Set Selected: NVM Command Set (`CC.CSS = 0`).
    pub const CSS_NVM: u32 = 0 << 4;
    pub const CSS_MASK: u32 = 7 << 4;
    /// Memory Page Size shift (`CC.MPS`, bits 10:7; `0` = 4 KiB).
    pub const MPS_SHIFT: u32 = 7;
    pub const MPS_4K: u32 = 0 << MPS_SHIFT;
    /// Arbitration Mechanism: Round Robin (`CC.AMS = 0`).
    pub const AMS_RR: u32 = 0 << 11;
    /// Shutdown Notification (`CC.SHN`, bits 15:14).
    pub const SHN_NONE: u32 = 0 << 14;
    pub const SHN_NORMAL: u32 = 1 << 14;
    pub const SHN_ABRUPT: u32 = 2 << 14;
    pub const SHN_MASK: u32 = 3 << 14;
    /// I/O Submission Queue Entry Size (`2^6 = 64` bytes, bits 19:16).
    pub const IOSQES_64B: u32 = 6 << 16;
    /// I/O Completion Queue Entry Size (`2^4 = 16` bytes, bits 23:20).
    pub const IOCQES_16B: u32 = 4 << 20;

    /// Standard enable configuration: NVM command set, 4 KiB pages, RR
    /// arbitration, 64 B I/O SQEs, 16 B I/O CQEs, and `EN = 1`.
    pub const fn enable_nvm_4k() -> u32 {
        EN | CSS_NVM | MPS_4K | AMS_RR | SHN_NONE | IOSQES_64B | IOCQES_16B
    }
}

/// Controller Status (`CSTS`, offset `0x1c`) bit definitions.
pub mod csts {
    /// Controller Ready (`CSTS.RDY`, bit 0).
    pub const RDY: u32 = 1 << 0;
    /// Controller Fatal Status (`CSTS.CFS`, bit 1).
    pub const CFS: u32 = 1 << 1;
    /// Shutdown Status (`CSTS.SHST`, bits 3:2).
    pub const SHST_MASK: u32 = 3 << 2;
    pub const SHST_NORMAL: u32 = 0 << 2;
    pub const SHST_OCCURRING: u32 = 1 << 2;
    pub const SHST_COMPLETE: u32 = 2 << 2;
    /// NVM Subsystem Reset Occurred (`CSTS.NSSRO`, bit 4).
    pub const NSSRO: u32 = 1 << 4;
}

/// Encode Admin Queue Attributes (`AQA`, offset `0x24`) from 1-based Admin SQ and
/// CQ depths (`2..=4096`). Returns `None` if either depth is out of range.
#[inline]
pub const fn encode_aqa(asq_depth: u16, acq_depth: u16) -> Option<u32> {
    if asq_depth < 2 || asq_depth > 4096 || acq_depth < 2 || acq_depth > 4096 {
        return None;
    }
    let asqs = (asq_depth - 1) as u32;
    let acqs = (acq_depth - 1) as u32;
    Some(asqs | (acqs << 16))
}
